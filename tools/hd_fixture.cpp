// Independent public-vector oracle for the synthetic DIP-PQ-0005 corpus.
// Derive fixture public keys or verify the public ML-DSA-44 message vector.
#include "../integration/regtest/core/pqhdderive.h"
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/params.h>

#include <cstdio>
#include <cstring>
#include <memory>

// The Python driver checks the framing and supplies public key, detached
// signature and reconstructed transcript. No user input or secrets are used.
static int verify_message()
{
    constexpr size_t key_len = 1312, sig_len = 2420, prefix = key_len + sig_len;
    unsigned char input[prefix + 4192 + 1];
    const size_t n = fread(input, 1, sizeof(input), stdin);
    if (ferror(stdin) || n <= prefix || n == sizeof(input)) return 2;
    unsigned char context[] = "dogecoin-pq:message:v1";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string("context-string", context, sizeof(context) - 1),
        OSSL_PARAM_construct_end()
    };
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
        EVP_PKEY_new_raw_public_key_ex(nullptr, "ML-DSA-44", nullptr, input, key_len), EVP_PKEY_free);
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!key || !ctx || EVP_DigestVerifyInit_ex(ctx.get(), nullptr, nullptr, nullptr, nullptr, key.get(), params) != 1)
        return 3;
    const int result = EVP_DigestVerify(ctx.get(), input + key_len, sig_len, input + prefix, n - prefix);
    return result == 1 ? 0 : result == 0 ? 1 : 4;
}

int main(int argc, char** argv)
{
    if (argc != 2) return 1;
    if (!strcmp(argv[1], "--verify-message")) return verify_message();
    unsigned char seed[49]{}, pub[1952]{};
    struct Cleanse {
        unsigned char* p;
        size_t n;
        ~Cleanse() { OPENSSL_cleanse(p, n); }
    } cleanup{seed, sizeof(seed)};
    const size_t n = fread(seed, 1, sizeof(seed), stdin);
    if (n != 32 && n != 48) return 2;
    size_t size = sizeof(pub);
    const bool dualEC = !strcmp(argv[1], "--dual-ec");
    const bool dualPQ = !strcmp(argv[1], "--dual-pq");
    const bool v2 = !strcmp(argv[1], "--dip360-v2");
    const bool native = v2 || !strcmp(argv[1], "--dip360-v3");
    if (native) {
        unsigned char child[32];
        Cleanse wipe{child, sizeof(child)};
        if (n != 32 || !pqregtest::NativeComponent(seed, v2 ? 2 : 3, 0x01020304, 1, 15, child)) return 9;
        std::memcpy(seed, child, 32);
    }
    if (dualEC || dualPQ) {
        // Independent ephemeral test root, never a wallet or an RPC input.
        unsigned char profile[32];
        Cleanse wipe{profile, sizeof(profile)};
        if (n != 32 || !pqregtest::DualProfileSeed(seed, profile) ||
            !pqregtest::DualComponent(profile, 0x01020304, 1, 257, dualEC, 0, seed)) return 9;
    }
    if (dualEC || !strcmp(argv[1], "secp256k1")) {
        std::unique_ptr<EC_GROUP, decltype(&EC_GROUP_free)> group(
            EC_GROUP_new_by_curve_name(NID_secp256k1), EC_GROUP_free);
        if (!group || n != 32) return 3;
        std::unique_ptr<EC_POINT, decltype(&EC_POINT_free)> point(EC_POINT_new(group.get()), EC_POINT_free);
        std::unique_ptr<BIGNUM, decltype(&BN_clear_free)> k(BN_bin2bn(seed, n, nullptr), BN_clear_free);
        if (!point || !k || BN_is_zero(k.get()) || BN_cmp(k.get(), EC_GROUP_get0_order(group.get())) >= 0)
            return 4;
        if (!EC_POINT_mul(group.get(), point.get(), k.get(), nullptr, nullptr, nullptr)) return 5;
        size = EC_POINT_point2oct(group.get(), point.get(), POINT_CONVERSION_COMPRESSED, pub, size, nullptr);
        if (size != 33) return 6;
    } else {
        std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx(
            EVP_PKEY_CTX_new_from_name(nullptr, (dualPQ || native) ? "ML-DSA-44" : argv[1], nullptr), EVP_PKEY_CTX_free);
        OSSL_PARAM params[] = {
            OSSL_PARAM_construct_octet_string("seed", seed, n),
            OSSL_PARAM_construct_end()
        };
        EVP_PKEY* raw = nullptr;
        if (!ctx || EVP_PKEY_keygen_init(ctx.get()) != 1 ||
            EVP_PKEY_CTX_set_params(ctx.get(), params) != 1 || EVP_PKEY_generate(ctx.get(), &raw) != 1)
            return 7;
        std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(raw, EVP_PKEY_free);
        if (EVP_PKEY_get_raw_public_key(key.get(), pub, &size) != 1) return 8;
    }
    return fwrite(pub, 1, size, stdout) == size ? 0 : 9;
}
