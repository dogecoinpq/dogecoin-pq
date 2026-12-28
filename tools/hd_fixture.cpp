// Independent public-vector oracle for the synthetic DIP-PQ-0005 corpus.
// Accept only a fixture seed on stdin. Emit the raw public key alone.
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/params.h>

#include <cstdio>
#include <cstring>
#include <memory>

int main(int argc, char** argv)
{
    if (argc != 2) return 1;
    unsigned char seed[49]{}, pub[1952]{};
    struct Cleanse {
        unsigned char* p;
        size_t n;
        ~Cleanse() { OPENSSL_cleanse(p, n); }
    } cleanup{seed, sizeof(seed)};
    const size_t n = fread(seed, 1, sizeof(seed), stdin);
    if (n != 32 && n != 48) return 2;
    size_t size = sizeof(pub);
    if (!strcmp(argv[1], "secp256k1")) {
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
            EVP_PKEY_CTX_new_from_name(nullptr, argv[1], nullptr), EVP_PKEY_CTX_free);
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
