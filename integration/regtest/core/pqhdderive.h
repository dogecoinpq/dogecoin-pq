// Separate dual and experimental native Regtest profiles. Also compiled by the standalone test oracle.
#ifndef DOGECOIN_PQ_HD_DERIVE_H
#define DOGECOIN_PQ_HD_DERIVE_H

#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <cstdint>
#include <memory>
#include <vector>

namespace pqregtest {

inline bool HDExtractExpand(const unsigned char* input, const unsigned char* salt, int saltSize,
                            const unsigned char* info, int infoSize, unsigned char* out)
{
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx(
        EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr), EVP_PKEY_CTX_free);
    size_t n = 32;
    return ctx && EVP_PKEY_derive_init(ctx.get()) == 1 &&
        EVP_PKEY_CTX_set_hkdf_md(ctx.get(), EVP_sha256()) == 1 &&
        (!saltSize || EVP_PKEY_CTX_set1_hkdf_salt(ctx.get(), salt, saltSize) == 1) &&
        EVP_PKEY_CTX_set1_hkdf_key(ctx.get(), input, 32) == 1 &&
        EVP_PKEY_CTX_add1_hkdf_info(ctx.get(), info, infoSize) == 1 &&
        EVP_PKEY_derive(ctx.get(), out, &n) == 1 && n == 32;
}

// Private derivation only. The version and ML-DSA-44 selector are explicit.
inline bool NativeComponent(const unsigned char* root, uint8_t version, uint32_t account,
                            uint32_t branch, uint32_t index, unsigned char* out)
{
    if ((version != 2 && version != 3) || branch > 1) return false;
    static const unsigned char domain[] = "dogecoin-pq:regtest:dip360-hd:v1";
    std::vector<unsigned char> info(domain, domain + sizeof(domain));
    info.insert(info.end(), {version, 1});
    for (uint32_t field : {account, branch, index})
        for (int shift = 24; shift >= 0; shift -= 8)
            info.push_back(static_cast<unsigned char>(field >> shift));
    return HDExtractExpand(root, nullptr, 0, info.data(), info.size(), out);
}

inline bool DualProfileSeed(const unsigned char* root, unsigned char* out)
{
    static const unsigned char domain[] = "dogecoin-pq:dual-regtest-wallet:v1";
    return HDExtractExpand(root, nullptr, 0, domain, sizeof(domain), out);
}

inline bool DualComponent(const unsigned char* profile, uint32_t account, uint32_t branch,
                          uint32_t index, bool ec, unsigned char counter, unsigned char* out)
{
    if (branch > 1 || (!ec && counter)) return false;
    static const unsigned char salt[] = "dogecoin-pq:hd-master:v1";
    static const unsigned char domain[] = "dogecoin-pq:hd-derive:v1";
    std::vector<unsigned char> info(domain, domain + sizeof(domain));
    info.insert(info.end(), {3, 'r', 'd', 'q', 0x11});
    for (uint32_t field : {account, branch, index})
        for (int shift = 24; shift >= 0; shift -= 8)
            info.push_back(static_cast<unsigned char>(field >> shift));
    if (ec) info.insert(info.end(), {9,'s','e','c','p','2','5','6','k','1',counter});
    else info.insert(info.end(), {7,'m','l','d','s','a','4','4'});
    return HDExtractExpand(profile, salt, sizeof(salt)-1, info.data(), info.size(), out);
}

} // namespace pqregtest
#endif
