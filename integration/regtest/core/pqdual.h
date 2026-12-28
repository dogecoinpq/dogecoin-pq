// Additional Regtest-only input rule for a legacy-serialized, dual-signature
// output. No Script opcode, witness flag, or public network activation.
#ifndef DOGECOIN_PQ_DUAL_H
#define DOGECOIN_PQ_DUAL_H

#include "chainparams.h"
#include "coins.h"
#include "consensus/validation.h"
#include "crypto/sha256.h"
#include "script/interpreter.h"
#include "streams.h"
#include "util.h"

#include <algorithm>
#include <array>
#include <memory>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "The regtest ML-DSA verifier requires OpenSSL 3.5 or newer"
#endif

namespace pqregtest {

inline bool DualEnabled()
{
    return Params().NetworkIDString() == CBaseChainParams::REGTEST &&
           GetBoolArg("-pqregtest", false) && GetBoolArg("-pqdual", false);
}

using PublicKey = std::array<unsigned char, 1312>;
using Signature = std::array<unsigned char, 2420>;
using Bytes = std::vector<unsigned char>;

inline uint256 KeyHash(const PublicKey& key)
{
    static const unsigned char domain[] = "dogecoin-pq:p2pqh:v1";
    const unsigned char id = 1;
    uint256 hash;
    CSHA256().Write(domain, sizeof(domain)).Write(&id, 1)
        .Write(key.data(), key.size()).Finalize(hash.begin());
    return hash;
}

// Keep operational failure distinct from signature rejection.
enum class Verdict { Valid, Invalid, Error };
inline Verdict Verify44(const PublicKey& pub, const Signature& sig,
                        const uint256& digest)
{
    unsigned char context[] = "dogecoin-pq:dual:regtest:v1";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string("context-string", context, sizeof(context) - 1),
        OSSL_PARAM_construct_end()
    };
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
        EVP_PKEY_new_raw_public_key_ex(nullptr, "ML-DSA-44", nullptr, pub.data(), pub.size()), EVP_PKEY_free);
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!key || !ctx || EVP_DigestVerifyInit_ex(ctx.get(), nullptr, nullptr, nullptr, nullptr, key.get(), params) != 1)
        return Verdict::Error;
    const int rc = EVP_DigestVerify(ctx.get(), sig.data(), sig.size(), digest.begin(), 32);
    return rc == 1 ? Verdict::Valid : (rc == 0 ? Verdict::Invalid : Verdict::Error);
}

// The existing CHECKSIG remains mandatory on both builds. Four OP_2DROP
// instructions consume the five signature and three public-key chunks.
inline CScript DualScript(const Bytes& commitment, const Bytes& ecHash)
{
    Bytes marker{'D','P','Q','H',1};
    marker.insert(marker.end(), commitment.begin(), commitment.end());
    CScript script;
    script << marker << OP_DROP << OP_2DROP << OP_2DROP << OP_2DROP << OP_2DROP
           << OP_DUP << OP_HASH160 << ecHash << OP_EQUALVERIFY << OP_CHECKSIG;
    return script;
}

inline bool IsDual(const CScript& script)
{
    static const unsigned char prefix[] = {37,'D','P','Q','H',1};
    if (script.size() != 68 || !std::equal(prefix, prefix + sizeof(prefix), script.begin()))
        return false;
    return script == DualScript(Bytes(script.begin() + 6, script.begin() + 38),
                                Bytes(script.begin() + 46, script.begin() + 66));
}

template<size_t N>
inline bool ReadChunks(const CScript& script, CScript::const_iterator& it,
                       std::array<unsigned char, N>& out)
{
    for (size_t off = 0; off < N; ) {
        opcodetype op;
        Bytes data;
        // All pieces in this fixed profile are between 256 and 520 bytes.
        if (!script.GetOp(it, op, data) || op != OP_PUSHDATA2 ||
            data.size() != std::min<size_t>(520, N - off)) return false;
        std::copy(data.begin(), data.end(), out.begin() + off);
        off += data.size();
    }
    return true;
}

// The standard legacy signature commits to the locking script and outputs.
// Bind the PQ signature to that digest, the UTXO amount and exact ECDSA proof.
inline uint256 DualDigest(const CTransaction& tx, const CTxOut& prev, const Bytes& ec)
{
    static const unsigned char tag[] = "dogecoin-pq:dual-spend:v1";
    const uint256 legacy = SignatureHash(prev.scriptPubKey, tx, 0, SIGHASH_ALL, prev.nValue, SIGVERSION_BASE);
    CDataStream s(SER_NETWORK, PROTOCOL_VERSION);
    s << legacy << prev.nValue << ec;
    uint256 digest;
    CSHA256().Write(tag, sizeof(tag))
        .Write(reinterpret_cast<const unsigned char*>(s.data()), s.size()).Finalize(digest.begin());
    return digest;
}

// Invoked by CheckInputs after normal value and maturity checks, for both
// mempool and ConnectBlock. Match by prevout, never by untrusted unlocking data.
inline bool CheckDual(const CTransaction& tx, const CCoinsViewCache& inputs,
                      CValidationState& state, unsigned int& flags, bool& checkScripts)
{
    if (!DualEnabled()) return true;
    for (const auto& in : tx.vin) {
        const CTxOut& prev = inputs.GetOutputFor(in);
        if (!IsDual(prev.scriptPubKey)) continue;
        if (tx.nVersion != 2 || tx.vin.size() != 1 || tx.vout.size() != 1 || tx.HasWitness())
            return state.Invalid(false, REJECT_INVALID, "bad-pq-shape");

        auto it = in.scriptSig.begin();
        opcodetype op;
        Bytes ec, ecKey;
        PublicKey pub;
        Signature sig;
        if (!in.scriptSig.GetOp(it, op, ec) || ec.size() < 9 || ec.size() > 73 ||
            static_cast<size_t>(op) != ec.size() || ec.back() != SIGHASH_ALL ||
            !in.scriptSig.GetOp(it, op, ecKey) || op != 33 || ecKey.size() != 33 ||
            (ecKey[0] != 2 && ecKey[0] != 3) ||
            !ReadChunks(in.scriptSig, it, sig) || !ReadChunks(in.scriptSig, it, pub) ||
            it != in.scriptSig.end())
            return state.Invalid(false, REJECT_INVALID, "bad-pq-framing");
        if (CRYPTO_memcmp(KeyHash(pub).begin(), &prev.scriptPubKey[6], 32) != 0)
            return state.Invalid(false, REJECT_INVALID, "bad-pq-commitment");
        const Verdict result = Verify44(pub, sig, DualDigest(tx, prev, ec));
        if (result == Verdict::Error) return state.Error("ML-DSA-44 provider error");
        if (result != Verdict::Valid)
            return state.Invalid(false, REJECT_INVALID, "bad-pq-signature");

        // Never replace normal Script validation with the PQ check.
        checkScripts = true;
        flags |= SCRIPT_VERIFY_DERSIG | SCRIPT_VERIFY_LOW_S | SCRIPT_VERIFY_STRICTENC;
    }
    return true;
}

} // namespace pqregtest
#endif
