// Isolated native witness experiment. Never select a version from spend data.
#ifndef DOGECOIN_PQ_DIP360_H
#define DOGECOIN_PQ_DIP360_H

#include "pqdual.h"
#include "primitives/block.h"

namespace dip360 {

inline bool Enabled()
{
    return Params().NetworkIDString() == CBaseChainParams::REGTEST &&
           GetBoolArg("-pqregtest", false) && GetBoolArg("-pqdip360", false);
}

// A small fixture ceiling exercises aggregate enforcement with real signatures.
// It is not a proposed mainnet limit or a price for the local Tx v3 format.
constexpr unsigned int BLOCK_UNITS = 28;

// Independent, opt-in Regtest boundaries. These are fixture limits, not
// calibrated production parameters. Ordinary Core weight checks still apply.
constexpr unsigned int MAX_NATIVE_TXS = 6;
constexpr unsigned int MAX_NATIVE_INPUTS = 8;
constexpr unsigned int MAX_STACK_BYTES = 34000;

inline bool Limited()
{
    return Enabled() && GetBoolArg("-pqdip360limits", false);
}

struct Budget {
    unsigned int units = 0;
    unsigned int transactions = 0;
    unsigned int inputs = 0;
    unsigned int bytes = 0;
};

struct Profile {
    const char* name;
    size_t key, sig;
    unsigned int units;
};

inline const Profile* Scheme(unsigned char id)
{
    static const Profile profiles[] = {
        {"ML-DSA-44", 1312, 2420, 3},
        {"ML-DSA-87", 2592, 4627, 5},
        {"SLH-DSA-SHA2-128s", 32, 7856, 20}
    };
    return id >= 1 && id <= 3 ? &profiles[id-1] : nullptr;
}

// This network experiment only carries native PQ witnesses and the coinbase
// nonce. Charge the entire block before any provider calls or UTXO changes.
inline bool Charge(const CTransaction& tx, Budget& used)
{
    if (tx.IsCoinBase() || !tx.HasWitness()) return true;
    Budget next = used;
    const bool limited = Limited();
    if (limited && ++next.transactions > MAX_NATIVE_TXS) return false;
    for (size_t i = 0; i < tx.vin.size(); ++i) {
        const auto& in = tx.vin[i];
        const auto& w = in.scriptWitness.stack;
        if (!in.scriptSig.empty() || w.size() != 3 || w[2].size() != 1) return false;
        const auto* p = Scheme(w[2][0]);
        if (!p || w[0].size() != p->sig+1 || w[1].size() != p->key ||
            next.units > BLOCK_UNITS-p->units) return false;
        const unsigned int kind = w[0].back() & 0x7f;
        if (!kind || kind > 3 || (kind == 3 && i >= tx.vout.size())) return false;
        next.units += p->units;
        if (limited) {
            // Count the canonical stack count, element lengths and payloads.
            // Marker/flag and coinbase nonce remain in Core's block weight.
            const size_t bytes = ::GetSerializeSize(w, SER_NETWORK, PROTOCOL_VERSION);
            if (++next.inputs > MAX_NATIVE_INPUTS || bytes > MAX_STACK_BYTES-next.bytes) return false;
            next.bytes += bytes;
        }
    }
    used = next;
    return true;
}

inline bool WithinBudget(const CBlock& block)
{
    Budget used;
    for (const auto& tx : block.vtx)
        if (!Charge(*tx, used)) return false;
    return true;
}

inline uint256 Hash(const CDataStream& data)
{
    uint256 result;
    CSHA256().Write(reinterpret_cast<const unsigned char*>(data.data()), data.size()).Finalize(result.begin());
    return result;
}

struct Summary {
    uint256 points, amounts, scripts, sequences, outputs;

    Summary(const CTransaction& tx, const CCoinsViewCache& view)
    {
        CDataStream a(SER_GETHASH, 0), b(SER_GETHASH, 0), c(SER_GETHASH, 0),
                    d(SER_GETHASH, 0), e(SER_GETHASH, 0);
        for (const auto& in : tx.vin) {
            const auto& prev = view.GetOutputFor(in);
            a << in.prevout;
            b << prev.nValue;
            c << static_cast<const CScriptBase&>(prev.scriptPubKey);
            d << in.nSequence;
        }
        for (const auto& out : tx.vout) e << out;
        points = Hash(a);
        amounts = Hash(b);
        scripts = Hash(c);
        sequences = Hash(d);
        outputs = Hash(e);
    }

    // The draft's external tagged digest. Native scriptCode is exactly the
    // spent program with its CompactSize prefix, as in the Go experiment.
    uint256 Digest(const CTransaction& tx, uint32_t i, const CTxOut& prev) const
    {
        static const unsigned char tag[] = "DogecoinPQSighash";
        uint256 domain;
        CSHA256().Write(tag, sizeof(tag)-1).Finalize(domain.begin());
        const auto& in = tx.vin[i];
        const uint8_t kind = in.scriptWitness.stack[0].back();
        CDataStream msg(SER_GETHASH, 0), script(SER_GETHASH, 0);
        msg << domain << domain << uint8_t(0) << kind << tx.nVersion << tx.nLockTime;
        if (!(kind & 0x80)) msg << points << amounts << scripts << sequences;
        if ((kind & 3) == 1) msg << outputs;
        msg << uint8_t(0);
        if (kind & 0x80) msg << in.prevout << prev << in.nSequence;
        else msg << i;
        if ((kind & 3) == 3) {
            CDataStream out(SER_GETHASH, 0);
            out << tx.vout[i];
            msg << Hash(out);
        }
        script << static_cast<const CScriptBase&>(prev.scriptPubKey);
        msg << Hash(script);
        return Hash(msg);
    }
};

inline bool Check(const CTransaction& tx, const CCoinsViewCache& view, CValidationState& state,
                  unsigned int& flags, bool& checkScripts)
{
    if (!Enabled()) return true;
    const bool witness = tx.HasWitness();
    const auto selected = GetBoolArg("-pqdip360v2", false) ? OP_2 : OP_3;
    Budget used;
    if (!Charge(tx, used))
        return state.Invalid(false, REJECT_INVALID, "bad-dip360-format-or-budget");
    for (const auto& in : tx.vin) {
        const auto& script = view.GetOutputFor(in).scriptPubKey;
        const bool native = script.size() == 34 && script[1] == 32 &&
                            (script[0] == OP_2 || script[0] == OP_3);
        if (!witness && !native) continue;
        if (!witness || !native || script[0] != selected)
            return state.Invalid(false, REJECT_INVALID, "bad-dip360-envelope");
        const auto& w = in.scriptWitness.stack;
        uint256 keyID;
        CSHA256().Write(w[2].data(), 1).Write(w[1].data(), w[1].size()).Finalize(keyID.begin());
        if (CRYPTO_memcmp(keyID.begin(), &script[2], 32) != 0)
            return state.Invalid(false, REJECT_INVALID, "bad-dip360-commitment");
    }
    if (!witness) return true;
    Summary summary(tx, view);
    for (uint32_t i = 0; i < tx.vin.size(); ++i) {
        const auto& in = tx.vin[i];
        const auto& w = in.scriptWitness.stack;
        const auto* p = Scheme(w[2][0]);
        std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
            EVP_PKEY_new_raw_public_key_ex(nullptr, p->name, nullptr, w[1].data(), p->key), EVP_PKEY_free);
        std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        if (!key || !ctx || EVP_DigestVerifyInit_ex(ctx.get(), nullptr, nullptr, nullptr, nullptr,
                                                   key.get(), nullptr) != 1)
            return state.Error("DIP-360 provider unavailable");
        const uint256 d = summary.Digest(tx, i, view.GetOutputFor(in));
        const int rc = EVP_DigestVerify(ctx.get(), w[0].data(), p->sig, d.begin(), 32);
        if (rc < 0) return state.Error("DIP-360 provider error");
        if (rc != 1) return state.Invalid(false, REJECT_INVALID, "bad-dip360-signature");
    }
    // Limit the policy exception to fully verified, homogeneous native inputs.
    checkScripts = true;
    flags |= SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS;
    flags &= ~SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM;
    return true;
}

} // namespace dip360
#endif
