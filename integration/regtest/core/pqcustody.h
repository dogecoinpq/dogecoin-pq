// Included once by wallet/rpcwallet.cpp in the isolated Regtest overlay.
#ifndef DOGECOIN_PQ_CUSTODY_H
#define DOGECOIN_PQ_CUSTODY_H

#include "crypto/common.h"
#include "pqdual.h"
#include "random.h"
#include "txmempool.h"

// A slot holds a compressed-key scalar and an independent ML-DSA-44 seed.
// The wrapping key is specific to the wallet, network, format and slot.
// No caller receives vMasterKey. Only release plaintext after authentication.
bool CCryptoKeyStore::CryptRegtestSlot(bool seal, uint32_t slot, CKeyingMaterial& seed,
                                      std::vector<unsigned char>& record) const
{
    LOCK(cs_KeyStore);
    if (!pqregtest::DualEnabled() || !GetBoolArg("-pqwalletcustody", false) ||
        !IsCrypted() || vMasterKey.size() != 32 || slot > 255 ||
        (seal ? seed.size() != 64 : (!seed.empty() || record.size() != 92)))
        return false;
    static const unsigned char domain[] = "dogecoin-pq:regtest:wallet-slot:v1";
    unsigned char label[sizeof(domain) + 4];
    std::copy(domain, domain + sizeof(domain), label);
    WriteBE32(label + sizeof(domain), slot);
    CKeyingMaterial key(32);
    size_t len = 0;
    if (!EVP_Q_mac(nullptr, "HMAC", nullptr, "SHA256", nullptr, vMasterKey.data(), vMasterKey.size(),
                   label, sizeof(label), key.data(), key.size(), &len) || len != key.size())
        return false;

    // Fixed encoding: 12-byte random nonce | 64-byte ciphertext | 16-byte tag.
    if (seal) {
        record.resize(92);
        GetStrongRandBytes(record.data(), 12);
    }
    unsigned char* nonce = record.data();
    unsigned char* ciphertext = nonce + 12;
    unsigned char* tag = ciphertext + 64;
    CKeyingMaterial plain(64);
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    int written = 0, final = 0;
    unsigned char tail[EVP_MAX_BLOCK_LENGTH];
    if (!ctx || EVP_CipherInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, key.data(), nonce, seal) != 1 ||
        EVP_CipherUpdate(ctx.get(), seal ? ciphertext : plain.data(), &written,
                         seal ? seed.data() : ciphertext, 64) != 1 || written != 64 ||
        (!seal && EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, 16, tag) != 1) ||
        EVP_CipherFinal_ex(ctx.get(), tail, &final) != 1 || final != 0)
        return false;
    if (seal) return EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, 16, tag) == 1;
    seed.swap(plain);
    return true;
}

namespace pqregtest {

static bool CustodyEnabled()
{
    return DualEnabled() && GetBoolArg("-pqwalletcustody", false);
}

static void RequireCustody()
{
    AssertLockHeld(cs_nWalletUnlockTime);
    if (!pwalletMain->IsCrypted())
        throw JSONRPCError(RPC_WALLET_WRONG_ENC_STATE, "Encrypted wallet required");
    EnsureWalletIsUnlocked();
    if (nWalletUnlockTime <= GetTime())
        throw JSONRPCError(RPC_WALLET_UNLOCK_NEEDED, "Wallet unlock expired");
}

static void WalletCheck(bool ok)
{
    if (!ok) throw JSONRPCError(RPC_WALLET_ERROR, "Dual wallet operation failed");
}

static uint32_t Slot(const UniValue& number)
{
    int32_t slot;
    if (!number.isNum() || !ParseInt32(number.getValStr(), &slot) || slot < 0 || slot > 255)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected integer slot 0..255");
    return slot;
}

// This is the entire DB value. Reject extra bytes and lengths controlled by
// the file before allocating. The slot index is bound by the wrapping key.
static const char SLOT_MARKER[] = "DPQ-SLOT-v1";
struct SealedSlot
{
    Bytes record;

    template<typename Stream> void Serialize(Stream& stream) const
    {
        WalletCheck(record.size() == 92);
        stream.write(SLOT_MARKER, sizeof(SLOT_MARKER));
        stream.write(reinterpret_cast<const char*>(record.data()), record.size());
    }

    template<typename Stream> void Unserialize(Stream& stream)
    {
        char marker[sizeof(SLOT_MARKER)];
        if (stream.size() != sizeof(marker) + 92) throw std::ios_base::failure("Invalid slot length");
        stream.read(marker, sizeof(marker));
        if (memcmp(marker, SLOT_MARKER, sizeof(marker))) throw std::ios_base::failure("Invalid slot version");
        record.resize(92);
        stream.read(reinterpret_cast<char*>(record.data()), record.size());
    }
};

class SlotDB : public CWalletDB
{
public:
    SlotDB() : CWalletDB(pwalletMain->strWalletFile) {}

    void Store(uint32_t slot, const Bytes& record)
    {
        // Do not acknowledge a key until the non-overwriting insert commits
        // synchronously. The DB destructor aborts any unfinished transaction.
        activeTxn = bitdb.TxnBegin(DB_TXN_SYNC);
        WalletCheck(activeTxn && Write(std::make_pair(std::string("pqdual1"), slot), SealedSlot{record}, false));
        WalletCheck(TxnCommit());
    }

    void Load(uint32_t slot, Bytes& record)
    {
        SealedSlot sealed;
        WalletCheck(Read(std::make_pair(std::string("pqdual1"), slot), sealed));
        record.swap(sealed.record);
    }
};

struct DualKey
{
    CKey ec;
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> pq{nullptr, EVP_PKEY_free};
    PublicKey pub;

    explicit DualKey(uint32_t slot, bool create = false)
    {
        RequireCustody();
        CKeyingMaterial seed;
        Bytes record;
        SlotDB db;
        if (create) {
            ec.MakeNewKey(true);
            seed.resize(64);
            std::copy(ec.begin(), ec.end(), seed.begin());
            GetStrongRandBytes(seed.data() + 32, 32);
        } else {
            db.Load(slot, record);
            WalletCheck(pwalletMain->CryptRegtestSlot(false, slot, seed, record));
            ec.Set(seed.begin(), seed.begin()+32, true);
        }
        WalletCheck(ec.IsValid());
        OSSL_PARAM params[] = {
            OSSL_PARAM_construct_octet_string("seed", seed.data()+32, 32),
            OSSL_PARAM_construct_end()
        };
        std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx(
            EVP_PKEY_CTX_new_from_name(nullptr, "ML-DSA-44", nullptr), EVP_PKEY_CTX_free);
        EVP_PKEY* raw = nullptr;
        WalletCheck(ctx && EVP_PKEY_keygen_init(ctx.get()) == 1 &&
                    EVP_PKEY_CTX_set_params(ctx.get(), params) == 1 && EVP_PKEY_generate(ctx.get(), &raw) == 1);
        pq.reset(raw);
        size_t n = pub.size();
        WalletCheck(EVP_PKEY_get_raw_public_key(pq.get(), pub.data(), &n) == 1 && n == pub.size());
        if (create) {
            WalletCheck(pwalletMain->CryptRegtestSlot(true, slot, seed, record));
            db.Store(slot, record);
        }
    }

    CScript Script() const
    {
        return DualScript(ToByteVector(KeyHash(pub)), ToByteVector(ec.GetPubKey().GetID()));
    }

    void Sign(CMutableTransaction& tx, const CTxOut& prev) const
    {
        const CTransaction unsignedTx(tx);
        Bytes classical;
        const uint256 hash = SignatureHash(prev.scriptPubKey, unsignedTx, 0, SIGHASH_ALL, prev.nValue, SIGVERSION_BASE);
        WalletCheck(ec.Sign(hash, classical) && ec.GetPubKey().Verify(hash, classical));
        classical.push_back(SIGHASH_ALL);
        const uint256 digest = DualDigest(unsignedTx, prev, classical);
        unsigned char context[] = "dogecoin-pq:dual:regtest:v1";
        OSSL_PARAM params[] = {
            OSSL_PARAM_construct_octet_string("context-string", context, sizeof(context)-1),
            OSSL_PARAM_construct_end()
        };
        Signature sig;
        size_t n = sig.size();
        std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        WalletCheck(ctx && EVP_DigestSignInit_ex(ctx.get(), nullptr, nullptr, nullptr, nullptr, pq.get(), params) == 1 &&
                    EVP_DigestSign(ctx.get(), sig.data(), &n, digest.begin(), 32) == 1 && n == sig.size() &&
                    Verify44(pub, sig, digest) == Verdict::Valid);
        CScript& script = tx.vin[0].scriptSig;
        script << classical << ToByteVector(ec.GetPubKey());
        for (const auto& data : {ToByteVector(sig), ToByteVector(pub)}) {
            for (size_t off = 0; off < data.size(); off += 520)
                script << Bytes(data.begin()+off, data.begin()+std::min(off+520, data.size()));
        }
    }
};

static UniValue WalletSlot(const JSONRPCRequest& request, bool create)
{
    if (!CustodyEnabled() || !EnsureWalletIsAvailable(request.fHelp))
        throw JSONRPCError(RPC_METHOD_NOT_FOUND, "Wallet custody unavailable");
    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(create ? "createdualkey slot" : "getdualkeyscript slot");
    const uint32_t slot = Slot(request.params[0]);
    LOCK2(cs_main, pwalletMain->cs_wallet);
    LOCK(cs_nWalletUnlockTime);
    const CScript script = DualKey(slot, create).Script();
    // Verify the authenticated record independently before returning a funding target.
    if (create) WalletCheck(DualKey(slot).Script() == script);
    return HexStr(script);
}

static UniValue CreateDualKey(const JSONRPCRequest& request) { return WalletSlot(request, true); }
static UniValue GetDualKeyScript(const JSONRPCRequest& request) { return WalletSlot(request, false); }

// Narrow self-transfer only. No caller-supplied digests, arbitrary scripts,
// implicit fee calculation, automatic coin selection, reservation or relay.
static UniValue SignDualTransfer(const JSONRPCRequest& request)
{
    if (!CustodyEnabled() || !EnsureWalletIsAvailable(request.fHelp))
        throw JSONRPCError(RPC_METHOD_NOT_FOUND, "Wallet custody unavailable");
    if (request.fHelp || request.params.size() != 7)
        throw std::runtime_error("signdualtransfer txid vout slot destination_slot destination_script input_koinu fee_koinu");
    RPCTypeCheck(request.params, {UniValue::VSTR, UniValue::VNUM, UniValue::VNUM, UniValue::VNUM,
                                  UniValue::VSTR, UniValue::VNUM, UniValue::VNUM});
    const std::string txid = request.params[0].get_str();
    const uint32_t from = Slot(request.params[2]), to = Slot(request.params[3]);
    const std::string dest = request.params[4].get_str();
    int32_t vout;
    CAmount value, fee;
    if (txid.size() != 64 || !IsHex(txid) || from == to || dest.size() != 136 || !IsHex(dest) ||
        !ParseInt32(request.params[1].getValStr(), &vout) || vout < 0 ||
        !ParseInt64(request.params[5].getValStr(), &value) || !MoneyRange(value) ||
        !ParseInt64(request.params[6].getValStr(), &fee) || fee <= 0 || fee >= value || fee > maxTxFee)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid dual transfer parameters");

    LOCK2(cs_main, pwalletMain->cs_wallet);
    const uint256 id = uint256S(txid);
    CCoins coins;
    if (!pcoinsTip->GetCoins(id, coins) || coins.IsCoinBase() || pwalletMain->IsLockedCoin(id, vout))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected confirmed unlocked non-coinbase input");
    {
        LOCK(mempool.cs);
        mempool.pruneSpent(id, coins);
    }
    if (!coins.IsAvailable(vout) || coins.vout[vout].nValue != value)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Unavailable input or amount mismatch");
    const CTxOut& prev = coins.vout[vout];
    LOCK(cs_nWalletUnlockTime);
    const DualKey source(from);
    const CScript destination = DualKey(to).Script();
    if (source.Script() != prev.scriptPubKey || dest != HexStr(destination) || destination == prev.scriptPubKey)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Slot or destination mismatch");
    CMutableTransaction tx;
    tx.nVersion = 2;
    tx.vin.emplace_back(COutPoint(id, vout));
    tx.vout.emplace_back(value - fee, destination);
    if (tx.vout[0].IsDust(CWallet::discardThreshold))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Output below wallet discard threshold");
    RequireCustody();
    source.Sign(tx, prev);
    return EncodeHexTx(tx);
}

static void RegisterCustody(CRPCTable& table)
{
    if (!CustodyEnabled()) return;
    static const CRPCCommand commands[] = {
        {"regtest", "createdualkey", &CreateDualKey, false, {"slot"}},
        {"regtest", "getdualkeyscript", &GetDualKeyScript, true, {"slot"}},
        {"regtest", "signdualtransfer", &SignDualTransfer, false,
         {"txid", "vout", "slot", "destination_slot", "destination_script", "input_koinu", "fee_koinu"}}
    };
    for (const auto& command : commands) table.appendCommand(command.name, &command);
}

} // namespace pqregtest
#endif
