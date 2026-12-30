// Included once by wallet/rpcwallet.cpp in the isolated Regtest overlay.
#ifndef DOGECOIN_PQ_CUSTODY_H
#define DOGECOIN_PQ_CUSTODY_H

#include "crypto/common.h"
#include "pqdual.h"
#include "pqdip360.h"
#include "random.h"
#include "txmempool.h"

// Internal records are outside the 0..255 random-slot RPC namespace.
namespace pqregtest {
// Distinct wrapping-key ranges for each experimental native version.
constexpr uint32_t NATIVE_BASE = 0x01000000;
static uint32_t NativeBase()
{
    return NATIVE_BASE + (GetBoolArg("-pqdip360v2", false) ? 0U : 256U);
}

static bool NativeWalletEnabled()
{
    return dip360::Enabled() && !DualEnabled() && GetBoolArg("-pqwalletcustody", false);
}

// Two branches of 128 programs and a root/account binding, distinct
// from the random seed range and native HD root for both versions.
// One wrapping slot per height and native version, separate from roots.
static uint32_t NativeChainBase() { return NATIVE_BASE + 65536 + (NativeBase()-NATIVE_BASE)*32; }
constexpr size_t MAX_NATIVE_RECORD = 44 + 200000*72;
constexpr size_t NATIVE_INDEX_BYTES = 32 + 2*128*32;
constexpr uint32_t HD_ROOT = 256;
constexpr uint32_t HD_INDEX = 257;
constexpr uint32_t INDEX_SHARDS = 16;
constexpr uint32_t SHARD_PATHS = 4096 / INDEX_SHARDS;
constexpr size_t SHARD_BYTES = 4 + SHARD_PATHS * 32;
constexpr uint32_t INDEX_BANKS = 8;
// The first two banks and manual checkpoint slots are already on disk.
// Never move them when increasing capacity.
constexpr uint32_t CHECKPOINT_BASE = 290;
constexpr uint32_t CHECKPOINT_SLOTS = 2;
constexpr uint32_t SCAN_WORKERS = 4;
constexpr uint32_t CHECKPOINT_TOTAL = CHECKPOINT_SLOTS + SCAN_WORKERS;
constexpr uint32_t ORIGINAL_CHECKPOINTS = 4; // 290..293, before banks 2..7
constexpr uint32_t SLOT_END = HD_INDEX + 1 + INDEX_SHARDS*INDEX_BANKS + CHECKPOINT_TOTAL;
constexpr uint32_t PageSlot(uint32_t page)
{
    return HD_INDEX+1+page + (page >= 2*INDEX_SHARDS ? ORIGINAL_CHECKPOINTS : 0);
}
constexpr uint32_t CheckpointSlotID(uint32_t slot)
{
    return slot < ORIGINAL_CHECKPOINTS ? CHECKPOINT_BASE+slot
                                       : 390+(slot-ORIGINAL_CHECKPOINTS);
}
static_assert(PageSlot(31) == 289 && PageSlot(32) == 294 &&
              PageSlot(INDEX_BANKS*INDEX_SHARDS-1) == 389 &&
              CheckpointSlotID(3) == 293 && CheckpointSlotID(4) == 390 &&
              CheckpointSlotID(CHECKPOINT_TOTAL-1)+1 == SLOT_END, "Wallet slot layout");
// Four u32 fields, two 32-byte bindings and one u32 per possible height.
constexpr size_t CHECKPOINT_BYTES = 80 + 4096*4;
constexpr size_t MAX_HD_COINS = 10000;
constexpr size_t INDEX_BYTES = 4 + 4096 * 32;
}

// A random slot holds an EC scalar and an independent ML-DSA-44 seed.
// The reserved HD slot holds only a 32-byte profile-2 root.
// The wrapping key is specific to the wallet, network, format and slot.
// No caller receives vMasterKey. Only release plaintext after authentication.
bool CCryptoKeyStore::CryptRegtestSlot(bool seal, uint32_t slot, CKeyingMaterial& seed,
                                      std::vector<unsigned char>& record) const
{
    LOCK(cs_KeyStore);
    const bool nativeIndex = slot == pqregtest::NativeBase()+1024 &&
                             GetBoolArg("-pqdip360dynamic", false) && GetBoolArg("-pqhdwallet", false);
    const bool chain = slot > pqregtest::NativeChainBase() && slot <= pqregtest::NativeChainBase()+4096 &&
                       GetBoolArg("-pqhdwallet", false) && GetBoolArg("-pqdip360dynamic", false) &&
                       GetBoolArg("-pqdip360persist", false);
    const size_t chainBytes = seal ? seed.size() : (record.size() >= 28 ? record.size()-28 : 0);
    if (chain && (chainBytes < 44 || chainBytes > pqregtest::MAX_NATIVE_RECORD)) return false;
    const bool native = chain || nativeIndex || (slot >= pqregtest::NativeBase() && slot < pqregtest::NativeBase()+256) ||
                        (slot == pqregtest::NativeBase()+512 && GetBoolArg("-pqhdwallet", false));
    const bool index = slot >= pqregtest::HD_INDEX;
    const bool checkpoint = (slot >= pqregtest::CHECKPOINT_BASE &&
                             slot < pqregtest::CHECKPOINT_BASE+pqregtest::ORIGINAL_CHECKPOINTS) ||
                            slot >= pqregtest::CheckpointSlotID(pqregtest::ORIGINAL_CHECKPOINTS);
    const int size = chain ? int(chainBytes) : nativeIndex ? int(pqregtest::NATIVE_INDEX_BYTES) :
                     native ? 32 : checkpoint ? int(pqregtest::CHECKPOINT_BYTES) :
                     slot > pqregtest::HD_INDEX ? int(pqregtest::SHARD_BYTES) :
                     index ? int(pqregtest::INDEX_BYTES) : (slot == pqregtest::HD_ROOT ? 32 : 64);
    if (native) {
        if (!pqregtest::NativeWalletEnabled()) return false;
    } else if (!pqregtest::DualEnabled() || !GetBoolArg("-pqwalletcustody", false) ||
               (slot >= pqregtest::HD_ROOT && !GetBoolArg("-pqhdwallet", false)) ||
               (index && !pqregtest::MultiEnabled()) || slot >= pqregtest::SLOT_END) {
        return false;
    }
    if (!IsCrypted() || vMasterKey.size() != 32 ||
        (seal ? seed.size() != size_t(size) : (!seed.empty() || record.size() != size_t(size+28))))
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

    // Fixed encoding: 12-byte nonce | fixed-size ciphertext | 16-byte tag.
    if (seal) {
        record.resize(size+28);
        GetStrongRandBytes(record.data(), 12);
    }
    unsigned char* nonce = record.data();
    unsigned char* ciphertext = nonce + 12;
    unsigned char* tag = ciphertext + size;
    CKeyingMaterial plain(size);
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    int written = 0, final = 0;
    unsigned char tail[EVP_MAX_BLOCK_LENGTH];
    if (!ctx || EVP_CipherInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, key.data(), nonce, seal) != 1 ||
        EVP_CipherUpdate(ctx.get(), seal ? ciphertext : plain.data(), &written,
                         seal ? seed.data() : ciphertext, size) != 1 || written != size ||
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
static const char INDEX_MARKER[] = "DPQ-INDX-v1";
static const char CHECKPOINT_MARKER[] = "DPQ-SCAN-v1";
static_assert(sizeof(CHECKPOINT_MARKER) == sizeof(SLOT_MARKER), "Checkpoint prefix length");
static_assert(sizeof(INDEX_MARKER) == sizeof(SLOT_MARKER), "Record prefix length");
struct SealedSlot
{
    size_t size;
    Bytes record;

    const char* Marker() const
    {
        if (size == CHECKPOINT_BYTES+28) return CHECKPOINT_MARKER;
        return (size == NATIVE_INDEX_BYTES+28 || size == INDEX_BYTES+28 || size == SHARD_BYTES+28) ? INDEX_MARKER : SLOT_MARKER;
    }

    template<typename Stream> void Serialize(Stream& stream) const
    {
        WalletCheck(record.size() == size);
        stream.write(Marker(), sizeof(SLOT_MARKER));
        stream.write(reinterpret_cast<const char*>(record.data()), record.size());
    }

    template<typename Stream> void Unserialize(Stream& stream)
    {
        char marker[sizeof(SLOT_MARKER)];
        if (stream.size() != sizeof(marker) + size) throw std::ios_base::failure("Invalid slot length");
        stream.read(marker, sizeof(marker));
        if (memcmp(marker, Marker(), sizeof(marker))) throw std::ios_base::failure("Invalid slot version");
        record.resize(size);
        stream.read(reinterpret_cast<char*>(record.data()), record.size());
    }
};

class SlotDB : public CWalletDB
{
public:
    static size_t RecordSize(uint32_t slot)
    {
        return slot == HD_ROOT || slot >= NATIVE_BASE ? 60U : 92U;
    }

    SlotDB() : CWalletDB(pwalletMain->strWalletFile) {}

    void Store(uint32_t slot, const Bytes& record)
    {
        // Do not acknowledge a key until the non-overwriting insert commits
        // synchronously. The DB destructor aborts any unfinished transaction.
        activeTxn = bitdb.TxnBegin(DB_TXN_SYNC);
        const SealedSlot sealed{RecordSize(slot), record};
        WalletCheck(activeTxn && Write(std::make_pair(std::string("pqdual1"), slot), sealed, false));
        WalletCheck(TxnCommit());
        IncrementUpdateCounter();
    }

    void Load(uint32_t slot, Bytes& record)
    {
        SealedSlot sealed{RecordSize(slot), {}};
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
        InitPQ(seed);
        if (create) {
            WalletCheck(pwalletMain->CryptRegtestSlot(true, slot, seed, record));
            db.Store(slot, record);
        }
    }

    DualKey(const CKeyingMaterial& profile, uint32_t account, uint32_t branch, uint32_t index);

private:
    void InitPQ(CKeyingMaterial& seed)
    {
        WalletCheck(ec.IsValid() && seed.size() == 64);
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
    }

public:
    CScript Script() const
    {
        return DualScript(ToByteVector(KeyHash(pub)), ToByteVector(ec.GetPubKey().GetID()));
    }

    void Sign(CMutableTransaction& tx, const CTxOut& prev, unsigned int index = 0) const
    {
        WalletCheck(index < tx.vin.size() && tx.vin[index].scriptSig.empty() && Script() == prev.scriptPubKey);
        const CTransaction unsignedTx(tx);
        Bytes classical;
        const uint256 hash = SignatureHash(prev.scriptPubKey, unsignedTx, index, SIGHASH_ALL, prev.nValue, SIGVERSION_BASE);
        WalletCheck(ec.Sign(hash, classical) && ec.GetPubKey().Verify(hash, classical));
        classical.push_back(SIGHASH_ALL);
        const uint256 digest = DualDigest(unsignedTx, prev, classical, index);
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
        CScript& script = tx.vin[index].scriptSig;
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

// All signing paths must respect durable holds, even when the planner
// is disabled after a restart. Guard access with the wallet lock.
class InputDB : public CWalletDB
{
protected:
    // CDB::Exists conflates a database error with a missing key.
    template <typename K> bool Present(const K& key)
    {
        WalletCheck(pdb != nullptr);
        CDataStream bytes(SER_DISK, CLIENT_VERSION);
        bytes << key;
        Dbt data(bytes.data(), bytes.size());
        const int result = pdb->exists(activeTxn, &data, 0);
        WalletCheck(result == 0 || result == DB_NOTFOUND);
        return result == 0;
    }
    static std::pair<std::string, COutPoint> InputKey(const COutPoint& point)
    {
        return std::make_pair(std::string("pqinput1"), point);
    }

public:
    InputDB() : CWalletDB(pwalletMain->strWalletFile) {}
    bool Held(const COutPoint& point, uint256& owner)
    {
        AssertLockHeld(pwalletMain->cs_wallet);
        if (!Present(InputKey(point))) return false;
        WalletCheck(Read(InputKey(point), owner));
        return true;
    }
};

static UniValue SignToScript(const uint256& id, int32_t vout, const DualKey& source,
                             const CScript& destination, CAmount value, CAmount fee)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwalletMain->cs_wallet);
    CCoins coins;
    uint256 owner;
    if (!pcoinsTip->GetCoins(id, coins) || coins.IsCoinBase() || pwalletMain->IsLockedCoin(id, vout) ||
        InputDB().Held(COutPoint(id, vout), owner))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected confirmed unlocked non-coinbase input");
    {
        LOCK(mempool.cs);
        mempool.pruneSpent(id, coins);
    }
    if (!coins.IsAvailable(vout) || coins.vout[vout].nValue != value)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Unavailable input or amount mismatch");
    const CTxOut& prev = coins.vout[vout];
    if (source.Script() != prev.scriptPubKey || destination == prev.scriptPubKey)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Source or destination mismatch");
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
    LOCK(cs_nWalletUnlockTime);
    RequireCustody();
    const DualKey source(from);
    const CScript destination = DualKey(to).Script();
    if (dest != HexStr(destination))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Destination mismatch");
    return SignToScript(uint256S(txid), vout, source, destination, value, fee);
}

} // namespace pqregtest

#include "wallet/pqhdwallet.h"
#include "wallet/pqnative.h"

namespace pqregtest {

static void RegisterCustody(CRPCTable& table)
{
    RegisterNativeWallet(table);
    if (!CustodyEnabled()) return;
    RegisterHDWallet(table);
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
