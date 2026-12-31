// Opt-in disposable Regtest wallet. No seed import, export or automatic relay on preview.
#ifndef DOGECOIN_PQ_NATIVE_HD_H
#define DOGECOIN_PQ_NATIVE_HD_H

#include <functional>
#include <future>
#include <tuple>
#include <thread>
#include <mutex>
#include <atomic>

namespace pqregtest {
namespace nativehd {
constexpr uint32_t WINDOW = 16;
constexpr uint32_t RANGE = 128;
static bool Dynamic() { return GetBoolArg("-pqdip360dynamic", false); }
static bool Persistent() { return Dynamic() && GetBoolArg("-pqdip360persist", false); }
static bool Large() { return Dynamic() && GetBoolArg("-pqdip360scale", false); }
static uint32_t Limit() { return Dynamic() ? RANGE : WINDOW; }
static const std::string ALPHABET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

static uint32_t Step(uint32_t sum, uint8_t symbol)
{
    static const uint32_t gen[] = {0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3};
    const uint32_t high = sum >> 25;
    sum = ((sum & 0x1ffffff) << 5) ^ symbol;
    for (int i = 0; i < 5; ++i)
        if (high & (1U << i)) sum ^= gen[i];
    return sum;
}

static std::string Address(const CScript& script)
{
    WalletCheck(script.size() == 34 && script[0] == NativeOpcode() && script[1] == 32);
    const std::string hrp = "rdpq";
    uint32_t sum = 1;
    for (auto c : hrp) sum = Step(sum, c >> 5);
    sum = Step(sum, 0);
    for (auto c : hrp) sum = Step(sum, c & 31);
    std::string addr = hrp + "1";
    auto word = [&](uint8_t n) { addr += ALPHABET[n]; sum = Step(sum, n); };
    word(script[0] - 0x50);
    unsigned acc = 0, bits = 0;
    for (size_t i = 2; i < script.size(); ++i) {
        acc = (acc << 8) | script[i];
        bits += 8;
        while (bits >= 5) { bits -= 5; word((acc >> bits) & 31); }
    }
    word((acc << (5-bits)) & 31);
    for (int i = 0; i < 6; ++i) sum = Step(sum, 0);
    sum ^= 0x2bc830a3;
    for (int shift = 25; shift >= 0; shift -= 5) addr += ALPHABET[(sum >> shift) & 31];
    return addr;
}

static CScript Decode(std::string addr)
{
    const char* error = "Invalid native Regtest address";
    PlanCheck(addr.size() == 64, error);
    bool upper = false, lower = false;
    for (auto& c : addr) {
        if (c >= 'a' && c <= 'z') lower = true;
        if (c >= 'A' && c <= 'Z') { upper = true; c += 'a'-'A'; }
    }
    PlanCheck(!(upper && lower), error);
    Bytes program;
    unsigned acc = 0, bits = 0;
    for (size_t i = 6; i < 58; ++i) {
        const size_t n = ALPHABET.find(addr[i]);
        PlanCheck(n < 32, error);
        acc = (acc << 5) | n;
        bits += 5;
        if (bits >= 8) { bits -= 8; program.push_back((acc >> bits) & 255); }
    }
    const CScript script = CScript() << opcodetype(NativeOpcode()) << program;
    // Canonical re-encoding checks HRP, separator, selected version, padding and Bech32m.
    PlanCheck(Address(script) == addr && program != Bytes(32, 0), error);
    return script;
}

static void CheckID(const UniValue& value, const uint256& id)
{
    PlanCheck(value.isStr() && value.get_str().size() == 64 && IsHex(value.get_str()) &&
              CRYPTO_memcmp(ParseHex(value.get_str()).data(), id.begin(), 32) == 0, "Native ID mismatch");
}

class Account
{
    CKeyingMaterial root;
public:
    const uint32_t number;
    explicit Account(const UniValue& value) : number(PathNumber(value))
    {
        RequireCustody();
        Bytes record;
        SlotDB().Load(NativeBase()+512, record);
        WalletCheck(pwalletMain->CryptRegtestSlot(false, NativeBase()+512, root, record));
    }

    CKeyingMaterial Child(HDPosition path) const
    {
        PlanCheck(path.branch <= 1 && path.index < Limit(), "Outside native account window");
        CKeyingMaterial seed(32);
        WalletCheck(NativeComponent(root.data(), NativeOpcode()-0x50, number, path.branch, path.index, seed.data()));
        return seed;
    }

    uint256 Marker(const CScript& script) const
    {
        static const unsigned char domain[] = "dogecoin-pq:regtest:dip360-used:v1";
        Bytes msg(domain, domain+sizeof(domain));
        msg.insert(msg.end(), script.begin(), script.end());
        uint256 id;
        size_t n = 0;
        WalletCheck(EVP_Q_mac(nullptr, "HMAC", nullptr, "SHA256", nullptr, root.data(), root.size(),
                              msg.data(), msg.size(), id.begin(), 32, &n) && n == 32);
        return id;
    }

    // Local DB identifiers are scoped to this root and account. Store no
    // raw outpoints, plan IDs or destination scripts in reservation records.
    uint256 Token(const char* label, const uint256& id, uint32_t index = 0) const
    {
        CDataStream data(SER_GETHASH, 0);
        data << std::string(label) << number << id << index;
        static const unsigned char domain[] = "dogecoin-pq:regtest:dip360-state:v1";
        Bytes msg(domain, domain+sizeof(domain));
        msg.insert(msg.end(), data.begin(), data.end());
        uint256 key;
        size_t len = 0;
        WalletCheck(EVP_Q_mac(nullptr, "HMAC", nullptr, "SHA256", nullptr, root.data(), root.size(),
                              msg.data(), msg.size(), key.begin(), 32, &len) && len == 32);
        return key;
    }
};

class ChangeDB : public InputDB
{
    struct Holds {
        std::vector<uint256> tokens;
        uint256 anchor;
        uint32_t height = 0, ttl = 0;
        template <typename Stream> void Serialize(Stream& s) const
        {
            s << tokens;
            // Preserve the exact encoding for existing indefinite holds.
            if (ttl) s << anchor << height << ttl;
        }
        template <typename Stream> void Unserialize(Stream& s)
        {
            const uint64_t n = ReadCompactSize(s);
            WalletCheck(n && n <= 8);
            tokens.resize(n);
            for (auto& token : tokens) s >> token;
            if (!s.empty()) {
                s >> anchor >> height >> ttl;
                WalletCheck(!anchor.IsNull() && height <= 4096 && ttl && ttl <= 144 && s.empty());
            }
        }
    };
    using Key = std::pair<std::string,uint256>;
    static Key Page(const uint256& id) { return {"dpqpage1", id}; }
    static Key Mark(const uint256& id) { return {"dpqchange1", id}; }
    static Key LockKey(const uint256& id) { return {"dpqhold1", id}; }
    static Key EpochKey(const uint256& id) { return {"dpqepoch1", id}; }
    static Key PlanKey(const uint256& id) { return {"dpqintent1", id}; }
    void Begin()
    {
        activeTxn = bitdb.TxnBegin(DB_TXN_SYNC);
        WalletCheck(activeTxn);
    }
    void Commit()
    {
        WalletCheck(TxnCommit());
        IncrementUpdateCounter();
    }
public:
    bool LoadPage(const uint256& id, CKeyingMaterial& page)
    {
        if (!Present(Page(id))) return false;
        SealedSlot sealed{NATIVE_INDEX_BYTES+28, {}};
        WalletCheck(Read(Page(id), sealed) &&
                    pwalletMain->CryptRegtestSlot(false, NativeBase()+1024, page, sealed.record) &&
                    page.size() == NATIVE_INDEX_BYTES && CRYPTO_memcmp(page.data(), id.begin(), 32) == 0);
        return true;
    }
    void SavePage(const uint256& id, CKeyingMaterial& page)
    {
        SealedSlot sealed{NATIVE_INDEX_BYTES+28, {}};
        WalletCheck(pwalletMain->CryptRegtestSlot(true, NativeBase()+1024, page, sealed.record));
        Begin();
        WalletCheck(Write(Page(id), sealed));
        Commit();
    }
    void ClearPage(const uint256& id)
    {
        Begin();
        WalletCheck(Erase(Page(id)));
        Commit();
    }
    bool Used(const uint256& id) { return Present(Mark(id)); }
    void Burn(const std::vector<uint256>& ids)
    {
        Begin();
        for (const auto& id : ids)
            if (!Used(id)) WalletCheck(Write(Mark(id), uint8_t(1), false));
        Commit();
    }
    uint256 Epoch(const uint256& id)
    {
        uint256 epoch;
        if (Present(EpochKey(id))) WalletCheck(Read(EpochKey(id), epoch) && !epoch.IsNull());
        return epoch;
    }
    bool HeldByOther(const uint256& id, const uint256& owner)
    {
        if (!Present(LockKey(id))) return false;
        uint256 stored;
        WalletCheck(Read(LockKey(id), stored) && !stored.IsNull());
        return owner.IsNull() || CRYPTO_memcmp(owner.begin(), stored.begin(), 32) != 0;
    }
    bool Reserved(const uint256& owner) { return Present(PlanKey(owner)); }
    // Anchor loss suspends automatic release even on a longer replacement
    // branch. Rotate every input epoch atomically at observed expiration.
    std::string Reconcile(const uint256& owner)
    {
        AssertLockHeld(cs_main);
        Holds holds;
        WalletCheck(Read(PlanKey(owner), holds));
        if (!holds.ttl) return "indefinite";
        const auto* block = chainActive[holds.height];
        if (!block || block->GetBlockHash() != holds.anchor) return "reorg_review";
        if (chainActive.Height() < int(holds.height+holds.ttl)) return "active";
        Release(owner);
        return "expired";
    }
    // Check both sides before releasing anything. A spent or pending
    // input no longer appears in a spendable-coin scan, so enumerate the
    // wallet's native records independently of the currently viewed account.
    using Locks = std::map<uint256, uint256>;
    static constexpr size_t MAX_PLANS = 4096;
    template <typename Visit>
    void Scan(const std::string& name, Visit visit)
    {
        CDataStream prefix(SER_DISK, CLIENT_VERSION);
        prefix << name;
        CDataStream key(prefix), value(SER_DISK, CLIENT_VERSION);
        auto close = [](Dbc* c) { c->close(); };
        std::unique_ptr<Dbc, decltype(close)> cursor(GetCursor(), close);
        WalletCheck(bool(cursor));
        bool seek = true;
        for (;;) {
            int rc = ReadAtCursor(cursor.get(), key, value, seek);
            if (rc == DB_NOTFOUND) return;
            WalletCheck(rc == 0);
            if (key.size() < prefix.size() ||
                !std::equal(prefix.begin(), prefix.end(), key.begin())) return;
            WalletCheck(key.size() == prefix.size()+32);
            key.ignore(prefix.size());
            uint256 id;
            key >> id;
            WalletCheck(!id.IsNull());
            visit(id, value);
            seek = false;
        }
    }
    Locks Sweep(size_t& expired, size_t& remaining, size_t& commits)
    {
        AssertLockHeld(cs_main);
        AssertLockHeld(pwalletMain->cs_wallet);
        commits = 0;
        Locks held;
        std::vector<uint256> due;
        size_t plans = 0, links = 0;
        Scan("dpqintent1", [&](const uint256& owner, CDataStream& value) {
            WalletCheck(++plans <= MAX_PLANS && value.size() >= 33 && value.size() <= 1+8*32+40);
            Holds h;
            value >> h;
            for (const auto& id : h.tokens)
                WalletCheck(!id.IsNull() && held.emplace(id, owner).second);
            if (h.ttl && chainActive.Height() >= int(h.height+h.ttl) &&
                chainActive[h.height]->GetBlockHash() == h.anchor) due.push_back(owner);
        });
        Scan("dpqhold1", [&](const uint256& id, CDataStream& value) {
            WalletCheck(value.size() == 32);
            uint256 owner;
            value >> owner;
            const auto i = held.find(id);
            WalletCheck(value.empty() && i != held.end() &&
                        CRYPTO_memcmp(owner.begin(), i->second.begin(), 32) == 0);
            ++links;
        });
        WalletCheck(links == held.size());
        // Close both cursors before beginning any synchronous write.
        // Bound each synchronous transaction. A failed batch rolls back
        // together. Earlier batches remain committed and safe to rescan.
        for (size_t pos = 0; pos < due.size(); pos += 64) {
            Begin();
            for (size_t i = pos; i < std::min(pos+64, due.size()); ++i)
                ReleaseInTransaction(due[i], &held);
            Commit();
            ++commits;
        }
        expired = due.size();
        remaining = plans-expired;
        return held;
    }
    void Hold(const uint256& owner, const std::vector<uint256>& tokens, uint32_t ttl)
    {
        Begin();
        WalletCheck(!owner.IsNull() && !tokens.empty() && tokens.size() <= 8);
        PlanCheck(!Reserved(owner), "Payment already reserved");
        for (const auto& token : tokens) WalletCheck(Write(LockKey(token), owner, false));
        Holds holds;
        holds.tokens = tokens;
        if (ttl) {
            holds.anchor = chainActive.Tip()->GetBlockHash();
            holds.height = chainActive.Height();
            holds.ttl = ttl;
        }
        WalletCheck(Write(PlanKey(owner), holds, false));
        Commit();
    }
    void Release(const uint256& owner)
    {
        Begin();
        ReleaseInTransaction(owner, nullptr);
        Commit();
    }
private:
    void ReleaseInTransaction(const uint256& owner, Locks* snapshot)
    {
        WalletCheck(activeTxn != nullptr);
        PlanCheck(Reserved(owner), "Unknown native reservation");
        Holds holds;
        WalletCheck(Read(PlanKey(owner), holds));
        for (const auto& token : holds.tokens) {
            WalletCheck(Present(LockKey(token)) && !HeldByOther(token, owner) && Erase(LockKey(token)));
            if (snapshot) WalletCheck(snapshot->erase(token) == 1);
            // A cancelled preview cannot release or sign a later identical intent.
            uint256 epoch;
            GetStrongRandBytes(epoch.begin(), 32);
            WalletCheck(!epoch.IsNull() && Write(EpochKey(token), epoch));
        }
        WalletCheck(Erase(PlanKey(owner)));
    }
};

static uint256 ReadPlan(const UniValue& value)
{
    PlanCheck(value.isStr() && value.get_str().size() == 64 && IsHex(value.get_str()), "Expected plan ID");
    const auto bytes = ParseHex(value.get_str());
    uint256 id;
    std::copy(bytes.begin(), bytes.end(), id.begin());
    return id;
}

static UniValue Init(const JSONRPCRequest& r)
{
    NativeRequest(r, 0, "initdip360hd");
    LOCK2(pwalletMain->cs_wallet, cs_nWalletUnlockTime);
    RequireCustody();
    CKeyingMaterial root(32);
    GetStrongRandBytes(root.data(), 32);
    Bytes record;
    WalletCheck(pwalletMain->CryptRegtestSlot(true, NativeBase()+512, root, record));
    SlotDB().Store(NativeBase()+512, record);
    Bytes stored;
    CKeyingMaterial restored;
    SlotDB().Load(NativeBase()+512, stored);
    WalletCheck(pwalletMain->CryptRegtestSlot(false, NativeBase()+512, restored, stored) &&
                restored.size() == root.size() && CRYPTO_memcmp(restored.data(), root.data(), root.size()) == 0);
    return UniValue(true);
}

static UniValue Recipient(const JSONRPCRequest& r)
{
    NativeRequest(r, 3, "getdip360hdrecipient account branch index");
    LOCK2(pwalletMain->cs_wallet, cs_nWalletUnlockTime);
    Account account(r.params[0]);
    // Keep the original read-only lookup contract. Higher addresses are
    // issued durably, never by jumping directly to an unrecorded path.
    HDPosition path{PathNumber(r.params[1]), PathNumber(r.params[2])};
    const CScript script = NativeKey(account.Child(path)).Script();
    PlanCheck(path.index < WINDOW || ChangeDB().Used(account.Marker(script)), "Use sequential native issuance");
    UniValue out(UniValue::VOBJ);
    out.pushKV("address", Address(script));
    out.pushKV("script", HexStr(script));
    out.pushKV("recipient_id", HexStr(NativeID(script)));
    return out;
}

// Private challenge response for a locally reviewed v3 receive path.
static UniValue ProveUpgrade(const JSONRPCRequest& r)
{
    NativeRequest(r, 5, "provedip360upgrade account index role plan_id nonce");
    LOCK2(pwalletMain->cs_wallet, cs_nWalletUnlockTime);
    Account account(r.params[0]);
    const uint32_t index = PathNumber(r.params[1]);
    const uint32_t role = PathNumber(r.params[2]);
    const uint256 plan = ReadPlan(r.params[3]), nonce = ReadPlan(r.params[4]);
    PlanCheck(Dynamic() && NativeOpcode() == OP_3 && index < RANGE && (role == 1 || role == 2) &&
              !plan.IsNull() && !nonce.IsNull(), "Invalid upgrade challenge");
    return NativeKey(account.Child({0, index})).UpgradeProof(role, plan, nonce);
}

// Only deterministic programs are cached. The active chain, mempool,
// wallet locks and durable change markers remain authoritative.
static UniValue Index(const JSONRPCRequest& r, bool clear)
{
    NativeRequest(r, 1, clear ? "cleardip360index account" : "indexdip360hd account");
    LOCK2(pwalletMain->cs_wallet, cs_nWalletUnlockTime);
    Account account(r.params[0]);
    const auto id = account.Token("page", uint256());
    ChangeDB db;
    if (clear) {
        db.ClearPage(id);
        return UniValue(true);
    }
    static_assert(NATIVE_INDEX_BYTES == 32+2*RANGE*32, "Native page layout");
    CKeyingMaterial page(id.begin(), id.end());
    page.reserve(NATIVE_INDEX_BYTES);
    for (uint32_t branch : {0U, 1U}) {
        for (uint32_t i = 0; i < RANGE; ++i) {
            const auto script = NativeKey(account.Child({branch, i})).Script();
            WalletCheck(script.size() == 34 && script[0] == NativeOpcode() && script[1] == 32);
            page.insert(page.end(), script.begin()+2, script.end());
        }
    }
    RequireCustody();
    db.SavePage(id, page);
    return UniValue(int64_t(2*RANGE));
}

static UniValue BuildPage(const JSONRPCRequest& r) { return Index(r, false); }
static UniValue ClearPage(const JSONRPCRequest& r) { return Index(r, true); }

struct Coin
{
    COutPoint point;
    CTxOut prev;
    HDPosition path;
};

// This index contains only public matches for the active native version.
// Never retain account membership, availability, wallet keys or mempool data.
// All reads and updates are serialized by cs_main.
using History = std::map<CScript, std::vector<COutPoint>>;
static void Observe(History& history, const CTransaction& tx, bool pending, size_t& total)
{
    for (unsigned i = 0; i < tx.vout.size(); ++i) {
        const auto& script = tx.vout[i].scriptPubKey;
        if (script.size() != 34 || script[0] != NativeOpcode() || script[1] != 32) continue;
        WalletCheck(++total <= (Large() ? 200000U : 100000U));
        auto& points = history[script];
        if (!pending && !tx.IsCoinBase()) points.emplace_back(tx.GetHash(), i);
    }
}

struct IndexedBlock
{
    uint256 hash;
    uint64_t bytes;
    size_t total;
    History matches;
};

// One sealed value per block. Bound the outer record before allocating
// and authenticate it before interpreting counts or constructing scripts.
struct ChainRecord
{
    Bytes data;
    template <typename Stream> void Serialize(Stream& s) const
    {
        s.write("DPQ-BLK-v1", 10);
        s.write(reinterpret_cast<const char*>(data.data()), data.size());
    }
    template <typename Stream> void Unserialize(Stream& s)
    {
        char tag[10];
        s.read(tag, sizeof(tag));
        WalletCheck(!memcmp(tag, "DPQ-BLK-v1", 10) && s.size() >= 44+28 && s.size() <= MAX_NATIVE_RECORD+28);
        data.resize(s.size());
        s.read(reinterpret_cast<char*>(data.data()), data.size());
    }
};

class ChainDB : public InputDB
{
    static std::pair<std::string, uint32_t> Key(int h) { return {"dpqblock1", NativeChainBase()+h}; }
public:
    bool Load(int h, IndexedBlock& entry)
    {
        if (!Present(Key(h))) return false;
        ChainRecord sealed;
        CKeyingMaterial plain;
        WalletCheck(Read(Key(h), sealed) &&
                    pwalletMain->CryptRegtestSlot(false, NativeChainBase()+h, plain, sealed.data));
        CDataStream s(SER_DISK, CLIENT_VERSION);
        s.write(reinterpret_cast<const char*>(plain.data()), plain.size());
        uint256 hash;
        uint32_t bytes, total, scripts;
        s >> hash >> bytes >> total >> scripts;
        if (hash != entry.hash) return false;
        WalletCheck(bytes && scripts <= total && total <= 200000 && scripts <= s.size()/36);
        entry.bytes = bytes;
        entry.total = total;
        size_t points = 0;
        for (uint32_t i = 0; i < scripts; ++i) {
            Bytes program(32);
            s.read(reinterpret_cast<char*>(program.data()), 32);
            CScript script;
            script << opcodetype(NativeOpcode()) << program;
            uint32_t count;
            s >> count;
            points += count;
            WalletCheck(points <= total && count <= s.size()/36);
            auto inserted = entry.matches.emplace(script, std::vector<COutPoint>(count));
            WalletCheck(inserted.second);
            for (auto& point : inserted.first->second) s >> point;
        }
        WalletCheck(s.empty());
        return true;
    }
    void Store(int h, const IndexedBlock& entry)
    {
        CDataStream s(SER_DISK, CLIENT_VERSION);
        s << entry.hash << uint32_t(entry.bytes) << uint32_t(entry.total) << uint32_t(entry.matches.size());
        for (const auto& item : entry.matches) {
            s.write(reinterpret_cast<const char*>(&item.first[2]), 32);
            s << uint32_t(item.second.size());
            for (const auto& point : item.second) s << point;
        }
        CKeyingMaterial plain(s.begin(), s.end());
        ChainRecord sealed;
        WalletCheck(pwalletMain->CryptRegtestSlot(true, NativeChainBase()+h, plain, sealed.data));
        WalletCheck(Write(Key(h), sealed));
        IncrementUpdateCounter();
    }
    void Clear()
    {
        AssertLockHeld(pwalletMain->cs_wallet);
        // Bound the lock footprint even when all 4096 slots are present.
        // An interrupted clear can be retried from the first height.
        for (int first = 1; first <= 4096; first += 64) {
            try {
                for (int h = first; h < first+64; ++h) {
                    if (!Present(Key(h))) continue;
                    if (!activeTxn) {
                        activeTxn = bitdb.TxnBegin(DB_TXN_SYNC);
                        WalletCheck(activeTxn);
                    }
                    WalletCheck(Erase(Key(h)));
                }
                if (activeTxn) {
                    WalletCheck(TxnCommit());
                    IncrementUpdateCounter();
                }
            } catch (...) {
                if (activeTxn) TxnAbort();
                throw;
            }
        }
    }
};

static std::vector<IndexedBlock>& BlockIndex()
{
    AssertLockHeld(cs_main);
    static std::vector<IndexedBlock> blocks;
    return blocks;
}

// Public scripts and confirmed outpoints only. The block index owns
// invalidation, including a disconnect followed by a failed disk read.
struct PublicPrefix
{
    History entries;
    // Count blocks, including coinbase-only matches with no outpoints.
    std::map<CScript, size_t> occurrences;
    size_t height = 0;

    void Clear()
    {
        occurrences.clear();
        entries.clear();
        height = 0;
    }

    // SyncBlocks can have read more blocks than the last completed scan
    // aggregated. Never undo a block outside the materialized prefix.
    void Disconnect(const IndexedBlock& block, size_t blockHeight)
    {
        if (height < blockHeight) return;
        try {
            WalletCheck(blockHeight && height == blockHeight);
            for (const auto& pair : block.matches) {
                auto count = occurrences.find(pair.first);
                auto found = entries.find(pair.first);
                WalletCheck(count != occurrences.end() && count->second && found != entries.end());
                auto& list = found->second;
                const auto& tail = pair.second;
                WalletCheck(list.size() >= tail.size() &&
                            std::equal(tail.rbegin(), tail.rend(), list.rbegin()));
                list.resize(list.size()-tail.size());
                if (--count->second == 0) {
                    WalletCheck(list.empty());
                    entries.erase(found);
                    occurrences.erase(count);
                } else if (list.capacity() > 2*list.size()) {
                    // Bound retained capacity across repeated replacement forks.
                    std::vector<COutPoint>(list).swap(list);
                }
            }
            --height;
        } catch (...) {
            // Do not expose a partially unwound aggregate after a failed check.
            Clear();
            throw;
        }
    }

    void Extend(const std::vector<IndexedBlock>& blocks)
    {
        try {
            for (; height < blocks.size(); ++height) {
                for (const auto& pair : blocks[height].matches) {
                    ++occurrences[pair.first];
                    auto& list = entries[pair.first];
                    list.insert(list.end(), pair.second.begin(), pair.second.end());
                }
            }
        } catch (...) {
            // A partially appended block must never be counted twice.
            Clear();
            throw;
        }
    }
};

static PublicPrefix& Prefix()
{
    AssertLockHeld(cs_main);
    static PublicPrefix prefix;
    return prefix;
}

// On disk, bytes and counts refer to this block only. In memory, totals
// include the complete active prefix and are checked on every restoration.
static bool SyncBlocks(size_t& reads, size_t& restored, size_t& disconnected, int limit)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwalletMain->cs_wallet);
    auto& blocks = BlockIndex();
    WalletCheck(chainActive.Tip() && chainActive.Height() <= 4096);
    while (!blocks.empty() && (int(blocks.size()) > chainActive.Height() ||
           blocks.back().hash != chainActive[int(blocks.size())]->GetBlockHash())) {
        Prefix().Disconnect(blocks.back(), blocks.size());
        blocks.pop_back();
        ++disconnected;
    }
    uint64_t bytes = blocks.empty() ? 0 : blocks.back().bytes;
    size_t total = blocks.empty() ? 0 : blocks.back().total;
    const int end = std::min(chainActive.Height(), int(blocks.size())+limit);
    ChainDB db;
    for (int h = int(blocks.size())+1; h <= end; ++h) {
        IndexedBlock entry{chainActive[h]->GetBlockHash(), 0, 0, {}};
        const bool cached = Persistent() && db.Load(h, entry);
        if (cached) {
            ++restored;
        } else {
            CBlock block;
            WalletCheck(ReadBlockFromDisk(block, chainActive[h], Params().GetConsensus(h)));
            ++reads;
            entry.bytes = ::GetSerializeSize(block, SER_NETWORK, PROTOCOL_VERSION);
            for (const auto& tx : block.vtx) Observe(entry.matches, *tx, false, entry.total);
        }
        bytes += entry.bytes;
        total += entry.total;
        WalletCheck(bytes <= 64*1024*1024 && total <= (Large() ? 200000U : 100000U));
        if (Persistent() && !cached) db.Store(h, entry);
        entry.bytes = bytes;
        entry.total = total;
        blocks.push_back(std::move(entry));
    }
    return end == chainActive.Height();
}

// Keep mempool-only use of an address local to one locked snapshot.
struct ScanHistory
{
    const History& confirmed = Prefix().entries;
    History pending;
    size_t reused = 0;

    const std::vector<COutPoint>* Find(const CScript& script) const
    {
        const auto it = confirmed.find(script);
        if (it != confirmed.end()) return &it->second;
        const auto mem = pending.find(script);
        return mem == pending.end() ? nullptr : &mem->second;
    }
};

static void ScanChain(ScanHistory& history, size_t& reads, size_t& restored, size_t& disconnected)
{
    AssertLockHeld(mempool.cs);
    WalletCheck(SyncBlocks(reads, restored, disconnected, 4096));
    const auto& blocks = BlockIndex();
    uint64_t bytes = blocks.empty() ? 0 : blocks.back().bytes;
    size_t total = blocks.empty() ? 0 : blocks.back().total;
    history.reused = Prefix().height;
    Prefix().Extend(blocks);
    std::vector<uint256> pending;
    mempool.queryHashes(pending);
    for (const auto& id : pending) {
        const auto tx = mempool.get(id);
        WalletCheck(bool(tx));
        bytes += ::GetSerializeSize(*tx, SER_NETWORK, PROTOCOL_VERSION);
        WalletCheck(bytes <= 64*1024*1024);
        Observe(history.pending, *tx, true, total);
    }
}

// Only authenticated public programs and immutable history are visible to
// the matchers. Wallet keys, DB cursors, gap decisions and coin access
// stay on the coordinator. Pointers remain valid until this scan ends.
struct PageMatches
{
    CKeyingMaterial page;
    using Hits = std::vector<const std::vector<COutPoint>*>;
    Hits hits;

    CScript Program(uint32_t slot, unsigned char opcode) const
    {
        const auto first = page.begin()+32+32*slot;
        return CScript() << opcodetype(opcode) << Bytes(first, first+32);
    }
    Hits Match(const ScanHistory& history, unsigned char opcode) const
    {
        Hits result(2*RANGE, nullptr);
        for (uint32_t i = 0; i < result.size(); ++i) {
            result[i] = history.Find(Program(i, opcode));
        }
        return result;
    }
};

struct View
{
    std::map<CScript, HDPosition> paths;
    CScript change[RANGE];
    bool indexed = false;
    bool seen[RANGE] = {};
    uint32_t next[2] = {}, derived[2] = {};
    std::vector<Coin> coins;
    CAmount confirmed = 0, available = 0, reserved = 0;

    size_t blocksRead = 0, disconnected = 0, expired = 0, plans = 0, commits = 0, restored = 0;

    void Collect(const Account& account, const ChangeDB::Locks& held, const uint256& owner,
                 const CScript& script, HDPosition path, const COutPoint& point)
    {
        const CCoins* chain = pcoinsTip->AccessCoins(point.hash);
        if (!chain || !chain->IsAvailable(point.n)) return;
        const auto& prev = chain->vout[point.n];
        WalletCheck(!chain->IsCoinBase() && prev.scriptPubKey == script && MoneyRange(prev.nValue) &&
                    prev.nValue <= MAX_MONEY-confirmed);
        confirmed += prev.nValue;
        if (mempool.mapNextTx.find(point) != mempool.mapNextTx.end() ||
            pwalletMain->IsLockedCoin(point.hash, point.n) || !prev.nValue) return;
        if (!held.empty()) {
            const auto lock = held.find(account.Token("input", point.hash, point.n));
            if (lock != held.end() && (owner.IsNull() ||
                CRYPTO_memcmp(owner.begin(), lock->second.begin(), 32) != 0)) {
                reserved += prev.nValue;
                return;
            }
        }
        WalletCheck(coins.size() < (Large() ? 100000 : MAX_HD_COINS));
        available += prev.nValue;
        coins.push_back({point, prev, path});
    }

    explicit View(const Account& account, const uint256& owner = uint256(),
                  uint32_t receiveFloor = 0, uint32_t changeFloor = 0)
    {
        AssertLockHeld(cs_main);
        AssertLockHeld(mempool.cs);
        ScanHistory history;
        ScanChain(history, blocksRead, restored, disconnected);
        ChangeDB db;
        const auto held = db.Sweep(expired, plans, commits);
        Discover(account, history, db, held, owner, receiveFloor, changeFloor);
    }

    // The worker reuses one immutable history and reservation snapshot
    // across accounts while holding the same chain, wallet and pool locks.
    View(const Account& account, const ScanHistory& history, ChangeDB& db,
         const ChangeDB::Locks& held, const PageMatches& snapshot)
    {
        AssertLockHeld(cs_main);
        AssertLockHeld(mempool.cs);
        Discover(account, history, db, held, uint256(), 0, 0, &snapshot);
    }

private:
    void Discover(const Account& account, const ScanHistory& history, ChangeDB& db,
                  const ChangeDB::Locks& held, const uint256& owner,
                  uint32_t receiveFloor, uint32_t changeFloor, const PageMatches* snapshot = nullptr)
    {
        PageMatches local;
        if (!snapshot && Dynamic()) db.LoadPage(account.Token("page", uint256()), local.page);
        const auto& page = snapshot ? *snapshot : local;
        indexed = !page.page.empty();
        for (uint32_t branch : {0U, 1U}) {
            // The original 16 explicit receiving addresses may already have
            // been handed out even if no transaction has reached this node.
            if (Dynamic()) next[branch] = branch ? changeFloor : std::max(WINDOW, receiveFloor);
            for (uint32_t i = 0; i < Limit() && i < next[branch]+WINDOW; ++i) {
                HDPosition path{branch, i};
                CScript script;
                if (indexed) {
                    script = page.Program(branch*RANGE+i, NativeOpcode());
                } else {
                    script = NativeKey(account.Child(path)).Script();
                }
                WalletCheck(paths.emplace(script, path).second);
                const std::vector<COutPoint>* points = nullptr;
                if (!page.hits.empty()) {
                    points = page.hits.at(branch*RANGE+i);
                } else {
                    points = history.Find(script);
                }
                const bool used = points || db.Used(account.Marker(script));
                if (branch) {
                    change[i] = script;
                    seen[i] = used;
                }
                if (used) next[branch] = std::max(next[branch], i+1);
                derived[branch] = i+1;
                if (points)
                    for (const auto& point : *points) Collect(account, held, owner, script, path, point);
            }
        }
        RequireCustody();
    }
};

// A single bounded worker prepares the same verified index as a synchronous
// scan. It releases the chain and wallet locks between slices. The summary
// is a snapshot at the reported tip, never an authorization to spend.
class NativeScan
{
    std::mutex mutex;
    std::thread worker;
    std::atomic<bool> cancel{false};
    bool closing = false, busy = false;
    uint256 id, tip;
    std::string state;
    size_t reads = 0, restored = 0, disconnected = 0, height = 0;
    bool batch = false;
    size_t matchWidth = 0, historyReused = 0;
    std::vector<CAmount> confirmed;

    void ClearResult()
    {
        std::fill(confirmed.begin(), confirmed.end(), 0);
        confirmed.clear();
        matchWidth = historyReused = 0;
        tip.SetNull();
    }

    void Run(UniValue number)
    {
        size_t disk = 0, reused = 0, removed = 0, width = 0, prefix = 0;
        uint256 best;
        std::vector<CAmount> amounts;
        bool complete = false;
        try {
            while (!cancel.load() && !complete) {
                {
                    LOCK(cs_main);
                    LOCK(pwalletMain->cs_wallet);
                    LOCK(cs_nWalletUnlockTime);
                    if (cancel.load()) break;
                    RequireCustody();
                    complete = SyncBlocks(disk, reused, removed, 16);
                    WalletCheck(disk+reused <= 8192);
                    if (complete && !cancel.load()) {
                        LOCK(mempool.cs);
                        ScanHistory history;
                        ScanChain(history, disk, reused, removed);
                        prefix = history.reused;
                        ChangeDB db;
                        size_t expired, plans, commits;
                        const auto held = db.Sweep(expired, plans, commits);
                        const size_t count = number.isArray() ? number.size() : 1;
                        std::vector<PageMatches> pages(count);
                        std::vector<size_t> ready;
                        for (size_t i = 0; i < count && !cancel.load(); ++i) {
                            Account account(number.isArray() ? number[i] : number);
                            if (Dynamic() && db.LoadPage(account.Token("page", uint256()), pages[i].page))
                                ready.push_back(i);
                        }
                        // Groups of at most four. Futures are destroyed first
                        // on every exception path and join before pages or
                        // history can be released. Singletons use normal lookup.
                        for (size_t base = 0; base+1 < ready.size() && !cancel.load(); base += 4) {
                            const size_t n = std::min<size_t>(4, ready.size()-base);
                            std::vector<std::future<PageMatches::Hits>> pending;
                            for (size_t j = 0; j < n; ++j)
                                pending.push_back(std::async(std::launch::async, &PageMatches::Match,
                                    &pages[ready[base+j]], std::cref(history), NativeOpcode()));
                            width = std::max(width, n);
                            for (size_t j = 0; j < n; ++j)
                                pages[ready[base+j]].hits = pending[j].get();
                        }
                        for (size_t i = 0; i < count && !cancel.load(); ++i) {
                            Account account(number.isArray() ? number[i] : number);
                            View view(account, history, db, held, pages[i]);
                            amounts.push_back(view.confirmed);
                        }
                        complete = amounts.size() == count;
                        best = chainActive.Tip()->GetBlockHash();
                    }
                    std::lock_guard<std::mutex> guard(mutex);
                    height = BlockIndex().size();
                    reads = disk;
                    restored = reused;
                    disconnected = removed;
                }
                if (!complete) std::this_thread::yield();
            }
        } catch (...) {
            complete = false;
        }
        std::lock_guard<std::mutex> guard(mutex);
        busy = false;
        state = cancel.load() ? "cancelled" : complete ? "complete" : "failed";
        if (state == "complete") {
            tip = best;
            matchWidth = width;
            historyReused = prefix;
            confirmed.swap(amounts);
        }
    }

public:
    ~NativeScan() { Shutdown(); }
    void Shutdown()
    {
        std::thread join;
        {
            std::lock_guard<std::mutex> guard(mutex);
            closing = true;
            cancel = true;
            join.swap(worker);
        }
        if (join.joinable()) join.join();
    }
    void Forget()
    {
        std::lock_guard<std::mutex> guard(mutex);
        cancel = true;
        id.SetNull();
        ClearResult();
    }
    UniValue Launch(const UniValue& number)
    {
        std::lock_guard<std::mutex> guard(mutex);
        PlanCheck(!closing && !busy, "Native scan unavailable or busy");
        if (worker.joinable()) worker.join();
        GetStrongRandBytes(id.begin(), 32);
        WalletCheck(!id.IsNull());
        ClearResult();
        reads = restored = disconnected = height = 0;
        cancel = false;
        state = "running";
        batch = number.isArray();
        worker = std::thread(&NativeScan::Run, this, number);
        busy = true;
        return UniValue(HexStr(id));
    }
    UniValue Status(const uint256& handle, bool stop)
    {
        std::lock_guard<std::mutex> guard(mutex);
        PlanCheck(!id.IsNull() && CRYPTO_memcmp(id.begin(), handle.begin(), 32) == 0, "Unknown native scan");
        if (stop && busy) cancel = true;
        UniValue out(UniValue::VOBJ);
        out.pushKV("state", state);
        out.pushKV("height", int64_t(height));
        out.pushKV("blocks_read", int64_t(reads));
        out.pushKV("blocks_restored", int64_t(restored));
        out.pushKV("disconnected", int64_t(disconnected));
        if (state == "complete") {
            out.pushKV("bestblock", tip.GetHex());
            if (batch) {
                UniValue balances(UniValue::VARR);
                for (const auto amount : confirmed) balances.push_back(int64_t(amount));
                out.pushKV("balances_koinu", balances);
                out.pushKV("match_width", int64_t(matchWidth));
                out.pushKV("history_reused", int64_t(historyReused));
            } else {
                out.pushKV("confirmed_koinu", confirmed.at(0));
            }
        }
        return out;
    }
    void Reset()
    {
        std::lock_guard<std::mutex> guard(mutex);
        PlanCheck(!busy && !closing, "Finish the native scan first");
        id.SetNull();
        ClearResult();
    }
};

static NativeScan& ScanWorker()
{
    static NativeScan instance;
    return instance;
}

static UniValue StartScan(const JSONRPCRequest& r)
{
    NativeRequest(r, 1, "startdip360scan account_or_array");
    LOCK2(pwalletMain->cs_wallet, cs_nWalletUnlockTime);
    const auto& arg = r.params[0];
    if (arg.isArray()) {
        PlanCheck(arg.size() && arg.size() <= 8, "Expected one to eight accounts");
        std::set<uint32_t> accounts;
        for (size_t i = 0; i < arg.size(); ++i)
            PlanCheck(accounts.insert(PathNumber(arg[i])).second, "Duplicate account");
    }
    Account account(arg.isArray() ? arg[0] : arg);
    static const auto connection = pwalletMain->NotifyStatusChanged.connect(
        [](CCryptoKeyStore* wallet) { if (wallet->IsLocked()) ScanWorker().Forget(); });
    (void)connection;
    return ScanWorker().Launch(r.params[0]);
}

static UniValue CheckScan(const JSONRPCRequest& r, bool stop)
{
    NativeRequest(r, 1, stop ? "canceldip360scan handle" : "getdip360scan handle");
    LOCK2(pwalletMain->cs_wallet, cs_nWalletUnlockTime);
    RequireCustody();
    return ScanWorker().Status(ReadPlan(r.params[0]), stop);
}

static UniValue ReadScan(const JSONRPCRequest& r) { return CheckScan(r, false); }
static UniValue CancelScan(const JSONRPCRequest& r) { return CheckScan(r, true); }

static UniValue ClearBlocks(const JSONRPCRequest& r)
{
    NativeRequest(r, 0, "cleardip360blocks");
    LOCK(cs_main);
    LOCK2(pwalletMain->cs_wallet, cs_nWalletUnlockTime);
    RequireCustody();
    ScanWorker().Reset();
    Prefix().Clear();
    BlockIndex().clear();
    ChainDB().Clear();
    return UniValue(true);
}


static UniValue Range(const JSONRPCRequest& r, bool issue)
{
    NativeRequest(r, issue ? 1 : 3, issue ? "getnewdip360hdrecipient account" :
                  "recoverdip360hd account receive_count change_count");
    LOCK(cs_main);
    LOCK(pwalletMain->cs_wallet);
    LOCK(cs_nWalletUnlockTime);
    LOCK(mempool.cs);
    Account account(r.params[0]);
    const uint32_t floor = issue ? 0 : PathNumber(r.params[1]);
    const uint32_t change = issue ? 0 : PathNumber(r.params[2]);
    PlanCheck(floor <= RANGE && change <= RANGE, "Native recovery count exceeds limit");
    View view(account, uint256(), floor, change);
    const uint32_t receive = view.next[0] + (issue ? 1 : 0);
    PlanCheck(receive <= RANGE, "Native receive range exhausted");
    std::vector<uint256> marks;
    UniValue out(UniValue::VOBJ);
    for (uint32_t branch : {0U, 1U}) {
        const auto count = std::max(view.next[branch], branch ? change : receive);
        for (uint32_t i = 0; i < count; ++i) {
            const CScript script = NativeKey(account.Child({branch, i})).Script();
            marks.push_back(account.Marker(script));
            if (issue && !branch && i+1 == receive) {
                out.pushKV("address", Address(script));
                out.pushKV("script", HexStr(script));
                out.pushKV("recipient_id", HexStr(NativeID(script)));
                out.pushKV("index", int64_t(i));
            }
        }
        out.pushKV(branch ? "change_count" : "receive_count", int64_t(count));
    }
    RequireCustody();
    ChangeDB().Burn(marks);
    return out;
}

static UniValue Issue(const JSONRPCRequest& r) { return Range(r, true); }
static UniValue Recover(const JSONRPCRequest& r) { return Range(r, false); }

static UniValue Release(const JSONRPCRequest& r)
{
    NativeRequest(r, 2, "releasedip360payment account plan_id");
    LOCK(cs_main);
    LOCK2(pwalletMain->cs_wallet, cs_nWalletUnlockTime);
    Account account(r.params[0]);
    ChangeDB().Release(account.Token("plan", ReadPlan(r.params[1])));
    return UniValue(true);
}

static UniValue Reconcile(const JSONRPCRequest& r)
{
    NativeRequest(r, 2, "reconciledip360payment account plan_id");
    LOCK(cs_main);
    LOCK2(pwalletMain->cs_wallet, cs_nWalletUnlockTime);
    Account account(r.params[0]);
    ChangeDB db;
    const auto owner = account.Token("plan", ReadPlan(r.params[1]));
    PlanCheck(db.Reserved(owner), "Unknown native reservation");
    return UniValue(db.Reconcile(owner));
}

static UniValue Balance(const JSONRPCRequest& r)
{
    NativeRequest(r, 1, "getdip360hdbalance account");
    LOCK(cs_main);
    LOCK(pwalletMain->cs_wallet);
    LOCK(cs_nWalletUnlockTime);
    LOCK(mempool.cs);
    Account account(r.params[0]);
    View view(account);
    UniValue out(UniValue::VOBJ);
    out.pushKV("bestblock", chainActive.Tip()->GetBlockHash().GetHex());
    out.pushKV("confirmed_koinu", view.confirmed);
    out.pushKV("available_koinu", view.available);
    out.pushKV("reserved_koinu", view.reserved);
    out.pushKV("blocks_read", int64_t(view.blocksRead));
    out.pushKV("disconnected", int64_t(view.disconnected));
    out.pushKV("blocks_restored", int64_t(view.restored));
    out.pushKV("expiry_commits", int64_t(view.commits));
    out.pushKV("expired_plans", int64_t(view.expired));
    out.pushKV("indexed", view.indexed);
    out.pushKV("derivations", int64_t(view.indexed ? 0 : view.derived[0]+view.derived[1]));
    out.pushKV("receive_scanned", int64_t(view.derived[0]));
    out.pushKV("change_scanned", int64_t(view.derived[1]));
    out.pushKV("next_receive", int64_t(view.next[0]));
    out.pushKV("next_change", int64_t(view.next[1]));
    return out;
}

static CAmount Amount(const UniValue& value)
{
    CAmount n;
    PlanCheck(value.isNum() && ParseInt64(value.getValStr(), &n) && n > 0 && MoneyRange(n),
              "Expected positive integer koinu");
    return n;
}

// The native envelope has fixed-width ML-DSA-44 stacks. Count the two
// witness marker/flag bytes once, and round the whole weight up to vbytes.
static unsigned int WitnessBytes(size_t inputs) { return 2 + 3742*inputs; }

static unsigned int VSize(size_t inputs, size_t outputs)
{
    return 10 + 41*inputs + 43*outputs + (WitnessBytes(inputs) + 3)/4;
}

struct Price
{
    CAmount cap, rate = 0, extra = 0;
    bool automatic, fewest = false, batch = false, shuffle = false;

    explicit Price(const UniValue& arg) : automatic(arg.isObject())
    {
        if (automatic) {
            if (arg.size() == 2 || arg.size() == 3) {
                const auto& mode = arg["selection"];
                shuffle = mode.isStr() && mode.get_str() == "shuffled_batch";
                batch = shuffle || (mode.isStr() && mode.get_str() == "private_batch");
                PlanCheck(batch || (mode.isStr() && mode.get_str() == "fewest_inputs"), "Unknown selection policy");
                fewest = true;
                if (arg.size() == 3) {
                    PlanCheck(batch, "Extra fee requires batch selection");
                    extra = Amount(arg["max_extra_fee_koinu"]);
                }
            } else PlanCheck(arg.size() == 1, "Expected max_fee_koinu");
            cap = Amount(arg["max_fee_koinu"]);
        } else cap = Amount(arg);
        PlanCheck(cap <= maxTxFee && extra <= cap, "Fee exceeds wallet limit");
    }

    void Quote()
    {
        if (!automatic) return;
        const int64_t mb = GetArg("-maxmempool", DEFAULT_MAX_MEMPOOL_SIZE);
        WalletCheck(mb > 0 && uint64_t(mb) <= SIZE_MAX/1000000);
        rate = std::max({CWallet::minTxFee.GetFeePerK(), minRelayTxFeeRate.GetFeePerK(),
                         payTxFee.GetFeePerK(), mempool.GetMinFee(size_t(mb)*1000000).GetFeePerK()});
        WalletCheck(rate > 0 && rate <= (INT64_MAX-999)/VSize(8, 9));
    }

    CAmount Fee(size_t inputs, size_t outputs) const
    {
        return automatic ? (rate*VSize(inputs, outputs)+999)/1000 : cap;
    }
};

// Evaluate all singles and descending prefixes, then a bounded subset search.
// Exact matches come first by default. Optionally rank signature count
// first, then prefer avoiding change and minimize any remaining change.
static std::vector<Coin> Select(std::vector<Coin>& coins, CAmount target, size_t recipients,
                                const Price& price, bool canChange, CAmount& fee, CAmount& change)
{
    std::sort(coins.begin(), coins.end(), [](const Coin& a, const Coin& b) {
        return a.prev.nValue == b.prev.nValue ? a.point < b.point : a.prev.nValue > b.prev.nValue;
    });
    std::vector<Coin> best, current;
    auto consider = [&](CAmount sum) {
        if (sum < target) return false;
        const CAmount remainder = sum-target;
        CAmount cost = price.Fee(current.size(), recipients);
        if (remainder != cost) {
            const CAmount withChange = price.Fee(current.size(), recipients+1);
            // Explicit consent only. Never charge more than either cap
            // or the cost of adding the otherwise uneconomic change output.
            if (price.extra && remainder > cost && remainder-cost <= price.extra && remainder <= withChange) {
                cost = remainder;
            } else {
                if (!canChange || remainder <= withChange ||
                    remainder-withChange < std::max(CWallet::discardThreshold, nDustLimit)) return false;
                cost = withChange;
            }
        }
        if (cost > price.cap) return false;
        const CAmount left = remainder-cost;
        const auto rank = [&](size_t count, CAmount excess, CAmount paid) {
            return std::make_tuple(!price.fewest && excess != 0, count, price.batch ? paid : 0, excess);
        };
        if (best.empty() || rank(current.size(), left, cost) < rank(best.size(), change, fee)) {
            best = current;
            fee = cost;
            change = left;
        }
        return true;
    };
    for (const auto& coin : coins) {
        current.push_back(coin);
        consider(coin.prev.nValue);
        current.pop_back();
    }
    size_t visits = 0;
    std::function<void(size_t, CAmount)> search = [&](size_t start, CAmount sum) {
        if (current.size() >= 8 || (price.fewest && !best.empty() && current.size() >= best.size())) return;
        for (size_t i = start; i < coins.size() && visits < 4096; ++i) {
            ++visits;
            current.push_back(coins[i]);
            const CAmount next = sum + coins[i].prev.nValue;
            if (!consider(next)) search(i+1, next);
            current.pop_back();
        }
    };
    if (!price.fewest || best.empty()) search(0, 0);
    PlanCheck(!best.empty(), "No non-dust payment found within search and input limits");
    return best;
}

static UniValue Payment(const JSONRPCRequest& r, bool send, bool hold = false)
{
    const bool timed = hold && Dynamic() && r.params.size() == 5;
    NativeRequest(r, timed ? 5 : (send || hold) ? 4 : 3,
                  hold ? "reservedip360payment account recipients fee_koinu plan_id [ttl_blocks]" :
                                         send ? "senddip360hdpayment account recipients fee_koinu plan_id" :
                                         "plandip360payment account recipients fee_koinu");
    const uint32_t ttl = timed ? PathNumber(r.params[4]) : 0;
    PlanCheck(!timed || (ttl && ttl <= 144), "Expected 1 to 144 blocks");
    const auto& rows = r.params[1];
    Price price(r.params[2]);
    PlanCheck(rows.isArray() && rows.size() >= (price.batch ? 2U : 1U) && rows.size() <= 8, "Invalid payment or fee");
    CMutableTransaction tx;
    tx.nVersion = 2;
    CAmount target = 0;
    std::set<CScript> destinations;
    for (size_t i = 0; i < rows.size(); ++i) {
        const auto& row = rows[i];
        PlanCheck(row.isArray() && row.size() == 3 && row[0].isStr(), "Expected [address,recipient_id,koinu]");
        const CScript script = Decode(row[0].get_str());
        CheckID(row[1], NativeID(script));
        const CAmount amount = Amount(row[2]);
        tx.vout.emplace_back(amount, script);
        PlanCheck(destinations.insert(script).second && amount <= MAX_MONEY-target &&
                  amount >= std::max(CWallet::discardThreshold, nDustLimit), "Duplicate, excessive or dust payment");
        target += amount;
    }
    LOCK(cs_main);
    uint256 owner;
    bool consume = false, retain = false;
    {
        LOCK(pwalletMain->cs_wallet);
        LOCK(cs_nWalletUnlockTime);
        LOCK(mempool.cs);
        Account account(r.params[0]);
        ChangeDB db;
        if (send || hold) owner = account.Token("plan", ReadPlan(r.params[3]));
        consume = send && db.Reserved(owner);
        if (consume) {
            const auto state = db.Reconcile(owner);
            PlanCheck(state == "indefinite" || state == "active", "Review expired or disconnected payment");
            retain = state == "active";
        }
        View view(account, consume ? owner : uint256());
        price.Quote();
        for (const auto& dest : destinations)
            PlanCheck(!view.paths.count(dest), "Unexpected same-account destination");
        CAmount fee = 0, change = 0;
        uint32_t changeIndex = Dynamic() ? view.next[1] : 0;
        while (changeIndex < view.derived[1] && view.seen[changeIndex]) ++changeIndex;
        const auto selected = Select(view.coins, target, rows.size(), price,
                                     changeIndex < view.derived[1], fee, change);
        std::vector<uint256> tokens;
        CDataStream data(SER_GETHASH, 0);
        const uint256 tip = chainActive.Tip()->GetBlockHash();
        data << tip << account.number << fee << price.cap << price.rate << uint32_t(selected.size());
        UniValue inputs(UniValue::VARR);
        for (const auto& coin : selected) {
            tx.vin.emplace_back(coin.point);
            tokens.push_back(account.Token("input", coin.point.hash, coin.point.n));
            data << coin.prev << coin.path.branch << coin.path.index << db.Epoch(tokens.back());
            UniValue row(UniValue::VOBJ);
            row.pushKV("txid", coin.point.hash.GetHex());
            row.pushKV("vout", int64_t(coin.point.n));
            row.pushKV("value_koinu", coin.prev.nValue);
            inputs.push_back(row);
        }
        std::vector<uint256> marks;
        std::string address;
        int changePosition = -1;
        if (change) {
            const uint32_t i = changeIndex;
            PlanCheck(i < view.derived[1], "Native change window exhausted");
            if (view.indexed) WalletCheck(NativeKey(account.Child({1, i})).Script() == view.change[i]);
            address = Address(view.change[i]);
            changePosition = int(tx.vout.size());
            if (price.batch && !price.shuffle) {
                // Account-scoped HMAC over a canonical draft. Retries of
                // the same payment keep their slot without saving a nonce.
                CDataStream draft(SER_NETWORK, PROTOCOL_VERSION);
                draft << tx << CTxOut(change, view.change[i]);
                static const unsigned char tag[] = "dogecoin-pq:regtest:dip360-position:v1";
                uint256 digest;
                CSHA256().Write(tag, sizeof(tag)).Write(
                    reinterpret_cast<const unsigned char*>(draft.data()), draft.size()).Finalize(digest.begin());
                const auto slot = account.Token("batch-position", digest, i);
                changePosition = int(ReadBE32(slot.begin()) % (tx.vout.size()+1));
            }
            tx.vout.insert(tx.vout.begin()+changePosition, CTxOut(change, view.change[i]));
            // Persist the entire discovered prefix even if a subsequent
            // reorg removes every transaction that extended the window.
            for (uint32_t j = Dynamic() ? 0 : i; j <= i; ++j)
                marks.push_back(account.Marker(view.change[j]));
        }
        UniValue positions(UniValue::VARR);
        if (price.shuffle) {
            // Bind the ordered draft even if two permutations produce the
            // same transaction. Include change (if any) in the same draw.
            CDataStream draft(SER_NETWORK, PROTOCOL_VERSION);
            draft << tx << uint32_t(rows.size());
            static const unsigned char tag[] = "dogecoin-pq:regtest:dip360-shuffle:v1";
            uint256 digest;
            CSHA256().Write(tag, sizeof(tag)).Write(
                reinterpret_cast<const unsigned char*>(draft.data()), draft.size()).Finalize(digest.begin());
            data << digest;
            std::vector<std::pair<uint256, uint32_t>> order;
            for (uint32_t i = 0; i < tx.vout.size(); ++i)
                order.emplace_back(account.Token("output-order", digest, i), i);
            std::sort(order.begin(), order.end());
            const auto original = tx.vout;
            std::vector<size_t> slots(order.size());
            for (size_t i = 0; i < order.size(); ++i) {
                tx.vout[i] = original[order[i].second];
                slots[order[i].second] = i;
            }
            for (size_t i = 0; i < rows.size(); ++i) positions.push_back(int64_t(slots[i]));
            if (change) changePosition = int(slots.back());
        }
        const auto size = VSize(selected.size(), tx.vout.size());
        if (price.automatic) WalletCheck(fee >= CWallet::GetRequiredFee(tx, size) && fee <= price.cap);
        data << tx;
        // Preserve all original plan IDs and bind opt-in consent even
        // when both policies happen to choose identical inputs.
        if (price.batch) data << uint8_t(price.shuffle ? 3 : 2) << price.extra;
        else if (price.fewest) data << uint8_t(1);
        static const unsigned char domain[] = "dogecoin-pq:regtest:dip360-plan:v2";
        uint256 id;
        CSHA256().Write(domain, sizeof(domain)).Write(reinterpret_cast<const unsigned char*>(data.data()),
                                                     data.size()).Finalize(id.begin());
        if (hold || send) CheckID(r.params[3], id);
        if (hold) {
            RequireCustody();
            PlanCheck(view.plans < ChangeDB::MAX_PLANS, "Native reservation limit reached");
            db.Hold(owner, tokens, ttl);
            return UniValue(true);
        }
        if (!send) {
            UniValue out(UniValue::VOBJ);
            out.pushKV("plan_id", HexStr(id));
            out.pushKV("bestblock", tip.GetHex());
            out.pushKV("inputs", inputs);
            out.pushKV("recipients", rows);
            out.pushKV("fee_koinu", fee);
            out.pushKV("vsize", int64_t(size));
            out.pushKV("selection", std::string(price.shuffle ? "shuffled_batch" : price.batch ? "private_batch" :
                                                price.fewest ? "fewest_inputs" : "exact_first"));
            if (price.batch) {
                if (price.shuffle) out.pushKV("recipient_positions", positions);
                out.pushKV("change_position", int64_t(changePosition));
                out.pushKV("extra_fee_koinu", fee-price.Fee(selected.size(), tx.vout.size()));
                out.pushKV("max_extra_fee_koinu", price.extra);
            }
            out.pushKV("signature_bytes", int64_t(2420*selected.size()));
            out.pushKV("witness_bytes", int64_t(WitnessBytes(selected.size())));
            out.pushKV("rate_koinu_per_kvb", price.rate);
            out.pushKV("change_koinu", change);
            out.pushKV("change_address", address);
            return out;
        }
        for (size_t i = 0; i < selected.size(); ++i) {
            const auto& coin = selected[i];
            NativeKey key(account.Child(coin.path));
            WalletCheck(key.Script() == coin.prev.scriptPubKey);
            key.Sign(tx, coin.prev, i);
        }
        RequireCustody();
        // Never roll this back on relay failure or reorg.
        WalletCheck(GetVirtualTransactionSize(CTransaction(tx)) == size &&
                    ::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION) ==
                        10 + 41*tx.vin.size() + 43*tx.vout.size() + WitnessBytes(tx.vin.size()));
        if (change) db.Burn(marks);
    }
    JSONRPCRequest submit;
    submit.params = UniValue(UniValue::VARR);
    submit.params.push_back(EncodeHexTx(tx));
    const auto result = sendrawtransaction(submit);
    // On crash or failed admission the durable hold survives. A successful
    // submission transfers protection to Core's mempool under cs_main.
    // Timed reservations also protect inputs returned by a disconnect
    // before the deadline, even when the transaction leaves the mempool.
    if (consume && !retain) {
        LOCK(pwalletMain->cs_wallet);
        ChangeDB().Release(owner);
    }
    return result;
}

static UniValue Hold(const JSONRPCRequest& r) { return Payment(r, false, true); }
static UniValue Plan(const JSONRPCRequest& r) { return Payment(r, false); }
static UniValue Send(const JSONRPCRequest& r) { return Payment(r, true); }
} // namespace nativehd

static void RegisterNativeHD(CRPCTable& table)
{
    static const CRPCCommand commands[] = {
        {"regtest", "reservedip360payment", &nativehd::Hold, false, {"account","recipients","fee_koinu","plan_id","ttl_blocks"}},
        {"regtest", "reconciledip360payment", &nativehd::Reconcile, false, {"account","plan_id"}},
        {"regtest", "releasedip360payment", &nativehd::Release, false, {"account","plan_id"}},
        {"regtest", "initdip360hd", &nativehd::Init, false, {}},
        {"regtest", "getdip360hdrecipient", &nativehd::Recipient, true, {"account","branch","index"}},
        {"regtest", "getdip360hdbalance", &nativehd::Balance, false, {"account"}},
        {"regtest", "plandip360payment", &nativehd::Plan, false, {"account","recipients","fee_koinu"}},
        {"regtest", "senddip360hdpayment", &nativehd::Send, false, {"account","recipients","fee_koinu","plan_id"}}
    };
    for (const auto& command : commands) table.appendCommand(command.name, &command);
    if (nativehd::Persistent()) {
        RPCServer::OnStopped([] { nativehd::ScanWorker().Shutdown(); });
        static const CRPCCommand scans[] = {
            {"regtest", "startdip360scan", &nativehd::StartScan, false, {"account"}},
            {"regtest", "getdip360scan", &nativehd::ReadScan, false, {"handle"}},
            {"regtest", "canceldip360scan", &nativehd::CancelScan, false, {"handle"}},
            {"regtest", "cleardip360blocks", &nativehd::ClearBlocks, false, {}}
        };
        for (const auto& command : scans) table.appendCommand(command.name, &command);
    }
    if (nativehd::Dynamic()) {
        static const CRPCCommand dynamic[] = {
            {"regtest", "provedip360upgrade", &nativehd::ProveUpgrade, false, {"account","index","role","plan_id","nonce"}},
            {"regtest", "indexdip360hd", &nativehd::BuildPage, false, {"account"}},
            {"regtest", "cleardip360index", &nativehd::ClearPage, false, {"account"}},
            {"regtest", "getnewdip360hdrecipient", &nativehd::Issue, false, {"account"}},
            {"regtest", "recoverdip360hd", &nativehd::Recover, false, {"account","receive_count","change_count"}}
        };
        for (const auto& command : dynamic) table.appendCommand(command.name, &command);
    }
}
} // namespace pqregtest
#endif
