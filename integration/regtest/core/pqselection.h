// Opt-in Regtest HD discovery, planning and signing. No implicit relay.
#ifndef DOGECOIN_PQ_SELECTION_H
#define DOGECOIN_PQ_SELECTION_H

#include <atomic>

namespace pqregtest {

static void PlanCheck(bool ok, const char* reason)
{
    if (!ok) throw JSONRPCError(RPC_INVALID_PARAMETER, reason);
}

struct HDPosition
{
    uint32_t branch, index;
};

struct OwnedCoin
{
    COutPoint point;
    CTxOut prev;
    HDPosition path;
};

// Only the last account's address commitments are persisted. The BDB key
// reveals neither the account number nor a per-address lookup token.
class IndexDB : public InputDB
{
    const std::string key{"pqhdindex1"};
public:
    bool Load(uint32_t account, CKeyingMaterial& plain)
    {
        if (!Present(key)) return false;
        SealedSlot sealed{INDEX_BYTES+28, {}};
        WalletCheck(Read(key, sealed) &&
                    pwalletMain->CryptRegtestSlot(false, HD_INDEX, plain, sealed.record));
        return ReadBE32(plain.data()) == account;
    }

    void Store(CKeyingMaterial& plain)
    {
        SealedSlot sealed{INDEX_BYTES+28, {}};
        WalletCheck(pwalletMain->CryptRegtestSlot(true, HD_INDEX, plain, sealed.record));
        activeTxn = bitdb.TxnBegin(DB_TXN_SYNC);
        WalletCheck(activeTxn && Write(key, sealed) && TxnCommit());
        IncrementUpdateCounter();
    }

    void Clear()
    {
        if (!Present(key)) return;
        activeTxn = bitdb.TxnBegin(DB_TXN_SYNC);
        WalletCheck(activeTxn && Erase(key) && TxnCommit());
        IncrementUpdateCounter();
    }
};

// Block matches live only in RAM. Re-read the active chain after restart
// or relock. Wipe the address map on deallocation.
struct HDHistory
{
    struct Block
    {
        uint256 hash;
        uint64_t cumulativeBytes;
        std::vector<CTransactionRef> matches;
    };
    uint32_t account;
    using Entry = std::pair<const uint256, HDPosition>;
    std::map<uint256, HDPosition, std::less<uint256>, secure_allocator<Entry>> scripts;
    std::vector<Block> blocks;
};

// Core 1.14 has one wallet. Its timer can signal Lock() without holding
// cs_wallet. Never take a wallet or chain lock from this callback.
static std::shared_ptr<HDHistory>& HistoryCache()
{
    // Its secure_allocator must release all nodes before Core destroys
    // the backing pool during process teardown.
    (void)LockedPoolManager::Instance();
    static std::shared_ptr<HDHistory> cached;
    return cached;
}

static void DropHistory()
{
    std::atomic_store(&HistoryCache(), std::shared_ptr<HDHistory>());
}

static UniValue ClearIndex(const JSONRPCRequest& request)
{
    CheckHDRequest(request, 0, "cleardualindex");
    LOCK2(pwalletMain->cs_wallet, cs_nWalletUnlockTime);
    RequireCustody();
    DropHistory();
    IndexDB().Clear();
    return UniValue(true);
}

struct AccountView
{
    std::shared_ptr<HDHistory> history;
    unsigned int blocksRead = 0;
    std::string source = "memory";
    std::set<std::pair<uint32_t, uint32_t>> seen;
    std::vector<OwnedCoin> coins;
    CAmount confirmed = 0, available = 0;
    uint256 tip;
    UniValue rows{UniValue::VARR};

    explicit AccountView(uint32_t account)
    {
        // Do not hold cs_main while deriving. No private material is cached.
        LOCK2(pwalletMain->cs_wallet, cs_nWalletUnlockTime);
        const CKeyingMaterial profile = LoadProfile();
        static const auto connection = pwalletMain->NotifyStatusChanged.connect(
            [](CCryptoKeyStore* wallet) { if (wallet->IsLocked()) DropHistory(); });
        (void)connection;
        const auto first = RecipientID(DualKey(profile, account, 0, 0).Script());
        history = std::atomic_load(&HistoryCache());
        if (history && history->account == account && history->scripts.count(first)) return;

        history = std::make_shared<HDHistory>();
        history->account = account;
        IndexDB db;
        CKeyingMaterial plain;
        const bool loaded = db.Load(account, plain);
        source = loaded ? "wallet" : "derived";
        if (!loaded) {
            plain.resize(INDEX_BYTES);
            WriteBE32(plain.data(), account);
        }
        for (uint32_t n = 0; n < 4096; ++n) {
            const HDPosition path{n / 2048, n % 2048};
            unsigned char* bytes = plain.data()+4+32*n;
            uint256 id;
            if (loaded) {
                std::copy(bytes, bytes+32, id.begin());
            } else {
                id = RecipientID(DualKey(profile, account, path.branch, path.index).Script());
                std::copy(id.begin(), id.end(), bytes);
            }
            WalletCheck((n != 0 || id == first) && history->scripts.emplace(id, path).second);
        }
        RequireCustody();
        if (!loaded) db.Store(plain);
        std::atomic_store(&HistoryCache(), history);
    }

    void Observe(const CTransaction& tx, bool inPool, InputDB& reservations)
    {
        const auto& scripts = history->scripts;
        CCoins chain, live;
        bool loaded = false;
        for (unsigned int n = 0; n < tx.vout.size(); ++n) {
            const CTxOut& prev = tx.vout[n];
            if (prev.scriptPubKey.size() != 68) continue;
            const auto it = scripts.find(RecipientID(prev.scriptPubKey));
            if (it == scripts.end()) continue;
            const HDPosition path = it->second;
            // Even a spent or pending output makes this change path unsuitable.
            seen.emplace(path.branch, path.index);
            if (inPool || tx.IsCoinBase()) continue;
            if (!loaded) {
                pcoinsTip->GetCoins(tx.GetHash(), chain);
                live = chain;
                mempool.pruneSpent(tx.GetHash(), live);
                loaded = true;
            }
            if (!chain.IsAvailable(n)) continue;
            WalletCheck(chain.vout[n] == prev && rows.size() < 1024 &&
                        MoneyRange(prev.nValue) && prev.nValue <= MAX_MONEY-confirmed);
            const bool locked = pwalletMain->IsLockedCoin(tx.GetHash(), n);
            const bool pending = !live.IsAvailable(n);
            confirmed += prev.nValue;
            uint256 owner;
            const bool reserved = reservations.Held(COutPoint(tx.GetHash(), n), owner);
            if (!locked && !pending && !reserved) {
                available += prev.nValue;
                coins.push_back({COutPoint(tx.GetHash(), n), prev, path});
            }
            UniValue row(UniValue::VOBJ);
            row.pushKV("txid", tx.GetHash().GetHex());
            row.pushKV("vout", int64_t(n));
            row.pushKV("branch", int64_t(path.branch));
            row.pushKV("index", int64_t(path.index));
            row.pushKV("value_koinu", prev.nValue);
            row.pushKV("locked", locked);
            row.pushKV("reserved", reserved);
            if (reserved) row.pushKV("reservation_id", HexStr(owner));
            row.pushKV("pending_spend", pending);
            rows.push_back(row);
        }
    }

    void Scan()
    {
        AssertLockHeld(cs_main);
        AssertLockHeld(pwalletMain->cs_wallet);
        AssertLockHeld(mempool.cs);
        RequireCustody();
        WalletCheck(chainActive.Tip() && chainActive.Height() <= 4096 && mempool.size() <= 4096);
        tip = chainActive.Tip()->GetBlockHash();
        // Entry i represents height i+1. Roll back to the common ancestor
        // even for equal-height forks. Publish only complete block entries.
        auto& blocks = history->blocks;
        while (!blocks.empty() && (blocks.size() > size_t(chainActive.Height()) ||
               blocks.back().hash != chainActive[blocks.size()]->GetBlockHash()))
            blocks.pop_back();
        uint64_t used = blocks.empty() ? 0 : blocks.back().cumulativeBytes;
        for (int h = int(blocks.size()) + 1; h <= chainActive.Height(); ++h) {
            CBlock block;
            WalletCheck(ReadBlockFromDisk(block, chainActive[h], Params().GetConsensus(h)));
            used += ::GetSerializeSize(block, SER_NETWORK, PROTOCOL_VERSION);
            WalletCheck(used <= 64 * 1024 * 1024);
            HDHistory::Block entry{chainActive[h]->GetBlockHash(), used, {}};
            for (const auto& tx : block.vtx) {
                for (const auto& out : tx->vout) {
                    if (out.scriptPubKey.size() == 68 && history->scripts.count(RecipientID(out.scriptPubKey))) {
                        entry.matches.push_back(tx);
                        break;
                    }
                }
            }
            blocks.push_back(std::move(entry));
            ++blocksRead;
        }
        // Never cache availability, wallet locks, reservations or the mempool.
        InputDB reservations;
        for (const auto& block : blocks)
            for (const auto& tx : block.matches) Observe(*tx, false, reservations);
        std::vector<uint256> pending;
        mempool.queryHashes(pending);
        for (const auto& id : pending) {
            const CTransactionRef tx = mempool.get(id);
            WalletCheck(bool(tx));
            used += ::GetSerializeSize(*tx, SER_NETWORK, PROTOCOL_VERSION);
            WalletCheck(used <= 64 * 1024 * 1024);
            Observe(*tx, true, reservations);
        }
        RequireCustody();
    }
};

static UniValue DiscoverDualHD(const JSONRPCRequest& request)
{
    CheckHDRequest(request, 1, "discoverdualhd account");
    const uint32_t account = PathNumber(request.params[0]);
    AccountView view(account);
    LOCK(cs_main);
    LOCK(pwalletMain->cs_wallet);
    LOCK(cs_nWalletUnlockTime);
    LOCK(mempool.cs);
    view.Scan();
    UniValue result(UniValue::VOBJ), paths(UniValue::VARR);
    for (const auto& position : view.seen) {
        UniValue path(UniValue::VARR);
        path.push_back(int64_t(position.first));
        path.push_back(int64_t(position.second));
        paths.push_back(path);
    }
    result.pushKV("account", int64_t(account));
    result.pushKV("bestblock", view.tip.GetHex());
    result.pushKV("index_source", view.source);
    result.pushKV("blocks_read", int64_t(view.blocksRead));
    result.pushKV("seen_paths", paths);
    result.pushKV("confirmed_koinu", view.confirmed);
    result.pushKV("available_koinu", view.available);
    result.pushKV("outputs", view.rows);
    return result;
}

// A successful signature can leave the process before the transaction is
// broadcast. Commit all input holds and any change path together.
class PlanDB : public InputDB
{
    static std::pair<std::string, uint64_t> Key(uint32_t account, uint32_t index)
    {
        return std::make_pair(std::string("pqchange1"), (uint64_t(account) << 32) | index);
    }
public:
    uint32_t Next(uint32_t account, const AccountView& view)
    {
        for (uint32_t i = 0; i < 2048; ++i)
            if (!view.seen.count({1, i}) && !Present(Key(account, i))) return i;
        throw JSONRPCError(RPC_WALLET_ERROR, "Change branch exhausted");
    }
    uint256 Revision()
    {
        AssertLockHeld(pwalletMain->cs_wallet);
        uint256 last;
        const std::string key("pqlastplan1");
        if (Present(key)) WalletCheck(Read(key, last));
        return last;
    }

    void Reserve(uint32_t account, const std::vector<OwnedCoin>& inputs, uint32_t index,
                 const uint256& plan, const uint256& txid)
    {
        activeTxn = bitdb.TxnBegin(DB_TXN_SYNC);
        WalletCheck(activeTxn != nullptr);
        std::vector<COutPoint> points;
        for (const auto& coin : inputs) {
            WalletCheck(Write(InputKey(coin.point), plan, false));
            points.push_back(coin.point);
        }
        if (index < 2048) WalletCheck(Write(Key(account, index), plan, false));
        WalletCheck(Write(std::make_pair(std::string("pqplan1"), plan), points, false) &&
                    Write(std::make_pair(std::string("pqspend1"), plan), txid, false) &&
                    Write(std::string("pqlastplan1"), plan) && TxnCommit());
        IncrementUpdateCounter();
    }

    struct InputList
    {
        std::vector<COutPoint> points;
        template <typename Stream> void Unserialize(Stream& stream)
        {
            const uint64_t n = ReadCompactSize(stream);
            if (!n || n > MAX_DUAL_INPUTS || stream.size() != 36*n)
                throw std::ios_base::failure("Invalid reservation size");
            points.resize(n);
            for (auto& point : points) stream >> point;
        }
    };

    struct Status
    {
        std::string state;
        int depth = 0;
        uint256 txid;
        bool tracked = false;
        InputList list;
    };

    static void CheckInputs(const CTransaction& tx, const InputList& list)
    {
        WalletCheck(tx.vin.size() == list.points.size());
        for (size_t i = 0; i < tx.vin.size(); ++i)
            WalletCheck(tx.vin[i].prevout == list.points[i]);
    }

    Status Inspect(const uint256& plan)
    {
        AssertLockHeld(cs_main);
        AssertLockHeld(pwalletMain->cs_wallet);
        AssertLockHeld(mempool.cs);
        const auto key = std::make_pair(std::string("pqplan1"), plan);
        const auto spend = std::make_pair(std::string("pqspend1"), plan);
        Status result;
        PlanCheck(Present(key), "Unknown input reservation");
        WalletCheck(Read(key, result.list));
        result.tracked = Present(spend);
        if (result.tracked) WalletCheck(Read(spend, result.txid));

        bool missing = false, pending = false;
        for (const auto& point : result.list.points) {
            uint256 owner;
            CCoins coins;
            WalletCheck(Held(point, owner) && owner == plan);
            if (!pcoinsTip->GetCoins(point.hash, coins) || !coins.IsAvailable(point.n)) {
                missing = true;
                continue;
            }
            mempool.pruneSpent(point.hash, coins);
            if (!coins.IsAvailable(point.n)) pending = true;
        }
        // Pre-upgrade records can still be released under the original
        // rules, but have no recorded txid to justify retirement.
        if (!missing) {
            result.state = pending ? "blocked" : "held";
            if (pending && result.tracked) {
                const CTransactionRef tx = mempool.get(result.txid);
                if (tx) {
                    CheckInputs(*tx, result.list);
                    result.state = "pending";
                }
            }
            return result;
        }
        result.state = "unavailable";
        if (!result.tracked) return result;

        // Never interpret a missing UTXO as confirmation. Check the actual
        // transaction on the active chain, even when its outputs are spent.
        WalletCheck(chainActive.Height() <= 4096);
        uint64_t used = 0;
        for (int h = chainActive.Height(); h > 0; --h) {
            CBlock block;
            WalletCheck(ReadBlockFromDisk(block, chainActive[h], Params().GetConsensus(h)));
            used += ::GetSerializeSize(block, SER_NETWORK, PROTOCOL_VERSION);
            WalletCheck(used <= 64 * 1024 * 1024);
            for (const auto& tx : block.vtx) {
                if (tx->GetHash() == result.txid) {
                    CheckInputs(*tx, result.list);
                    result.state = "confirmed";
                    result.depth = chainActive.Height()-h+1;
                    return result;
                }
                for (const auto& in : tx->vin) {
                    const auto& points = result.list.points;
                    if (std::find(points.begin(), points.end(), in.prevout) != points.end()) {
                        result.state = "conflicted";
                        return result;
                    }
                }
            }
        }
        return result;
    }

    void Remove(const uint256& plan, const Status& status)
    {
        AssertLockHeld(pwalletMain->cs_wallet);
        activeTxn = bitdb.TxnBegin(DB_TXN_SYNC);
        WalletCheck(activeTxn != nullptr);
        for (const auto& point : status.list.points) {
            uint256 owner;
            WalletCheck(Held(point, owner) && owner == plan && Erase(InputKey(point)));
        }
        // Never recycle a revealed change script or rewind the revision.
        if (status.tracked) WalletCheck(Erase(std::make_pair(std::string("pqspend1"), plan)));
        WalletCheck(Erase(std::make_pair(std::string("pqplan1"), plan)) && TxnCommit());
        IncrementUpdateCounter();
    }
};

static uint256 ReservationID(const UniValue& value)
{
    PlanCheck(value.isStr() && value.get_str().size() == 64 && IsHex(value.get_str()), "Invalid reservation ID");
    return uint256(ParseHex(value.get_str()));
}

static UniValue Reservation(const JSONRPCRequest& request, bool retire)
{
    CheckHDRequest(request, retire ? 3 : 1, retire ?
        "retiredualinputs plan_id bestblock acknowledge_deep_reorg_risk" : "getdualreservation plan_id");
    const uint256 plan = ReservationID(request.params[0]);
    LOCK(cs_main);
    LOCK(pwalletMain->cs_wallet);
    LOCK(cs_nWalletUnlockTime);
    LOCK(mempool.cs);
    RequireCustody();
    WalletCheck(chainActive.Tip() != nullptr);
    const std::string tip = chainActive.Tip()->GetBlockHash().GetHex();
    PlanDB db;
    const auto status = db.Inspect(plan);
    RequireCustody();
    // An experimental retention threshold, never a claim of finality.
    const bool eligible = status.state == "confirmed" && status.depth >= 6;
    if (retire) {
        PlanCheck(eligible && request.params[1].isStr() && request.params[1].get_str() == tip &&
                  request.params[2].isBool() && request.params[2].get_bool(),
                  "Expected mature reservation, reviewed tip and explicit reorg acknowledgement");
        db.Remove(plan, status);
        return UniValue(true);
    }
    UniValue out(UniValue::VOBJ);
    out.pushKV("state", status.state);
    out.pushKV("confirmations", status.depth);
    out.pushKV("bestblock", tip);
    out.pushKV("can_retire", eligible);
    if (status.tracked) out.pushKV("txid", status.txid.GetHex());
    return out;
}

static UniValue GetReservation(const JSONRPCRequest& request) { return Reservation(request, false); }
static UniValue RetireInputs(const JSONRPCRequest& request) { return Reservation(request, true); }

static UniValue ReleaseInputs(const JSONRPCRequest& request)
{
    CheckHDRequest(request, 2, "releasedualinputs plan_id acknowledge_signed_tx_remains_valid");
    PlanCheck(request.params[0].isStr() && request.params[1].isBool() && request.params[1].get_bool(),
              "Acknowledge that signed bytes remain valid");
    const uint256 plan = ReservationID(request.params[0]);
    LOCK(cs_main);
    LOCK(pwalletMain->cs_wallet);
    LOCK(cs_nWalletUnlockTime);
    LOCK(mempool.cs);
    RequireCustody();
    PlanDB db;
    const auto status = db.Inspect(plan);
    PlanCheck(status.state == "held", "Input unavailable, spent or pending");
    RequireCustody();
    db.Remove(plan, status);
    return UniValue(true);
}

struct DualPlan
{
    CMutableTransaction tx;
    std::vector<OwnedCoin> inputs;
    CAmount target = 0, fee = 0, change = 0, rate = 0, limit = 0;
    uint32_t changeIndex = 2048;
    unsigned int maxBytes = 0, changeOutput = 0;

    DualPlan(const UniValue& recipients, const UniValue& cap)
    {
        tx.nVersion = 2;
        PlanCheck(recipients.isArray() && !recipients.empty() && recipients.size() < MAX_DUAL_OUTPUTS &&
                  cap.isNum() && ParseInt64(cap.getValStr(), &limit) && limit > 0 && limit <= maxTxFee,
                  "Expected one to eight recipients and a positive fee cap within wallet policy");
        std::set<Bytes> unique;
        for (size_t i = 0; i < recipients.size(); ++i) {
            const UniValue& r = recipients[i];
            CAmount value;
            PlanCheck(r.isObject() && r.size() == 3 && r["script"].isStr() && r["recipient_id"].isStr() &&
                      r["amount_koinu"].isNum() && ParseInt64(r["amount_koinu"].getValStr(), &value) &&
                      value > 0 && value >= std::max(CWallet::discardThreshold, nDustLimit) && value <= MAX_MONEY-target,
                      "Invalid recipient or amount");
            const CScript dest = CheckedRecipient(r["script"].get_str(), r["recipient_id"].get_str());
            PlanCheck(unique.insert(ToByteVector(dest)).second, "Duplicate recipient");
            tx.vout.emplace_back(value, dest);
            target += value;
        }
    }

    // Legacy v2, one-byte counts, 3-byte CompactSize for a 3864-byte
    // maximum scriptSig (73-byte ECDSA push, compressed key, eight PQ pushes).
    static unsigned int Bound(unsigned int n, unsigned int m)
    {
        return 10 + 3907*n + 77*m;
    }

    CAmount Estimate(unsigned int n, unsigned int m) const
    {
        return (rate * Bound(n, m) + 999) / 1000;
    }

    static bool MakeChange(CAmount remainder, CAmount withChange)
    {
        // Core allows all three dust settings to be zero. Check by
        // subtraction so even a high configured threshold cannot overflow.
        return remainder > withChange &&
               remainder - withChange >= std::max(CWallet::discardThreshold, nDustLimit);
    }

    // Use a private, reproducible position so a preview and its signature
    // agree without exposing a fixed change slot or storing a preview nonce.
    unsigned int Position(const CKeyingMaterial& profile, uint32_t account) const
    {
        static const unsigned char tag[] = "dogecoin-pq:regtest:change-position:v1";
        CDataStream s(SER_NETWORK, PROTOCOL_VERSION);
        s.write(reinterpret_cast<const char*>(tag), sizeof(tag));
        s << account << changeIndex << tx;
        CKeyingMaterial mac(32);
        size_t len = 0;
        WalletCheck(EVP_Q_mac(nullptr, "HMAC", nullptr, "SHA256", nullptr, profile.data(), profile.size(),
                              reinterpret_cast<const unsigned char*>(s.data()), s.size(),
                              mac.data(), mac.size(), &len) && len == mac.size());
        return ReadBE32(mac.data()) % (tx.vout.size()+1);
    }

    // Minimize the fee actually charged (including any discarded remainder),
    // then prefer fewer inputs and smaller change. Keep the first exact tie.
    void Choose(const std::vector<OwnedCoin>& coins)
    {
        std::vector<size_t> best, candidate;
        auto consider = [&](CAmount sum) {
            if (sum < target) return;
            const auto n = candidate.size();
            const CAmount rest = sum-target;
            const CAmount extra = Estimate(n, tx.vout.size()+1);
            const CAmount cost = MakeChange(rest, extra) ? extra : rest;
            if (cost > limit || cost < Estimate(n, tx.vout.size())) return;
            const CAmount back = rest-cost;
            if (!best.empty() && std::make_tuple(cost, n, back) >=
                                 std::make_tuple(fee, best.size(), change)) return;
            best = candidate;
            fee = cost;
            change = back;
        };
        for (size_t i = 0; i < coins.size(); ++i) {
            candidate = {i};
            consider(coins[i].prev.nValue);
        }
        // For each first coin, check the two breakpoints for the second:
        // the cheapest no-change pair and the smallest viable change pair.
        const CAmount dust = std::max<CAmount>(1, std::max(CWallet::discardThreshold, nDustLimit));
        for (size_t i = 0; i+1 < coins.size(); ++i) {
            for (bool withChange : {false, true}) {
                const CAmount base = Estimate(2, tx.vout.size()+int(withChange));
                const CAmount minimum = withChange ? dust : 0;
                if (base > limit || base > MAX_MONEY-target || minimum > MAX_MONEY-target-base) continue;
                const CAmount need = target+base+minimum-coins[i].prev.nValue;
                const auto begin = coins.begin()+i+1;
                const auto end = std::partition_point(begin, coins.end(),
                    [need](const OwnedCoin& c) { return c.prev.nValue >= need; });
                if (end == begin) continue;
                candidate = {i, size_t(end-coins.begin()-1)};
                consider(coins[i].prev.nValue + (end-1)->prev.nValue);
            }
        }
        // Bound the higher-order search regardless of wallet size. Includes
        // every largest-first prefix; no claim of global optimality.
        candidate.clear();
        const size_t width = std::min<size_t>(16, coins.size());
        auto visit = [&](auto&& self, size_t start, CAmount sum) -> void {
            for (size_t i = start; i < width; ++i) {
                const CAmount next = sum + coins[i].prev.nValue;
                candidate.push_back(i);
                if (candidate.size() >= 3) consider(next);
                if (candidate.size() < MAX_DUAL_INPUTS &&
                    (best.empty() || Estimate(candidate.size()+1, tx.vout.size()) <= fee))
                    self(self, i+1, next);
                candidate.pop_back();
            }
        };
        visit(visit, 0, 0);
        PlanCheck(!best.empty(), "Insufficient available funds or fee budget");
        for (const auto i : best) inputs.push_back(coins[i]);
    }

    void Select(AccountView& view, uint32_t account)
    {
        for (const CTxOut& out : tx.vout)
            PlanCheck(!view.history->scripts.count(RecipientID(out.scriptPubKey)), "Use a different recipient account");
        const int64_t poolMB = GetArg("-maxmempool", DEFAULT_MAX_MEMPOOL_SIZE);
        WalletCheck(poolMB > 0 && uint64_t(poolMB) <= SIZE_MAX/1000000);
        rate = std::max({CWallet::minTxFee.GetFeePerK(), minRelayTxFeeRate.GetFeePerK(),
                         payTxFee.GetFeePerK(), mempool.GetMinFee(size_t(poolMB)*1000000).GetFeePerK()});
        WalletCheck(rate > 0 && rate <= (INT64_MAX-999)/Bound(MAX_DUAL_INPUTS, MAX_DUAL_OUTPUTS));
        std::sort(view.coins.begin(), view.coins.end(), [](const OwnedCoin& a, const OwnedCoin& b) {
            if (a.prev.nValue != b.prev.nValue) return a.prev.nValue > b.prev.nValue;
            return a.point < b.point;
        });
        Choose(view.coins);
        for (const auto& coin : inputs) tx.vin.emplace_back(coin.point);
        if (change) {
            changeIndex = PlanDB().Next(account, view);
            const CKeyingMaterial profile = LoadProfile();
            const auto script = DualKey(profile, account, 1, changeIndex).Script();
            changeOutput = Position(profile, account);
            tx.vout.insert(tx.vout.begin()+changeOutput, CTxOut(change, script));
        }
        maxBytes = Bound(inputs.size(), tx.vout.size());
        WalletCheck(fee >= CWallet::GetRequiredFee(tx, maxBytes) && fee <= limit);
    }

    uint256 ID(const uint256& tip, uint32_t account) const
    {
        static const unsigned char domain[] = "dogecoin-pq:regtest:dual-plan:v2";
        CDataStream s(SER_NETWORK, PROTOCOL_VERSION);
        s << tip << account << PlanDB().Revision() << rate << limit << changeIndex << tx;
        for (const auto& coin : inputs) s << coin.prev << coin.path.branch << coin.path.index;
        uint256 hash;
        CSHA256().Write(domain, sizeof(domain)).Write(reinterpret_cast<const unsigned char*>(s.data()), s.size()).Finalize(hash.begin());
        return hash;
    }
};

static UniValue PlanPayment(const JSONRPCRequest& request, bool sign)
{
    CheckHDRequest(request, sign ? 4 : 3, sign ?
        "signdualplan account recipients max_fee_koinu plan_id" :
        "plandualpayment account recipients max_fee_koinu");
    const uint32_t account = PathNumber(request.params[0]);
    DualPlan plan(request.params[1], request.params[2]);
    std::string expected;
    if (sign) {
        PlanCheck(request.params[3].isStr(), "Expected plan ID");
        expected = request.params[3].get_str();
        PlanCheck(expected.size() == 64 && IsHex(expected), "Invalid plan ID");
    }
    AccountView view(account);
    LOCK(cs_main);
    LOCK(pwalletMain->cs_wallet);
    LOCK(cs_nWalletUnlockTime);
    LOCK(mempool.cs);
    view.Scan();
    plan.Select(view, account);
    const uint256 id = plan.ID(view.tip, account);
    UniValue result(UniValue::VOBJ);
    result.pushKV("plan_id", HexStr(id));
    result.pushKV("bestblock", view.tip.GetHex());
    result.pushKV("account", int64_t(account));
    result.pushKV("unsigned_hex", EncodeHexTx(plan.tx));
    result.pushKV("max_bytes", int64_t(plan.maxBytes));
    result.pushKV("rate_koinu_per_kb", plan.rate);
    result.pushKV("fee_koinu", plan.fee);
    result.pushKV("change_koinu", plan.change);
    result.pushKV("payment_koinu", plan.target);
    if (plan.change) {
        result.pushKV("change_index", int64_t(plan.changeIndex));
        result.pushKV("change_vout", int64_t(plan.changeOutput));
        result.pushKV("change_script", HexStr(plan.tx.vout[plan.changeOutput].scriptPubKey));
    }
    UniValue rows(UniValue::VARR);
    for (const auto& coin : plan.inputs) {
        UniValue row(UniValue::VOBJ);
        row.pushKV("txid", coin.point.hash.GetHex());
        row.pushKV("vout", int64_t(coin.point.n));
        row.pushKV("value_koinu", coin.prev.nValue);
        row.pushKV("branch", int64_t(coin.path.branch));
        row.pushKV("index", int64_t(coin.path.index));
        rows.push_back(row);
    }
    result.pushKV("inputs", rows);
    if (!sign) return result;
    PlanCheck(CRYPTO_memcmp(id.begin(), ParseHex(expected).data(), 32) == 0, "Stale or mismatched plan");
    const CKeyingMaterial profile = LoadProfile();
    for (unsigned int i = 0; i < plan.inputs.size(); ++i) {
        const OwnedCoin& coin = plan.inputs[i];
        DualKey(profile, account, coin.path.branch, coin.path.index).Sign(plan.tx, coin.prev, i);
    }
    const std::string hex = EncodeHexTx(plan.tx);
    WalletCheck(hex.size()/2 <= plan.maxBytes);
    RequireCustody();
    PlanDB().Reserve(account, plan.inputs, plan.changeIndex, id, plan.tx.GetHash());
    result.pushKV("signed_hex", hex);
    return result;
}

static UniValue PreviewPayment(const JSONRPCRequest& request) { return PlanPayment(request, false); }
static UniValue SignPayment(const JSONRPCRequest& request) { return PlanPayment(request, true); }

static void RegisterSelection(CRPCTable& table)
{
    if (!HDEnabled() || !MultiEnabled()) return;
    static const CRPCCommand commands[] = {
        {"regtest", "getdualreservation", &GetReservation, true, {"plan_id"}},
        {"regtest", "retiredualinputs", &RetireInputs, false, {"plan_id","bestblock","acknowledge_deep_reorg_risk"}},
        {"regtest", "cleardualindex", &ClearIndex, false, {}},
        {"regtest", "releasedualinputs", &ReleaseInputs, false, {"plan_id","acknowledge_signed_tx_remains_valid"}},
        {"regtest", "discoverdualhd", &DiscoverDualHD, true, {"account"}},
        {"regtest", "plandualpayment", &PreviewPayment, false, {"account","recipients","max_fee_koinu"}},
        {"regtest", "signdualplan", &SignPayment, false, {"account","recipients","max_fee_koinu","plan_id"}}
    };
    for (const auto& command : commands) table.appendCommand(command.name, &command);
}

} // namespace pqregtest
#endif
