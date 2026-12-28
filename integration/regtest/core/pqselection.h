// Opt-in Regtest HD discovery, planning and signing. No implicit relay.
#ifndef DOGECOIN_PQ_SELECTION_H
#define DOGECOIN_PQ_SELECTION_H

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

struct AccountView
{
    std::map<Bytes, HDPosition> scripts;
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
        for (uint32_t branch = 0; branch < 2; ++branch) {
            for (uint32_t i = 0; i < 2048; ++i) {
                const CScript script = DualKey(profile, account, branch, i).Script();
                WalletCheck(scripts.emplace(ToByteVector(script), HDPosition{branch, i}).second);
            }
        }
    }

    void Observe(const CTransaction& tx, bool inPool)
    {
        CCoins chain, live;
        bool loaded = false;
        for (unsigned int n = 0; n < tx.vout.size(); ++n) {
            const CTxOut& prev = tx.vout[n];
            if (prev.scriptPubKey.size() != 68) continue;
            const auto it = scripts.find(ToByteVector(prev.scriptPubKey));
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
            if (!locked && !pending) {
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
        uint64_t used = 0;
        // Bound this disposable-chain experiment and fail on missing blocks.
        for (int height = 1; height <= chainActive.Height(); ++height) {
            CBlock block;
            WalletCheck(ReadBlockFromDisk(block, chainActive[height], Params().GetConsensus(height)));
            used += ::GetSerializeSize(block, SER_NETWORK, PROTOCOL_VERSION);
            WalletCheck(used <= 64 * 1024 * 1024);
            for (const auto& tx : block.vtx) Observe(*tx, false);
        }
        std::vector<uint256> pending;
        mempool.queryHashes(pending);
        for (const auto& id : pending) {
            const CTransactionRef tx = mempool.get(id);
            WalletCheck(bool(tx));
            used += ::GetSerializeSize(*tx, SER_NETWORK, PROTOCOL_VERSION);
            WalletCheck(used <= 64 * 1024 * 1024);
            Observe(*tx, true);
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
    result.pushKV("seen_paths", paths);
    result.pushKV("confirmed_koinu", view.confirmed);
    result.pushKV("available_koinu", view.available);
    result.pushKV("outputs", view.rows);
    return result;
}

// A successful signature can leave the process before the transaction is
// broadcast. Remember the change path before returning signed bytes.
class ChangeDB : public CWalletDB
{
    uint32_t account;
    std::pair<std::string, uint64_t> Key(uint32_t index) const
    {
        return std::make_pair(std::string("pqchange1"), (uint64_t(account) << 32) | index);
    }
public:
    explicit ChangeDB(uint32_t a) : CWalletDB(pwalletMain->strWalletFile), account(a) {}
    uint32_t Next(const AccountView& view)
    {
        for (uint32_t i = 0; i < 2048; ++i)
            if (!view.seen.count({1, i}) && !Exists(Key(i))) return i;
        throw JSONRPCError(RPC_WALLET_ERROR, "Change branch exhausted");
    }
    void Reserve(uint32_t index, const uint256& plan)
    {
        activeTxn = bitdb.TxnBegin(DB_TXN_SYNC);
        WalletCheck(activeTxn && Write(Key(index), plan, false) && TxnCommit());
        IncrementUpdateCounter();
    }
};

struct DualPlan
{
    CMutableTransaction tx;
    std::vector<OwnedCoin> inputs;
    CAmount target = 0, fee = 0, change = 0, rate = 0, limit = 0;
    uint32_t changeIndex = 2048;
    unsigned int maxBytes = 0;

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

    bool Fits(CAmount sum, unsigned int n) const
    {
        if (sum < target) return false;
        const CAmount remainder = sum-target;
        const CAmount withChange = Estimate(n, tx.vout.size()+1);
        if (MakeChange(remainder, withChange))
            return withChange <= limit;
        return remainder >= Estimate(n, tx.vout.size()) && remainder <= limit;
    }

    void Select(AccountView& view, uint32_t account)
    {
        for (const CTxOut& out : tx.vout)
            PlanCheck(!view.scripts.count(ToByteVector(out.scriptPubKey)), "Use a different recipient account");
        const int64_t poolMB = GetArg("-maxmempool", DEFAULT_MAX_MEMPOOL_SIZE);
        WalletCheck(poolMB > 0 && uint64_t(poolMB) <= SIZE_MAX/1000000);
        rate = std::max({CWallet::minTxFee.GetFeePerK(), minRelayTxFeeRate.GetFeePerK(),
                         payTxFee.GetFeePerK(), mempool.GetMinFee(size_t(poolMB)*1000000).GetFeePerK()});
        WalletCheck(rate > 0 && rate <= (INT64_MAX-999)/Bound(MAX_DUAL_INPUTS, MAX_DUAL_OUTPUTS));
        std::sort(view.coins.begin(), view.coins.end(), [](const OwnedCoin& a, const OwnedCoin& b) {
            if (a.prev.nValue != b.prev.nValue) return a.prev.nValue > b.prev.nValue;
            return a.point < b.point;
        });
        // Prefer the smallest sufficient single coin. Otherwise take a
        // deterministic largest-first prefix, with a hard input budget.
        CAmount sum = 0;
        for (auto it = view.coins.rbegin(); it != view.coins.rend(); ++it) {
            if (!Fits(it->prev.nValue, 1)) continue;
            inputs.push_back(*it);
            sum = it->prev.nValue;
            break;
        }
        if (inputs.empty()) {
            for (const auto& coin : view.coins) {
                if (inputs.size() == MAX_DUAL_INPUTS) break;
                inputs.push_back(coin);
                sum += coin.prev.nValue;
                if (Fits(sum, inputs.size())) break;
            }
        }
        PlanCheck(!inputs.empty() && Fits(sum, inputs.size()), "Insufficient available funds or fee budget");
        for (const auto& coin : inputs) tx.vin.emplace_back(coin.point);
        const CAmount withChange = Estimate(inputs.size(), tx.vout.size()+1);
        if (MakeChange(sum-target, withChange)) {
            change = sum-target-withChange;
            changeIndex = ChangeDB(account).Next(view);
            const auto script = DualKey(LoadProfile(), account, 1, changeIndex).Script();
            tx.vout.emplace_back(change, script);
        }
        fee = sum-target-change;
        maxBytes = Bound(inputs.size(), tx.vout.size());
        WalletCheck(fee >= CWallet::GetRequiredFee(tx, maxBytes) && fee <= limit);
    }

    uint256 ID(const uint256& tip, uint32_t account) const
    {
        static const unsigned char domain[] = "dogecoin-pq:regtest:dual-plan:v1";
        CDataStream s(SER_NETWORK, PROTOCOL_VERSION);
        s << tip << account << rate << limit << changeIndex << tx;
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
        result.pushKV("change_script", HexStr(plan.tx.vout.back().scriptPubKey));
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
    if (plan.change) ChangeDB(account).Reserve(plan.changeIndex, id);
    result.pushKV("signed_hex", hex);
    return result;
}

static UniValue PreviewPayment(const JSONRPCRequest& request) { return PlanPayment(request, false); }
static UniValue SignPayment(const JSONRPCRequest& request) { return PlanPayment(request, true); }

static void RegisterSelection(CRPCTable& table)
{
    if (!HDEnabled() || !MultiEnabled()) return;
    static const CRPCCommand commands[] = {
        {"regtest", "discoverdualhd", &DiscoverDualHD, true, {"account"}},
        {"regtest", "plandualpayment", &PreviewPayment, false, {"account","recipients","max_fee_koinu"}},
        {"regtest", "signdualplan", &SignPayment, false, {"account","recipients","max_fee_koinu","plan_id"}}
    };
    for (const auto& command : commands) table.appendCommand(command.name, &command);
}

} // namespace pqregtest
#endif
