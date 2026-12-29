// Opt-in disposable Regtest wallet. No seed import, export or automatic relay on preview.
#ifndef DOGECOIN_PQ_NATIVE_HD_H
#define DOGECOIN_PQ_NATIVE_HD_H

#include <functional>
#include <tuple>

namespace pqregtest {
namespace nativehd {
constexpr uint32_t WINDOW = 16;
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
        PlanCheck(path.branch <= 1 && path.index < WINDOW, "Outside native account window");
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
};

class ChangeDB : public InputDB
{
public:
    // Only DB_NOTFOUND means free. Database errors must abort planning.
    bool Used(const uint256& id) { return Present(std::make_pair(std::string("dpqchange1"), id)); }
    void Reserve(const uint256& id)
    {
        activeTxn = bitdb.TxnBegin(DB_TXN_SYNC);
        WalletCheck(activeTxn && Write(std::make_pair(std::string("dpqchange1"), id), uint8_t(1), false));
        WalletCheck(TxnCommit());
        IncrementUpdateCounter();
    }
};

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
    const CScript script = NativeKey(account.Child({PathNumber(r.params[1]), PathNumber(r.params[2])})).Script();
    UniValue out(UniValue::VOBJ);
    out.pushKV("address", Address(script));
    out.pushKV("script", HexStr(script));
    out.pushKV("recipient_id", HexStr(NativeID(script)));
    return out;
}

struct Coin
{
    COutPoint point;
    CTxOut prev;
    HDPosition path;
};

struct View
{
    std::map<CScript, HDPosition> paths;
    CScript change[WINDOW];
    bool seen[WINDOW] = {};
    std::vector<Coin> coins;
    CAmount confirmed = 0, available = 0;

    void Observe(const CTransaction& tx, bool pending)
    {
        CCoins chain, live;
        bool loaded = false;
        for (unsigned i = 0; i < tx.vout.size(); ++i) {
            const CTxOut& prev = tx.vout[i];
            const auto it = paths.find(prev.scriptPubKey);
            if (it == paths.end()) continue;
            const HDPosition path = it->second;
            if (path.branch) seen[path.index] = true;
            if (pending || tx.IsCoinBase()) continue;
            const auto& id = tx.GetHash();
            if (!loaded) {
                if (!pcoinsTip->GetCoins(id, chain)) {
                    // A fully spent transaction still consumes its change paths.
                    pending = true;
                    continue;
                }
                live = chain;
                mempool.pruneSpent(id, live);
                loaded = true;
            }
            if (!chain.IsAvailable(i)) continue;
            WalletCheck(chain.vout[i] == prev && MoneyRange(prev.nValue) && prev.nValue <= MAX_MONEY-confirmed);
            confirmed += prev.nValue;
            if (!live.IsAvailable(i) || pwalletMain->IsLockedCoin(id, i) || !prev.nValue) continue;
            WalletCheck(coins.size() < MAX_HD_COINS);
            available += prev.nValue;
            coins.push_back({COutPoint(id, i), prev, path});
        }
    }

    explicit View(const Account& account)
    {
        AssertLockHeld(cs_main);
        AssertLockHeld(mempool.cs);
        for (uint32_t branch : {0U, 1U}) {
            for (uint32_t i = 0; i < WINDOW; ++i) {
                HDPosition path{branch, i};
                CScript script = NativeKey(account.Child(path)).Script();
                WalletCheck(paths.emplace(script, path).second);
                if (branch) change[i] = script;
            }
        }
        WalletCheck(chainActive.Tip() && chainActive.Height() <= 4096);
        uint64_t bytes = 0;
        for (int h = 1; h <= chainActive.Height(); ++h) {
            CBlock block;
            WalletCheck(ReadBlockFromDisk(block, chainActive[h], Params().GetConsensus(h)));
            bytes += ::GetSerializeSize(block, SER_NETWORK, PROTOCOL_VERSION);
            WalletCheck(bytes <= 64*1024*1024);
            for (const auto& tx : block.vtx) Observe(*tx, false);
        }
        std::vector<uint256> pending;
        mempool.queryHashes(pending);
        for (const auto& id : pending) {
            const auto tx = mempool.get(id);
            WalletCheck(bool(tx));
            bytes += ::GetSerializeSize(*tx, SER_NETWORK, PROTOCOL_VERSION);
            WalletCheck(bytes <= 64*1024*1024);
            Observe(*tx, true);
        }
        RequireCustody();
    }
};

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
    return out;
}

static CAmount Amount(const UniValue& value)
{
    CAmount n;
    PlanCheck(value.isNum() && ParseInt64(value.getValStr(), &n) && n > 0 && MoneyRange(n),
              "Expected positive integer koinu");
    return n;
}

// Evaluate all singles and descending prefixes, then a bounded subset search.
// Prefer exact matches, fewer signatures and smaller change, in that order.
static std::vector<Coin> Select(std::vector<Coin>& coins, CAmount target, CAmount& change)
{
    std::sort(coins.begin(), coins.end(), [](const Coin& a, const Coin& b) {
        return a.prev.nValue == b.prev.nValue ? a.point < b.point : a.prev.nValue > b.prev.nValue;
    });
    std::vector<Coin> best, current;
    auto consider = [&](CAmount sum) {
        if (sum < target) return false;
        const CAmount left = sum-target;
        if (left && left < std::max(CWallet::discardThreshold, nDustLimit)) return false;
        if (best.empty() || std::make_tuple(left != 0, current.size(), left) <
                            std::make_tuple(change != 0, best.size(), change)) {
            best = current;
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
        if (current.size() >= 8) return;
        for (size_t i = start; i < coins.size() && visits < 4096; ++i) {
            ++visits;
            current.push_back(coins[i]);
            const CAmount next = sum + coins[i].prev.nValue;
            if (!consider(next)) search(i+1, next);
            current.pop_back();
        }
    };
    search(0, 0);
    PlanCheck(!best.empty(), "No non-dust payment found within search and input limits");
    return best;
}

static UniValue Payment(const JSONRPCRequest& r, bool send)
{
    NativeRequest(r, send ? 4 : 3, send ? "senddip360hdpayment account recipients fee_koinu plan_id" :
                                         "plandip360payment account recipients fee_koinu");
    const auto& rows = r.params[1];
    const CAmount fee = Amount(r.params[2]);
    PlanCheck(rows.isArray() && rows.size() && rows.size() <= 8 && fee <= maxTxFee, "Invalid payment or fee");
    CMutableTransaction tx;
    tx.nVersion = 2;
    CAmount target = fee;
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
    {
        LOCK(pwalletMain->cs_wallet);
        LOCK(cs_nWalletUnlockTime);
        LOCK(mempool.cs);
        Account account(r.params[0]);
        View view(account);
        for (const auto& dest : destinations)
            PlanCheck(!view.paths.count(dest), "Unexpected same-account destination");
        CAmount change = 0;
        const auto selected = Select(view.coins, target, change);
        CDataStream data(SER_GETHASH, 0);
        const uint256 tip = chainActive.Tip()->GetBlockHash();
        data << tip << account.number << fee;
        UniValue inputs(UniValue::VARR);
        for (const auto& coin : selected) {
            tx.vin.emplace_back(coin.point);
            data << coin.prev << coin.path.branch << coin.path.index;
            UniValue row(UniValue::VOBJ);
            row.pushKV("txid", coin.point.hash.GetHex());
            row.pushKV("vout", int64_t(coin.point.n));
            row.pushKV("value_koinu", coin.prev.nValue);
            inputs.push_back(row);
        }
        ChangeDB db;
        uint256 marker;
        std::string address;
        if (change) {
            for (uint32_t i = 0; i < WINDOW; ++i) {
                if (view.seen[i]) continue;
                marker = account.Marker(view.change[i]);
                if (db.Used(marker)) continue;
                address = Address(view.change[i]);
                tx.vout.emplace_back(change, view.change[i]);
                break;
            }
            PlanCheck(!address.empty(), "Native change window exhausted");
        }
        data << tx;
        static const unsigned char domain[] = "dogecoin-pq:regtest:dip360-plan:v1";
        uint256 id;
        CSHA256().Write(domain, sizeof(domain)).Write(reinterpret_cast<const unsigned char*>(data.data()),
                                                     data.size()).Finalize(id.begin());
        if (!send) {
            UniValue out(UniValue::VOBJ);
            out.pushKV("plan_id", HexStr(id));
            out.pushKV("bestblock", tip.GetHex());
            out.pushKV("inputs", inputs);
            out.pushKV("recipients", rows);
            out.pushKV("fee_koinu", fee);
            out.pushKV("change_koinu", change);
            out.pushKV("change_address", address);
            return out;
        }
        CheckID(r.params[3], id);
        for (size_t i = 0; i < selected.size(); ++i) {
            const auto& coin = selected[i];
            NativeKey key(account.Child(coin.path));
            WalletCheck(key.Script() == coin.prev.scriptPubKey);
            key.Sign(tx, coin.prev, i);
        }
        RequireCustody();
        // Never roll this back on relay failure or reorg.
        if (change) db.Reserve(marker);
    }
    JSONRPCRequest submit;
    submit.params = UniValue(UniValue::VARR);
    submit.params.push_back(EncodeHexTx(tx));
    return sendrawtransaction(submit);
}

static UniValue Plan(const JSONRPCRequest& r) { return Payment(r, false); }
static UniValue Send(const JSONRPCRequest& r) { return Payment(r, true); }
} // namespace nativehd

static void RegisterNativeHD(CRPCTable& table)
{
    static const CRPCCommand commands[] = {
        {"regtest", "initdip360hd", &nativehd::Init, false, {}},
        {"regtest", "getdip360hdrecipient", &nativehd::Recipient, true, {"account","branch","index"}},
        {"regtest", "getdip360hdbalance", &nativehd::Balance, true, {"account"}},
        {"regtest", "plandip360payment", &nativehd::Plan, true, {"account","recipients","fee_koinu"}},
        {"regtest", "senddip360hdpayment", &nativehd::Send, false, {"account","recipients","fee_koinu","plan_id"}}
    };
    for (const auto& command : commands) table.appendCommand(command.name, &command);
}
} // namespace pqregtest
#endif
