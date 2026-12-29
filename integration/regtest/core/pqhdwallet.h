// Included once by pqcustody.h in the disposable wallet overlay.
#ifndef DOGECOIN_PQ_HD_WALLET_H
#define DOGECOIN_PQ_HD_WALLET_H

#include "wallet/pqhdderive.h"

namespace pqregtest {

static bool HDEnabled()
{
    return CustodyEnabled() && GetBoolArg("-pqhdwallet", false);
}

static void CheckHDRequest(const JSONRPCRequest& request, size_t count, const char* usage)
{
    if (!HDEnabled() || !EnsureWalletIsAvailable(request.fHelp))
        throw JSONRPCError(RPC_METHOD_NOT_FOUND, "Dual payments unavailable");
    if (request.fHelp || request.params.size() != count) throw std::runtime_error(usage);
}

static CKeyingMaterial LoadProfile()
{
    RequireCustody();
    Bytes sealed;
    SlotDB().Load(HD_ROOT, sealed);
    CKeyingMaterial root, profile(32);
    WalletCheck(pwalletMain->CryptRegtestSlot(false, HD_ROOT, root, sealed) &&
                DualProfileSeed(root.data(), profile.data()));
    return profile;
}

inline DualKey::DualKey(const CKeyingMaterial& profile, uint32_t account, uint32_t branch, uint32_t index)
{
    RequireCustody();
    WalletCheck(profile.size() == 32);
    CKeyingMaterial seed(64);
    for (unsigned int attempt = 0; attempt < 256; ++attempt) {
        WalletCheck(DualComponent(profile.data(), account, branch, index, true, attempt, seed.data()));
        ec.Set(seed.begin(), seed.begin()+32, true);
        if (ec.IsValid()) break;
    }
    WalletCheck(ec.IsValid() && DualComponent(profile.data(), account, branch, index, false, 0, seed.data()+32));
    InitPQ(seed);
}

static uint32_t PathNumber(const UniValue& value)
{
    uint32_t n;
    if (!value.isNum() || !ParseUInt32(value.getValStr(), &n))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected unsigned path component");
    return n;
}

// Explicit paths avoid guessing issuance counters after a restore. No path
// selects the private DB record used by the HD root.
struct PaymentPath
{
    bool hd;
    uint32_t account = 0, branch = 0, index = 0;
    explicit PaymentPath(const UniValue& path)
    {
        if (!path.isArray() || (path.size() != 1 && path.size() != 3))
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected [slot] or [account,branch,index]");
        hd = path.size() == 3;
        if (!hd) {
            index = Slot(path[0]);
            return;
        }
        account = PathNumber(path[0]);
        branch = PathNumber(path[1]);
        index = PathNumber(path[2]);
        if (branch > 1 || index >= 2048)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid receive or change path");
    }

    std::unique_ptr<DualKey> Key(const CKeyingMaterial& profile) const
    {
        return std::unique_ptr<DualKey>(hd ? new DualKey(profile, account, branch, index) : new DualKey(index));
    }
};

static uint256 RecipientID(const CScript& script)
{
    static const unsigned char tag[] = "dogecoin-pq:regtest:dual-recipient:v1";
    uint256 id;
    CSHA256().Write(tag, sizeof(tag)).Write(script.data(), script.size()).Finalize(id.begin());
    return id;
}

static UniValue Recipient(const CScript& script)
{
    UniValue out(UniValue::VOBJ);
    out.pushKV("script", HexStr(script));
    out.pushKV("recipient_id", HexStr(RecipientID(script)));
    return out;
}

static UniValue InitDualHD(const JSONRPCRequest& request)
{
    CheckHDRequest(request, 0, "initdualhd");
    LOCK2(cs_main, pwalletMain->cs_wallet);
    LOCK(cs_nWalletUnlockTime);
    RequireCustody();
    CKeyingMaterial root(32), profile(32);
    GetStrongRandBytes(root.data(), 32);
    WalletCheck(DualProfileSeed(root.data(), profile.data()));
    const CScript first = DualKey(profile, 0, 0, 0).Script();
    Bytes sealed;
    WalletCheck(pwalletMain->CryptRegtestSlot(true, HD_ROOT, root, sealed));
    SlotDB().Store(HD_ROOT, sealed);
    WalletCheck(DualKey(LoadProfile(), 0, 0, 0).Script() == first);
    return Recipient(first);
}

static UniValue GetDualRecipient(const JSONRPCRequest& request)
{
    CheckHDRequest(request, 1, "getdualrecipient path");
    const PaymentPath path(request.params[0]);
    LOCK2(cs_main, pwalletMain->cs_wallet);
    LOCK(cs_nWalletUnlockTime);
    return Recipient(path.Key(path.hd ? LoadProfile() : CKeyingMaterial())->Script());
}

// Read the same confirmed UTXO cursor as gettxoutsetinfo. Reject a stale
// cursor or over-budget scan instead of returning a partial balance.
static UniValue GetDualBalance(const JSONRPCRequest& request)
{
    CheckHDRequest(request, 2, "getdualbalance start_path count");
    PaymentPath path(request.params[0]);
    const uint32_t count = PathNumber(request.params[1]);
    if (count == 0 || count > 64 || (path.hd ? count > 2048 - path.index : count != 1))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid scan range");
    LOCK(cs_main);
    std::map<Bytes, uint32_t> scripts;
    {
        LOCK2(pwalletMain->cs_wallet, cs_nWalletUnlockTime);
        const CKeyingMaterial profile = path.hd ? LoadProfile() : CKeyingMaterial();
        for (uint32_t i = 0; i < count; ++i, ++path.index)
            WalletCheck(scripts.emplace(ToByteVector(path.Key(profile)->Script()), path.index).second);
    }
    FlushStateToDisk();
    std::unique_ptr<CCoinsViewCursor> cursor(pcoinsTip->Cursor());
    WalletCheck(cursor && chainActive.Tip() && cursor->GetBestBlock() == chainActive.Tip()->GetBlockHash());
    CAmount confirmed = 0, available = 0;
    UniValue rows(UniValue::VARR);
    size_t entries = 0;
    uint64_t budget = 32 * 1024 * 1024;
    LOCK2(pwalletMain->cs_wallet, mempool.cs);
    InputDB reservations;
    for (; cursor->Valid(); cursor->Next()) {
        if (++entries > 100000 || cursor->GetValueSize() > budget)
            throw JSONRPCError(RPC_WALLET_ERROR, "Regtest UTXO scan limit exceeded");
        budget -= cursor->GetValueSize();
        uint256 id;
        CCoins coins;
        WalletCheck(cursor->GetKey(id) && cursor->GetValue(coins));
        if (coins.IsCoinBase()) continue;
        CCoins live;
        bool pruned = false;
        for (unsigned int i = 0; i < coins.vout.size(); ++i) {
            const CTxOut& prev = coins.vout[i];
            if (prev.IsNull() || prev.scriptPubKey.size() != 68) continue;
            const auto match = scripts.find(ToByteVector(prev.scriptPubKey));
            if (match == scripts.end()) continue;
            WalletCheck(rows.size() < MAX_HD_COINS && MoneyRange(prev.nValue) && prev.nValue <= MAX_MONEY-confirmed);
            if (!pruned) {
                live = coins;
                mempool.pruneSpent(id, live);
                pruned = true;
            }
            const bool locked = pwalletMain->IsLockedCoin(id, i);
            const bool pending = !live.IsAvailable(i);
            confirmed += prev.nValue;
            uint256 owner;
            const bool reserved = reservations.Held(COutPoint(id, i), owner);
            if (!locked && !pending && !reserved) available += prev.nValue;
            UniValue row(UniValue::VOBJ);
            row.pushKV("txid", id.GetHex());
            row.pushKV("vout", int64_t(i));
            row.pushKV("index", int64_t(match->second));
            row.pushKV("value_koinu", prev.nValue);
            row.pushKV("locked", locked);
            row.pushKV("reserved", reserved);
            row.pushKV("pending_spend", pending);
            rows.push_back(row);
        }
    }
    UniValue result(UniValue::VOBJ);
    result.pushKV("bestblock", cursor->GetBestBlock().GetHex());
    result.pushKV("start_path", request.params[0]);
    result.pushKV("count", int64_t(count));
    result.pushKV("confirmed_koinu", confirmed);
    result.pushKV("available_koinu", available);
    result.pushKV("outputs", rows);
    return result;
}

static CScript CheckedRecipient(const std::string& hex, const std::string& pin)
{
    if (hex.size() != 136 || !IsHex(hex) || pin.size() != 64 || !IsHex(pin))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid dual recipient encoding");
    const Bytes bytes = ParseHex(hex);
    const CScript dest(bytes.begin(), bytes.end());
    if (!IsDual(dest) || hex != HexStr(dest) ||
        std::all_of(dest.begin()+6, dest.begin()+38, [](unsigned char c){ return c == 0; }) ||
        std::all_of(dest.begin()+46, dest.begin()+66, [](unsigned char c){ return c == 0; }) ||
        CRYPTO_memcmp(RecipientID(dest).begin(), ParseHex(pin).data(), 32) != 0)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid recipient or mismatched ID");
    return dest;
}

static UniValue SignDualPayment(const JSONRPCRequest& request)
{
    CheckHDRequest(request, 7, "signdualpayment txid vout path script recipient_id input_koinu fee_koinu");
    RPCTypeCheck(request.params, {UniValue::VSTR, UniValue::VNUM, UniValue::VARR, UniValue::VSTR,
                                  UniValue::VSTR, UniValue::VNUM, UniValue::VNUM});
    const PaymentPath path(request.params[2]);
    const std::string txid = request.params[0].get_str(), hex = request.params[3].get_str();
    const std::string pin = request.params[4].get_str();
    int32_t vout;
    CAmount value, fee;
    if (txid.size() != 64 || !IsHex(txid) ||
        !ParseInt32(request.params[1].getValStr(), &vout) || vout < 0 ||
        !ParseInt64(request.params[5].getValStr(), &value) || !MoneyRange(value) ||
        !ParseInt64(request.params[6].getValStr(), &fee) || fee <= 0 || fee >= value || fee > maxTxFee)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid payment parameters");
    const CScript dest = CheckedRecipient(hex, pin);
    LOCK2(cs_main, pwalletMain->cs_wallet);
    LOCK(cs_nWalletUnlockTime);
    RequireCustody();
    const auto source = path.Key(path.hd ? LoadProfile() : CKeyingMaterial());
    return SignToScript(uint256S(txid), vout, *source, dest, value, fee);
}

} // namespace pqregtest

#include "wallet/pqselection.h"

namespace pqregtest {

static void RegisterHDWallet(CRPCTable& table)
{
    if (!HDEnabled()) return;
    RegisterSelection(table);
    static const CRPCCommand commands[] = {
        {"regtest", "initdualhd", &InitDualHD, false, {}},
        {"regtest", "getdualrecipient", &GetDualRecipient, true, {"path"}},
        {"regtest", "getdualbalance", &GetDualBalance, true, {"start_path","count"}},
        {"regtest", "signdualpayment", &SignDualPayment, false,
         {"txid","vout","path","script","recipient_id","input_koinu","fee_koinu"}}
    };
    for (const auto& command : commands) table.appendCommand(command.name, &command);
}

} // namespace pqregtest
#endif
