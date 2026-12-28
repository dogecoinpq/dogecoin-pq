// Included by wallet/rpcwallet.cpp in the isolated Regtest build.
#ifndef DOGECOIN_PQ_WALLET_H
#define DOGECOIN_PQ_WALLET_H

#include "pqdual.h"
#include "wallet/pqcustody.h"

namespace pqregtest {

static bool WalletPreviewEnabled()
{
    return DualEnabled() && GetBoolArg("-pqwalletpreview", false);
}

// Read-only preview of an explicit partial transfer. Never pick additional
// coins, allocate keys, sign, unlock, modify the wallet or relay anything.
static UniValue PreviewDualMigration(const JSONRPCRequest& request)
{
    if (!WalletPreviewEnabled() || !EnsureWalletIsAvailable(request.fHelp))
        throw JSONRPCError(RPC_METHOD_NOT_FOUND, "Wallet preview unavailable");
    if (request.fHelp || request.params.size() != 6)
        throw std::runtime_error("previewdualmigration txid vout dual_script change_address keep_koinu fee_koinu");
    RPCTypeCheck(request.params, {UniValue::VSTR, UniValue::VNUM, UniValue::VSTR,
                                  UniValue::VSTR, UniValue::VNUM, UniValue::VNUM});
    const std::string txid = request.params[0].get_str();
    int32_t vout;
    const std::string hex = request.params[2].get_str();
    const std::string address = request.params[3].get_str();
    CAmount keep, fee;
    if (!ParseInt32(request.params[1].getValStr(), &vout) ||
        !ParseInt64(request.params[4].getValStr(), &keep) ||
        !ParseInt64(request.params[5].getValStr(), &fee) || fee > maxTxFee)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected integer parameters within wallet fee policy");
    if (txid.size() != 64 || !IsHex(txid) || vout < 0 || hex.size() != 136 ||
        !IsHex(hex) || address.size() > 64 || keep <= 0 || fee <= 0)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid partial migration parameters");
    const uint256 id = uint256S(txid);
    const Bytes bytes = ParseHex(hex);
    const CScript dual(bytes.begin(), bytes.end());
    const CBitcoinAddress change(address);
    CKeyID changeKey;
    if (!IsDual(dual) || std::all_of(dual.begin()+6, dual.begin()+38, [](unsigned char c){ return c == 0; }) ||
        std::all_of(dual.begin()+46, dual.begin()+66, [](unsigned char c){ return c == 0; }) ||
        !change.IsValid() || change.ToString() != address || !change.GetKeyID(changeKey) ||
        std::equal(changeKey.begin(), changeKey.end(), dual.begin()+46))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid dual destination or change");
    const CScript changeScript = GetScriptForDestination(change.Get());
    LOCK2(cs_main, pwalletMain->cs_wallet);
    if (!pwalletMain->HaveKey(changeKey))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Wallet-owned change required");
    // A locked, immature or previously spent coin can still reveal reuse.
    // CWallet history is not a global freshness oracle.
    for (const auto& entry : pwalletMain->mapWallet) {
        for (const auto& output : entry.second.tx->vout) {
            const CScript& s = output.scriptPubKey;
            if (s == changeScript ||
                (s.size() == 25 && s[0] == OP_DUP && s[1] == OP_HASH160 && s[2] == 20 &&
                 s[23] == OP_EQUALVERIFY && s[24] == OP_CHECKSIG &&
                 std::equal(s.begin()+3, s.begin()+23, dual.begin()+46)) ||
                (IsDual(s) && (std::equal(s.begin()+6, s.begin()+38, dual.begin()+6) ||
                               std::equal(s.begin()+46, s.begin()+66, dual.begin()+46) ||
                               std::equal(s.begin()+46, s.begin()+66, changeKey.begin()))))
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Destination key already in use");
        }
    }
    std::vector<COutput> coins;
    pwalletMain->AvailableCoins(coins, true);
    CAmount value = 0;
    for (const COutput& coin : coins) {
        const CTxOut& prev = coin.tx->tx->vout[coin.i];
        const CScript& script = prev.scriptPubKey;
        const bool legacy = script.size() == 25 && script[0] == OP_DUP && script[1] == OP_HASH160 &&
            script[2] == 20 && script[23] == OP_EQUALVERIFY && script[24] == OP_CHECKSIG;
        if (coin.tx->GetHash() == id && coin.i == vout && legacy && coin.fSpendable && coin.nDepth > 0)
            value = prev.nValue;
    }
    if (fee >= value || keep >= value - fee)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Unavailable input or invalid amounts");
    CMutableTransaction tx;
    tx.nVersion = 2;
    tx.vin.emplace_back(COutPoint(id, vout));
    tx.vout.emplace_back(value - fee - keep, dual);
    tx.vout.emplace_back(keep, changeScript);
    if (tx.vout[0].IsDust(CWallet::discardThreshold) || tx.vout[1].IsDust(CWallet::discardThreshold))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Output below wallet discard threshold");
    UniValue result(UniValue::VOBJ);
    result.pushKV("unsigned_hex", EncodeHexTx(tx));
    result.pushKV("transfer_koinu", value - fee - keep);
    result.pushKV("keep_koinu", keep);
    result.pushKV("fee_koinu", fee);
    return result;
}

static void RegisterWalletPreview(CRPCTable& table)
{
    RegisterCustody(table);
    if (!WalletPreviewEnabled()) return;
    static const CRPCCommand preview = {"regtest", "previewdualmigration", &PreviewDualMigration, true,
        {"txid", "vout", "dual_script", "change_address", "keep_koinu", "fee_koinu"}};
    table.appendCommand(preview.name, &preview);
}

} // namespace pqregtest
#endif
