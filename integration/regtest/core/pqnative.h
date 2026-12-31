// Included once by the disposable wallet overlay. Native keys never share
// a wrapping slot, a script or a signing context with the dual wallet.
#ifndef DOGECOIN_PQ_NATIVE_WALLET_H
#define DOGECOIN_PQ_NATIVE_WALLET_H

UniValue sendrawtransaction(const JSONRPCRequest& request);

namespace pqregtest {
static void NativeRequest(const JSONRPCRequest& request, size_t count, const char* usage)
{
    if (!NativeWalletEnabled() || !EnsureWalletIsAvailable(request.fHelp))
        throw JSONRPCError(RPC_METHOD_NOT_FOUND, "Native wallet unavailable");
    if (request.fHelp || request.params.size() != count) throw std::runtime_error(usage);
}

static unsigned char NativeOpcode()
{
    return GetBoolArg("-pqdip360v2", false) ? OP_2 : OP_3;
}

static uint256 NativeID(const CScript& script)
{
    static const unsigned char tag[] = "dogecoin-pq:regtest:dip360-recipient:v1";
    uint256 id;
    CSHA256().Write(tag, sizeof(tag)).Write(script.data(), script.size()).Finalize(id.begin());
    return id;
}

class NativeKey
{
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key{nullptr, EVP_PKEY_free};
    Bytes pub;

    void Init(CKeyingMaterial& seed)
    {
        WalletCheck(seed.size() == 32);
        const auto& scheme = *dip360::Scheme(1);
        OSSL_PARAM params[] = {OSSL_PARAM_construct_octet_string("seed", seed.data(), seed.size()),
                               OSSL_PARAM_construct_end()};
        std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx(
            EVP_PKEY_CTX_new_from_name(nullptr, scheme.name, nullptr), EVP_PKEY_CTX_free);
        EVP_PKEY* raw = nullptr;
        WalletCheck(ctx && EVP_PKEY_keygen_init(ctx.get()) == 1 &&
                    EVP_PKEY_CTX_set_params(ctx.get(), params) == 1 && EVP_PKEY_generate(ctx.get(), &raw) == 1);
        key.reset(raw);
        pub.resize(scheme.key);
        size_t n = pub.size();
        WalletCheck(EVP_PKEY_get_raw_public_key(key.get(), pub.data(), &n) == 1 && n == pub.size());
    }
public:
    explicit NativeKey(CKeyingMaterial seed)
    {
        RequireCustody();
        Init(seed);
    }

    explicit NativeKey(const UniValue& number, bool create = false)
    {
        AssertLockHeld(pwalletMain->cs_wallet);
        RequireCustody();
        const uint32_t slot = NativeBase() + Slot(number);
        SlotDB db;
        CKeyingMaterial seed;
        Bytes sealed;
        if (create) {
            seed.resize(32);
            GetStrongRandBytes(seed.data(), 32);
        } else {
            db.Load(slot, sealed);
            WalletCheck(pwalletMain->CryptRegtestSlot(false, slot, seed, sealed));
        }
        Init(seed);
        if (create) {
            WalletCheck(pwalletMain->CryptRegtestSlot(true, slot, seed, sealed));
            db.Store(slot, sealed);
        }
    }

    CScript Script() const
    {
        // External DIP-360 commitment, independent of local P2PQH.
        const unsigned char id = 1;
        uint256 commitment;
        CSHA256().Write(&id, 1).Write(pub.data(), pub.size()).Finalize(commitment.begin());
        return CScript() << opcodetype(NativeOpcode()) << ToByteVector(commitment);
    }

    // Local wallet proof only. Never accept an arbitrary signing digest.
    UniValue UpgradeProof(unsigned char role, const uint256& plan, const uint256& nonce) const
    {
        RequireCustody();
        static const unsigned char tag[] = "dogecoin-pq:regtest:dip360-upgrade-proof:v1";
        // Ephemeral per-process identity distinguishes a restore drill from
        // a second request accidentally sent to the same live wallet.
        static const uint256 instance = GetRandHash();
        uint256 digest;
        CSHA256().Write(tag, sizeof(tag)).Write(&role, 1).Write(plan.begin(), 32)
            .Write(nonce.begin(), 32).Write(instance.begin(), 32).Finalize(digest.begin());
        UniValue out(UniValue::VOBJ);
        out.pushKV("instance", HexStr(instance));
        out.pushKV("public_key", HexStr(pub));
        out.pushKV("signature", HexStr(SignDigest(digest)));
        return out;
    }

    void Sign(CMutableTransaction& tx, const CTxOut& prev, uint32_t index = 0) const
    {
        AssertLockHeld(cs_main);
        RequireCustody();
        auto& stack = tx.vin.at(index).scriptWitness.stack;
        stack = {{1}, pub, {1}}; // SIGHASH_ALL, public key, ML-DSA-44
        const CTransaction draft(tx);
        const uint256 digest = dip360::Summary(draft, *pcoinsTip).Digest(draft, index, prev);
        Bytes sig = SignDigest(digest);
        sig.push_back(1);
        stack[0].swap(sig);
    }

private:
    Bytes SignDigest(const uint256& digest) const
    {
        Bytes sig(dip360::Scheme(1)->sig);
        size_t n = sig.size();
        std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        WalletCheck(ctx && EVP_DigestSignInit_ex(ctx.get(), nullptr, nullptr, nullptr, nullptr,
                                                 key.get(), nullptr) == 1 &&
                    EVP_DigestSign(ctx.get(), sig.data(), &n, digest.begin(), 32) == 1 && n == sig.size());
        return sig;
    }
};

static UniValue NativeRecipient(const JSONRPCRequest& request, bool create)
{
    NativeRequest(request, 1, create ? "createdip360key slot" : "getdip360recipient slot");
    LOCK2(pwalletMain->cs_wallet, cs_nWalletUnlockTime);
    const CScript script = NativeKey(request.params[0], create).Script();
    if (create) WalletCheck(NativeKey(request.params[0]).Script() == script);
    UniValue out(UniValue::VOBJ);
    out.pushKV("script", HexStr(script));
    out.pushKV("recipient_id", HexStr(NativeID(script)));
    return out;
}

static UniValue CreateNativeKey(const JSONRPCRequest& r) { return NativeRecipient(r, true); }
static UniValue GetNativeRecipient(const JSONRPCRequest& r) { return NativeRecipient(r, false); }

static UniValue NativeBalance(const JSONRPCRequest& request)
{
    NativeRequest(request, 1, "getdip360balance slot");
    LOCK(cs_main);
    CScript script;
    {
        LOCK2(pwalletMain->cs_wallet, cs_nWalletUnlockTime);
        script = NativeKey(request.params[0]).Script();
    }
    FlushStateToDisk();
    std::unique_ptr<CCoinsViewCursor> cursor(pcoinsTip->Cursor());
    WalletCheck(cursor && chainActive.Tip() && cursor->GetBestBlock() == chainActive.Tip()->GetBlockHash());
    LOCK2(pwalletMain->cs_wallet, mempool.cs);
    CAmount confirmed = 0, available = 0;
    uint64_t budget = 32 * 1024 * 1024;
    size_t entries = 0;
    UniValue rows(UniValue::VARR);
    for (; cursor->Valid(); cursor->Next()) {
        WalletCheck(++entries <= 100000 && cursor->GetValueSize() <= budget);
        budget -= cursor->GetValueSize();
        uint256 id;
        CCoins coins, live;
        WalletCheck(cursor->GetKey(id) && cursor->GetValue(coins));
        if (coins.IsCoinBase()) continue;
        bool pruned = false;
        for (unsigned i = 0; i < coins.vout.size(); ++i) {
            const auto& prev = coins.vout[i];
            if (prev.IsNull() || prev.scriptPubKey != script) continue;
            WalletCheck(rows.size() < MAX_HD_COINS && MoneyRange(prev.nValue) && prev.nValue <= MAX_MONEY-confirmed);
            if (!pruned) {
                live = coins;
                mempool.pruneSpent(id, live);
                pruned = true;
            }
            const bool spendable = live.IsAvailable(i) && !pwalletMain->IsLockedCoin(id, i);
            confirmed += prev.nValue;
            if (spendable) available += prev.nValue;
            UniValue row(UniValue::VOBJ);
            row.pushKV("txid", id.GetHex());
            row.pushKV("vout", int64_t(i));
            row.pushKV("value_koinu", prev.nValue);
            row.pushKV("available", spendable);
            rows.push_back(row);
        }
    }
    UniValue out(UniValue::VOBJ);
    out.pushKV("bestblock", cursor->GetBestBlock().GetHex());
    out.pushKV("confirmed_koinu", confirmed);
    out.pushKV("available_koinu", available);
    out.pushKV("outputs", rows);
    return out;
}

static UniValue SendNativePayment(const JSONRPCRequest& request)
{
    NativeRequest(request, 7, "senddip360payment txid vout slot script recipient_id input_koinu fee_koinu");
    RPCTypeCheck(request.params, {UniValue::VSTR, UniValue::VNUM, UniValue::VNUM, UniValue::VSTR,
                                  UniValue::VSTR, UniValue::VNUM, UniValue::VNUM});
    const std::string txid = request.params[0].get_str(), hex = request.params[3].get_str();
    const std::string pin = request.params[4].get_str();
    int32_t vout;
    CAmount value, fee;
    if (txid.size() != 64 || !IsHex(txid) ||
        !ParseInt32(request.params[1].getValStr(), &vout) || vout < 0 ||
        !ParseInt64(request.params[5].getValStr(), &value) || !MoneyRange(value) ||
        !ParseInt64(request.params[6].getValStr(), &fee) || fee <= 0 || fee >= value || fee > maxTxFee ||
        hex.size() != 68 || !IsHex(hex) || pin.size() != 64 || !IsHex(pin))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid native payment parameters");
    const Bytes bytes = ParseHex(hex);
    const CScript dest(bytes.begin(), bytes.end());
    if (dest[0] != NativeOpcode() || dest[1] != 32 ||
        std::all_of(dest.begin()+2, dest.end(), [](unsigned char c){ return c == 0; }) ||
        CRYPTO_memcmp(NativeID(dest).begin(), ParseHex(pin).data(), 32) != 0)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid native recipient");
    const uint256 id = uint256S(txid);
    LOCK(cs_main);
    CMutableTransaction tx;
    tx.nVersion = 2;
    tx.vin.emplace_back(COutPoint(id, vout));
    tx.vout.emplace_back(value-fee, dest);
    {
        LOCK2(pwalletMain->cs_wallet, cs_nWalletUnlockTime);
        NativeKey source(request.params[2]);
        CCoins coins;
        if (!pcoinsTip->GetCoins(id, coins) || coins.IsCoinBase() || pwalletMain->IsLockedCoin(id, vout))
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected unlocked confirmed input");
        {
            LOCK(mempool.cs);
            mempool.pruneSpent(id, coins);
        }
        if (!coins.IsAvailable(vout) || coins.vout[vout].nValue != value ||
            coins.vout[vout].scriptPubKey != source.Script() || coins.vout[vout].scriptPubKey == dest ||
            tx.vout[0].IsDust(CWallet::discardThreshold))
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Native input or output mismatch");
        source.Sign(tx, coins.vout[vout]);
    }
    // Keep the chain lock from lookup through normal mempool admission.
    // Do not export a separately spendable signed transaction.
    JSONRPCRequest submit;
    submit.params = UniValue(UniValue::VARR);
    submit.params.push_back(EncodeHexTx(tx));
    return sendrawtransaction(submit);
}

} // namespace pqregtest

#include "wallet/pqnativehd.h"

namespace pqregtest {
static void RegisterNativeWallet(CRPCTable& table)
{
    if (!NativeWalletEnabled()) return;
    if (GetBoolArg("-pqhdwallet", false)) RegisterNativeHD(table);
    static const CRPCCommand commands[] = {
        {"regtest", "createdip360key", &CreateNativeKey, false, {"slot"}},
        {"regtest", "getdip360recipient", &GetNativeRecipient, true, {"slot"}},
        {"regtest", "getdip360balance", &NativeBalance, true, {"slot"}},
        {"regtest", "senddip360payment", &SendNativePayment, false,
         {"txid", "vout", "slot", "script", "recipient_id", "input_koinu", "fee_koinu"}}
    };
    for (const auto& command : commands) table.appendCommand(command.name, &command);
}
} // namespace pqregtest
#endif
