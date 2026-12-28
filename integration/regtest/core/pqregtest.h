// Regtest fixture RPCs for Core 1.14.9. The optional dual spend rule lives
// separately in pqdual.h and is called from validation.cpp.
#ifndef DOGECOIN_PQ_REGTEST_H
#define DOGECOIN_PQ_REGTEST_H

#include "pqdual.h"

#include "coins.h"
#include "crypto/sha256.h"
#include "streams.h"

#include <array>
#include <memory>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "The regtest ML-DSA verifier requires OpenSSL 3.5 or newer"
#endif

namespace pqregtest {

static const unsigned char ML44 = 0x01;
static const unsigned char ALL = 0x01;

static bool Enabled()
{
    return Params().NetworkIDString() == CBaseChainParams::REGTEST &&
           GetBoolArg("-pqregtest", false);
}

static void RequireEnabled()
{
    if (!Enabled()) throw JSONRPCError(RPC_METHOD_NOT_FOUND, "Regtest experiment disabled");
}

static UniValue GenerateFixture(const JSONRPCRequest& request)
{
    RequireEnabled();
    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error("generatepqfixture \"commitment\"\nMine one regtest coinbase with a local ML-DSA-44 program.");
    const std::string hex = request.params[0].get_str();
    if (hex.size() != 64 || !IsHex(hex))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected 32-byte public commitment");
    std::vector<unsigned char> payload{0, ML44};
    const auto hash = ParseHex(hex);
    payload.insert(payload.end(), hash.begin(), hash.end());
    auto script = std::make_shared<CReserveScript>();
    script->reserveScript << OP_0 << payload;
    {
        LOCK(cs_main);
        if (chainActive.Height() != 0)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Fixture requires a fresh regtest chain");
    }
    return generateBlocks(script, 1, 1000000, false, 0);
}

struct Candidate {
    CMutableTransaction tx;
    std::array<unsigned char, 1312> key;
    std::array<unsigned char, 2420> signature;
};

static void Expect(bool ok)
{
    if (!ok) throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "Unsupported or malformed PQ fixture");
}

// Read CompactSize before allocating. Only one input and one output are in scope.
static Candidate Decode(const std::string& hex)
{
    Expect(hex.size() <= 2 * 16384 && IsHex(hex));
    CDataStream s(ParseHex(hex), SER_NETWORK, PROTOCOL_VERSION);
    Candidate c;
    auto& tx = c.tx;
    tx.vin.resize(1);
    tx.vout.resize(1);
    auto& input = tx.vin[0];
    auto& output = tx.vout[0];
    unsigned char marker, flag, entry, algorithm, mode;
    s >> tx.nVersion >> marker >> flag;
    Expect(tx.nVersion == 3 && marker == 0 && flag == 2 && ReadCompactSize(s) == 1);
    s >> input.prevout;
    Expect(!input.prevout.IsNull() && ReadCompactSize(s) == 0);
    s >> input.nSequence;
    Expect(ReadCompactSize(s) == 1);
    s >> output.nValue;
    const uint64_t length = ReadCompactSize(s);
    Expect(MoneyRange(output.nValue) && length <= MAX_SCRIPT_SIZE && length <= s.size());
    output.scriptPubKey.resize(length);
    if (length) s.read(reinterpret_cast<char*>(output.scriptPubKey.data()), length);
    s >> entry >> algorithm >> mode;
    Expect(entry == 1 && algorithm == ML44 && mode == ALL);
    Expect(ReadCompactSize(s) == c.key.size());
    s.read(reinterpret_cast<char*>(c.key.data()), c.key.size());
    Expect(ReadCompactSize(s) == c.signature.size());
    s.read(reinterpret_cast<char*>(c.signature.data()), c.signature.size());
    s >> tx.nLockTime;
    Expect(s.empty());
    return c;
}

static uint256 Digest(const CDataStream& s)
{
    uint256 out;
    CSHA256().Write(reinterpret_cast<const unsigned char*>(s.data()), s.size()).Finalize(out.begin());
    return out;
}

template <typename T>
static uint256 FieldHash(const T& field)
{
    CDataStream s(SER_NETWORK, PROTOCOL_VERSION);
    s << field;
    return Digest(s);
}

// DIP-PQ-0003 section 4, SIGHASH_ALL, input index zero. Core serializes
// outpoints in wire order and scripts with their minimal CompactSize prefix.
static uint256 SigHash(const CMutableTransaction& tx, const CTxOut& prev)
{
    static const unsigned char tag[] = "dogecoin-pq:sighash:v3";
    uint256 tagHash;
    CSHA256().Write(tag, sizeof(tag) - 1).Finalize(tagHash.begin());
    const auto& in = tx.vin[0];
    CDataStream s(SER_NETWORK, PROTOCOL_VERSION);
    s << tagHash << tagHash << uint8_t(0) << ALL << tx.nVersion << tx.nLockTime
      << FieldHash(in.prevout) << FieldHash(prev.nValue)
      << FieldHash(static_cast<const CScriptBase&>(prev.scriptPubKey))
      << FieldHash(in.nSequence) << FieldHash(tx.vout[0])
      << uint32_t(0) << in.prevout << prev.nValue << ML44;
    return Digest(s);
}

static bool Committed(const Candidate& c, const CScript& spk)
{
    if (spk.size() != 36 || spk[0] != OP_0 || spk[1] != 34 || spk[2] != 0 || spk[3] != ML44)
        return false;
    static const unsigned char domain[] = "dogecoin-pq:p2pqh:v1";
    uint256 hash;
    // sizeof includes the specified domain separator byte.
    CSHA256().Write(domain, sizeof(domain)).Write(&ML44, 1)
        .Write(c.key.data(), c.key.size()).Finalize(hash.begin());
    return CRYPTO_memcmp(hash.begin(), &spk[4], 32) == 0;
}

static bool Verify(const Candidate& c, const uint256& digest)
{
    unsigned char context[] = "dogecoin-pq:tx:v3:regtest";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string("context-string", context, sizeof(context) - 1),
        OSSL_PARAM_construct_end()
    };
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
        EVP_PKEY_new_raw_public_key_ex(nullptr, "ML-DSA-44", nullptr, c.key.data(), c.key.size()), EVP_PKEY_free);
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!key || !ctx || EVP_DigestVerifyInit_ex(ctx.get(), nullptr, nullptr, nullptr, nullptr, key.get(), params) != 1)
        throw JSONRPCError(RPC_INTERNAL_ERROR, "Cannot initialize ML-DSA-44 verifier");
    const int result = EVP_DigestVerify(ctx.get(), c.signature.data(), c.signature.size(), digest.begin(), 32);
    if (result < 0) throw JSONRPCError(RPC_INTERNAL_ERROR, "ML-DSA-44 verification failed internally");
    return result == 1;
}

static UniValue CheckInput(const JSONRPCRequest& request)
{
    RequireEnabled();
    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error("checkpqinput \"hex\"\nCheck one regtest input signature against the current chain snapshot. No submission.");
    Candidate c;
    try {
        c = Decode(request.params[0].get_str());
    } catch (const std::ios_base::failure&) {
        throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "Malformed PQ fixture");
    }
    const auto& op = c.tx.vin[0].prevout;
    CTxOut prev;
    uint256 tip;
    bool mature;
    {
        LOCK(cs_main);
        const CCoins* coins = pcoinsTip->AccessCoins(op.hash);
        if (!coins || !coins->IsAvailable(op.n))
            throw JSONRPCError(RPC_VERIFY_ERROR, "Previous output unavailable");
        prev = coins->vout[op.n];
        tip = chainActive.Tip()->GetBlockHash();
        mature = !coins->IsCoinBase() ||
            chainActive.Height() + 1 - int(coins->nHeight) >= Params().GetConsensus(coins->nHeight).nCoinbaseMaturity;
    }
    if (!Committed(c, prev.scriptPubKey))
        throw JSONRPCError(RPC_VERIFY_REJECTED, "Previous output commitment mismatch");
    if (c.tx.vout[0].nValue > prev.nValue)
        throw JSONRPCError(RPC_VERIFY_REJECTED, "Output exceeds input");
    const uint256 digest = SigHash(c.tx, prev);
    UniValue result(UniValue::VOBJ);
    result.pushKV("signature_valid", Verify(c, digest));
    result.pushKV("coinbase_mature_next_block", mature);
    result.pushKV("tip", tip.GetHex());
    result.pushKV("txid", c.tx.GetHash().GetHex());
    result.pushKV("digest", HexStr(digest.begin(), digest.end()));
    return result;
}

static UniValue GenerateDualFixture(const JSONRPCRequest& request)
{
    if (!DualEnabled()) throw JSONRPCError(RPC_METHOD_NOT_FOUND, "Dual Regtest disabled");
    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error("generatedualfixture \"commitment_and_key_hash\"");
    const std::string hex = request.params[0].get_str();
    if (hex.size() != 104 || !IsHex(hex))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected 32-byte commitment and 20-byte key hash");
    const auto data = ParseHex(hex);
    const Bytes ecHash(data.begin() + 32, data.end());
    auto script = std::make_shared<CReserveScript>();
    script->reserveScript = DualScript(Bytes(data.begin(), data.begin() + 32), ecHash);
    {
        LOCK(cs_main);
        if (chainActive.Height() != 0)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Fixture requires a fresh regtest chain");
    }
    return generateBlocks(script, 1, 1000000, false, 0);
}

static void Register(CRPCTable& table)
{
    if (!Enabled()) return;
    static const CRPCCommand cmds[] = {
        {"regtest", "generatepqfixture", &GenerateFixture, false, {"commitment"}},
        {"regtest", "checkpqinput", &CheckInput, true, {"hex"}}
    };
    for (const auto& cmd : cmds) table.appendCommand(cmd.name, &cmd);
    if (DualEnabled()) {
        static const CRPCCommand dual = {"regtest", "generatedualfixture", &GenerateDualFixture, false, {"data"}};
        table.appendCommand(dual.name, &dual);
    }
}

} // namespace pqregtest
#endif
