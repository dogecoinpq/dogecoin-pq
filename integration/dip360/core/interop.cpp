// Offline, fixed synthetic fixtures only. Link to the same Core build as
// the Regtest daemon. No wallet, RPC server, block database or peer.
#include "pqdip360.h"
#include "policy/policy.h"
#include "utilstrencodings.h"
#include "validation.h"
#include <univalue.h>
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

using Bytes = std::vector<unsigned char>;

static void Require(bool ok, const char* what)
{
    if (!ok) throw std::runtime_error(what);
}

static UniValue Read(const char* path)
{
    std::ifstream f(path);
    UniValue result;
    Require(f.good() && result.read(std::string(std::istreambuf_iterator<char>(f), {})), "fixture");
    return result;
}

static Bytes Decode(const UniValue& v)
{
    const auto& s = v.get_str();
    Require(IsHex(s), "hex");
    return ParseHex(s);
}

static void Match(const UniValue& v, uint256 hash, bool display = false)
{
    const auto want = Decode(v);
    if (display) std::reverse(hash.begin(), hash.end());
    Require(want.size() == 32 && CRYPTO_memcmp(want.data(), hash.begin(), 32) == 0, "hash");
}

template<typename Tx> static Bytes Encode(const Tx& tx, int flags = 0)
{
    CDataStream s(SER_NETWORK, PROTOCOL_VERSION | flags);
    s << tx;
    return Bytes(s.begin(), s.end());
}

static CMutableTransaction Parse(const Bytes& raw)
{
    CDataStream s(raw, SER_NETWORK, PROTOCOL_VERSION);
    CMutableTransaction tx;
    s >> tx;
    Require(s.empty(), "trailing bytes");
    return tx;
}

// Reuse the signed transaction, but the earlier digest-only fixture
// has synthetic repeated-byte programs, not the signed fixture's keys.
static void Digests(const CTransaction& tx, const UniValue& hashes)
{
    size_t k = 0;
    Require(hashes.size() == 24, "digest count");
    for (int version : {2, 3}) {
        CCoinsView base;
        CCoinsViewCache view(&base);
        for (size_t i = 0; i < 2; ++i) {
            const auto& pt = tx.vin[i].prevout;
            auto coins = view.ModifyNewCoins(pt.hash, false);
            coins->vout.resize(pt.n+1);
            CScript script;
            script << (version == 2 ? OP_2 : OP_3) << Bytes(32, 0x61+i);
            coins->vout[pt.n] = CTxOut(100+i, script);
        }
        dip360::Summary summary(tx, view);
        for (uint32_t i = 0; i < 2; ++i) {
            for (unsigned char mode : {1, 2, 3, 129, 130, 131}) {
                CMutableTransaction copy(tx);
                copy.vin[i].scriptWitness.stack[0].back() = mode;
                Match(hashes[k++], summary.Digest(CTransaction(copy), i, view.GetOutputFor(tx.vin[i])));
            }
        }
    }
}

static void Check(const CTransaction& tx, const CCoinsViewCache& view, bool valid)
{
    CValidationState state;
    unsigned int flags = 0;
    bool scripts = false;
    bool ok = dip360::Check(tx, view, state, flags, scripts);
    if (valid) Require(ok && scripts && (flags & SCRIPT_VERIFY_WITNESS), "verification");
    else Require(!ok && state.GetRejectReason() == "bad-dip360-signature", "signature refusal");
}

template<typename F> static void Measure(const char* name, F fn)
{
    constexpr int count = 1000;
    fn();
    auto start = std::chrono::steady_clock::now();
    for (int i = 0; i < count; ++i) fn();
    auto elapsed = std::chrono::steady_clock::now()-start;
    std::cout << name << " " << count << " "
              << std::chrono::duration_cast<std::chrono::nanoseconds>(elapsed).count()/count
              << " ns/op\n";
}

int main(int argc, char** argv)
try {
    Require(argc == 3 || (argc == 4 && std::string(argv[3]) == "--bench"), "expected interop and digest files");
    const char* args[] = {"interop", "-pqregtest", "-pqdip360"};
    ParseParameters(3, args);
    SelectParams(CBaseChainParams::REGTEST);
    Require(dip360::Enabled() && !GetBoolArg("-pqdip360v2", false), "Regtest v3 only");
    const auto v = Read(argv[1]);
    const auto raw = Decode(v["wire_hex"]);
    const CTransaction tx(Parse(raw));
    Require(v["program_version"].get_int() == 3 && tx.vin.size() == 2 && tx.vout.size() == 2 &&
            v["prevouts"].size() == 2 && tx.vin[0].prevout.hash != tx.vin[1].prevout.hash, "layout");
    Require(Encode(tx) == raw && Encode(tx, SERIALIZE_TRANSACTION_NO_WITNESS) == Decode(v["stripped_hex"]), "wire");
    Match(v["txid"], tx.GetHash(), true);
    Match(v["wtxid"], tx.GetWitnessHash(), true);
    Require(v["bytes"].get_int() == int(raw.size()) && v["weight"].get_int() == GetTransactionWeight(tx) &&
            v["vbytes"].get_int() == GetVirtualTransactionSize(tx), "size");
    dip360::Budget budget;
    Require(dip360::Charge(tx, budget) && budget.units == v["units"].get_int64(), "units");
    CCoinsView base;
    CCoinsViewCache view(&base);
    for (size_t i = 0; i < 2; ++i) {
        const auto& row = v["prevouts"][i];
        const auto& pt = tx.vin[i].prevout;
        CDataStream s(SER_NETWORK, PROTOCOL_VERSION);
        s << pt;
        Require(pt.n == 3+i && Bytes(s.begin(), s.end()) == Decode(row["outpoint_wire"]), "outpoint");
        auto coins = view.ModifyNewCoins(pt.hash, false);
        coins->vout.resize(pt.n+1);
        const auto script = Decode(row["script_hex"]);
        Require(row["koinu"].get_int64() == int64_t(100+i) && script.size() == 34, "prevout");
        coins->vout[pt.n] = CTxOut(100+i, CScript(script.begin(), script.end()));
    }
    Require(view.GetValueIn(tx)-tx.GetValueOut() == v["fee_koinu"].get_int64(), "fee");
    Check(tx, view, true);
    dip360::Summary summary(tx, view);
    for (size_t i = 0; i < 2; ++i) {
        Match(v["prevouts"][i]["sighash"], summary.Digest(tx, i, view.GetOutputFor(tx.vin[i])));
        CMutableTransaction bad(tx);
        bad.vin[i].scriptWitness.stack[0][0] ^= 1;
        Check(CTransaction(bad), view, false);
    }
    // Independent legacy control only. Never use this as a fallback for witness spends.
    const CTransaction stripped(Parse(Decode(v["stripped_hex"])));
    const auto code = Decode(v["legacy_control"]["script_hex"]);
    Require(code.size() == 25 && !stripped.HasWitness(), "P2PKH control");
    for (size_t i = 0; i < 2; ++i)
        Match(v["legacy_control"]["sighash_all"][i],
              SignatureHash(CScript(code.begin(), code.end()), stripped, i, SIGHASH_ALL, 0, SIGVERSION_BASE));
    Digests(tx, Read(argv[2])["hashes"]);
    std::cout << "Core Regtest: wire, IDs, accounting, 2 legacy and 24+2 draft digests, both signatures and both refusals passed\n";
    if (argc == 4) {
        Measure("CoreRoundTrip", [&] { Require(Encode(Parse(raw)) == raw, "round trip"); });
        Measure("CoreDecodedCheck", [&] { Check(tx, view, true); });
        // Same workload as BenchmarkDogeGoDecodedVerify. Retain the
        // narrower CoreDecodedCheck above for historical comparisons.
        Measure("CoreDecodedVerify", [&] {
            CValidationState state;
            Require(CheckTransaction(tx, state, true), "context-free checks");
            Require(view.GetValueIn(tx)-tx.GetValueOut() == 100, "fee");
            Check(tx, view, true);
        });
    }
    return 0;
} catch (const std::exception& e) {
    std::cerr << "DIP-360 fixture failed: " << e.what() << "\n";
    return 1;
}
