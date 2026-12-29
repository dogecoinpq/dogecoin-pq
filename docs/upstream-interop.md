# Dogecoin PQ rollout options and verification boundary

**Maintainer research decision · 2026-12-28 · experimental.** Prioritize independent
interoperability with the existing Dogecoin opcode proposal. Keep the local
structured-witness design as a capacity experiment. Defer any network activation
choice until both can be compared on the same Dogecoin Core regtest workload.
The numbers below identify upstream PRs, not assigned DIP numbers.

## Why start here?

The immediate goal is an opt-in spend rule that can be tested with other
implementations, with minimal unrelated changes to Dogecoin. No mechanism here
authorizes a deposit or migration on mainnet.

| Candidate | What can be evaluated | Deployment cost and decision |
|---|---|---|
| [libdogecoin Phase 1](https://github.com/dogecoinfoundation/libdogecoin/blob/0.1.5-dev/doc/spec/bip-post-quantum-signature-commitments.mediawiki) | Wallet UX and independent checking of published PQ material | No consensus change. Useful for interoperability. A proof alone does not change the spend rule. |
| [Opcode draft, PR 12](https://github.com/xanimo/dips/blob/3ca2c1559b1831d9065607731371fc637effe8c7/dip-xanimo-checksigpq.mediawiki) | Per-output PQ enforcement with bounded script pushes, public spend fixtures and a Core reference branch | First regtest target. Needs consensus activation and relay policy. Large signatures still consume base bytes. |
| [Witness discussion 4139](https://github.com/dogecoin/dogecoin/discussions/4139) and a local typed transaction v3 experiment | Separating authentication bytes from the txid and testing alternative weight schedules | Additional serialization, relay, wallet and activation work. Compare actual bandwidth and sync cost before choosing a weight discount or changing block limits. The two formats are distinct. |
| [Claims draft, PR 14](https://github.com/xanimo/dips/blob/afb70905a5f533324a0b907168aaf978ea617b06/dip-xanimo-pqrescue.mediawiki) | Separate legacy-output transition rules and eligibility | Independent workstream. Protecting new outputs does not migrate old balances. The local DPQ1 proof has different semantics. |

Dogecoin Core v1.14.9 has [witness serialization](https://github.com/dogecoin/dogecoin/blob/v1.14.9/src/primitives/transaction.h#L246-L273)
and [disabled mainnet SegWit parameters](https://github.com/dogecoin/dogecoin/blob/v1.14.9/src/chainparams.cpp).
A [520-byte element limit](https://github.com/dogecoin/dogecoin/blob/v1.14.9/src/script/script.h#L22)
applies per push. PR 12 splits material across pushes and separately proposes relay
changes. A hard fork cannot be inferred from signature size alone. Review
[AuxPoW and version signalling](https://github.com/dogecoin/dogecoin/discussions/4015)
and [activation PR 13](https://github.com/dogecoin/dips/pull/13) separately.

For comparative tests, start with ML-DSA-44 for its smaller public key plus
signature among the three supported draft algorithms. Keep ML-DSA-87 and
SLH-DSA-SHA2-128s for alternative profiles. A local hybrid requiring **both**
signatures needs independent recovery, signing-device and fee tests before
it can become a wallet default. No automatic fallback between profiles.

## Wire formats must remain separate

| Property | Local research formats | Pinned upstream drafts |
|---|---|---|
| Address | P2PQH Bech32m, dq / tdq / rdq, 34 bytes including version 0 | [Wallet PR 15](https://github.com/xanimo/dips/blob/1322eb2b2b5eef7cf810e42edcf581d7be0958b4/dip-xanimo-pqwallet.mediawiki) uses dpq / tdpq / rdpq and a 33-byte commitment |
| Key commitment | SHA256("dogecoin-pq:p2pqh:v1" ‖ 00 ‖ id ‖ public key) | PR 12 uses id ‖ SHA256(public key) |
| Algorithm byte in hex | 01 ML-DSA-44, 02 ML-DSA-65, 03 SLH-DSA-SHA2-128s | 02 SLH-DSA-SHA2-128s, 03 ML-DSA-44, 05 ML-DSA-87 |
| Signature context | Default dogecoin-pq:v1, migration dogecoin-pq:migrate-reveal:v1 | dogecoin-checksigpq-v1, pure FIPS 204/205 over a 32-byte message |
| Legacy migration | 36-byte DPQ1 intent payload with local proof checks | PR 14 proposes an 80-byte claim and separate chain rules |

Do not reinterpret IDs, translate HRPs or treat the local proof as an upstream
claim. The external commitment is checked exactly as published. The local
domain-separated hashing and signing APIs are unchanged.

## Reproduce the signature check

Run from the repository root with the Go toolchain specified in go.mod.

~~~sh
go test -count=1 ./pkg/checksigpq ./cmd/dogepq
go run ./cmd/dogepq verify-draft < pkg/checksigpq/testdata/ml44.json
~~~

The input is one JSON object up to 32 KiB with exactly four nonempty hex strings.
The fields are commitment (33 bytes), digest (32 bytes), public_key and signature
(raw signature without the hash-type byte). Unknown and reserved IDs are
unsupported. This verifier never reports success for an unchecked algorithm.
Invalid input exits nonzero. Success only confirms the public key commitment and
the signature on the supplied digest. A caller can supply any digest. The CLI
does not reconstruct it, run Script, verify a UTXO, check block inclusion, or
check activation. No signing, wallet access or network connection is needed.

The [public upstream test file](https://github.com/xanimo/dips/blob/3ca2c1559b1831d9065607731371fc637effe8c7/dip-xanimo-checksigpq/spends.json)
is pinned by revision and SHA-256. The three bundled extracts correspond to
the bare-output SIGHASH_ALL row for each supported algorithm, input 0, with two
inputs and two outputs. An independent Python standard-library reader derives
the digest from those fixture transactions and previous outputs. It accepts only
the pinned file. To reproduce the extracts in a temporary directory, run

~~~sh
tmp=$(mktemp -d)
curl -fsSL https://raw.githubusercontent.com/xanimo/dips/3ca2c1559b1831d9065607731371fc637effe8c7/dip-xanimo-checksigpq/spends.json -o "$tmp/spends.json"
python3 tools/extract_checksigpq.py "$tmp/spends.json" "$tmp"
for name in ml44 ml87 slh128s; do
  cmp "$tmp/$name.json" "pkg/checksigpq/testdata/$name.json" || exit 1
done
~~~

Source credit for the public signature material belongs to xanimo and the
Dogecoin draft contributors. The [draft](https://github.com/xanimo/dips/blob/3ca2c1559b1831d9065607731371fc637effe8c7/dip-xanimo-checksigpq.mediawiki)
declares BSD-2-Clause. The extractor is independent. No upstream executable is
downloaded or run by the tests.

## Input verification experiment

The separate Go API now reconstructs the draft digest for selected bare and
P2SH inputs. See [L1 scope, Bitcoin design choices and corpus results](l1-upgrade-path.md).
The CLI and local transaction v3 proposal retain their original boundaries.

## Evidence required before extending scope

1. **Transaction parity.** Pin a Core reference commit. Compare full serialized
   transactions, prevouts, every supported hash type, bare and P2SH cases, and
   expected rejection categories against Core. Record unsupported rows explicitly.
   The three signature fixtures do not count as full transaction parity.
2. **Regtest.** Check relay and mining across old and upgraded nodes before
   and after activation, including AuxPoW templates, reorgs and restart. Wallets
   must keep experimental destinations disabled outside explicit test profiles.
3. **Capacity.** Replay identical input/output mixes at 0%, 10%, 50% and 100%
   PQ usage. Measure bytes on wire, disk growth, fees, peak memory, verification
   and propagation p95/p99 on modest ARM64 and x86-64 nodes. Include coinbase,
   push framing, sigop limits and synchronization. The current bench command
   estimates payload capacity only. A weight discount does not reduce wire bytes.
4. **Migration and recovery.** Test legacy spend authorization, destination and
   change rules, fees, actual confirmation depth, reorg rollback, backup restore
   and mixed-version wallets. Require independent review and community agreement
   before proposing activation or any restrictions on existing outputs.

## DIP-360 compatibility and cost calibration

[Discussion 4139](https://github.com/dogecoin/dogecoin/discussions/4139)
contains an RFC with a working identifier. Keep two revisions separate.
Section 10 publishes two witness v2 programs and six addresses using
`doge`, `dogepq` and `tdge`. The author's follow-up proposes witness v3
and `dogepq`. Witness version 3 and transaction version 3 refer to
different fields. Neither activates the other.

| Boundary | Witness discussion | Local experiment | Interoperability decision |
|---|---|---|---|
| Address | Bech32m witness version followed by a 32-byte program | Bech32m over a version byte, algorithm byte and domain-separated digest | Share checksum primitives only. Require a distinct destination type. |
| Output | 34 bytes, OP_2 in the examples, OP_3 in the revision | 36-byte P2PQH script for the typed transaction or 68-byte dual script in Core Regtest | Reject implicit translation, including rewriting just the prefix. |
| Authentication | Proposed pure ML-DSA or SLH-DSA with empty context over the draft digest | Network-bound PQSigHash for local v3, separate dual checks in the v2 overlay | Compare independently signed spend vectors after digest and witness rules are pinned. |
| Activation | Depends on SegWit and an AuxPoW-compatible deployment | Isolated validation and wallet flags | Keep the [old-node acceptance tests](l1-upgrade-path.md) and require transport, mining and reorg evidence before selecting a deployment. |
| Migration | Voluntary movement to new outputs | Legacy-wallet restoration and dual-output payment fixtures | Reuse recovery scenarios. Existing balances retain their original spending rules. |

The [address test](../pkg/address/dip360_test.go) starts at the two
published commitments. It checks all six encodings and rejects even
checksummed local-prefix rewrites. The [script test](../pkg/txv3/calibration_test.go)
checks both envelopes at the native parser and typed-witness boundary.
These checks do not validate draft key generation, commitment construction,
sighash, wallet support or activation. A future implementation needs
versioned upstream fixtures for those layers, independent of the opcode
draft and the local algorithm registry.

### Reproduce verification costs

```sh
go test -count=1 -run 'Test(DIP360|MixedBlock)' ./pkg/address ./pkg/txv3
go test -run '^$' -bench '^BenchmarkBlockInputVerification$' -benchtime=300ms -count=3 -cpu=1 ./pkg/txv3
```

Each sample uses eight independently keyed one-input transactions.
Setup checks the v3 commitment and candidate totals once. The timed loop
rechecks input commitments, sighashes and real signatures on the same
batch. The second workload changes the last signed amount and requires
seven successful inputs followed by a signature failure. The mixed row
uses two transactions per supported profile. Report the median time per
batch and per charged unit for both workloads, allocations and serialized
weight. Divide the slower median per batch by the corresponding ML-DSA-44
baseline to compare relative costs for homogeneous batches.

Keep verification cost and bandwidth limits independent. For a chosen
verification time allowance T, divide T by the largest observed time per
unit to get a **screening estimate**. A production limit needs slower
hardware, multiple implementations, larger working sets, invalid cases,
safety margin and full block measurements. These warm Go timings exclude
network, disk, UTXO lookup and chain processing. The [Core v2 block
experiment](../integration/regtest/block_budget_test.go) measures a
different path. No timing result changes a consensus constant.

### Screening a constrained node

Run the native benchmark above and keep its complete output in a file.
For a separate portability experiment, build the test binary once on the
build host. For example, Linux arm64 uses the following commands.

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go test -tags purego -c -o portable.test ./pkg/txv3
```

Copy the binary to a matching disposable test machine. For 32-bit ARMv7
use GOARCH=arm and GOARM=7 at build time. Run on the target, saving the
complete output. Analyze it on the build host with Python 3.

```sh
GOMAXPROCS=1 GOMEMLIMIT=32MiB GODEBUG=cpu.all=off ./portable.test \
  -test.run '^$' -test.bench '^BenchmarkBlockInputVerification$' \
  -test.benchtime=300ms -test.count=3 -test.cpu=1 > portable.log
python3 tools/verification_budget.py --budget-ms 100 < portable.log
```

The memory setting is a soft Go runtime target. Feature switches affect
optional optimizations where supported. These settings do not emulate
another processor, clock rate, power draw or thermal environment. Record
the hardware, build flags, Go version and operating conditions separately.
Keep one run per file. Compare native and constrained runs on each device.

The tool requires at least three samples per cell with equal counts across
all ten cells. Each sample is a batch average. It reports medians and
divides an illustrative allowance (100 ms in CI) by the slowest observed
average per charged unit, rounding that time up to whole nanoseconds.
An unusually slow run can dominate the estimate. It is neither a tail
latency bound nor a throughput target. No timing threshold controls CI.
These local v3 units must never be applied to DIP-360.

### Isolated DIP-360 witness check

[VerifyBatch](../pkg/dip360/verify.go) implements the decoded witness layer
of [discussion 4139](https://github.com/dogecoin/dogecoin/discussions/4139).
Select exactly one of the original OP_2 envelope and the subsequent OP_3
suggestion. Both experiments use the author's follow-up pure signature
mode with empty context. Treat the original three algorithm costs (3, 5,
20) as provisional for both. Never use them as local v3 weights.

The caller supplies the spent script and independently derived signing
scope, counts and 32-byte digest. The verifier checks native framing, exact
lengths, algorithm, explicit hash type, SINGLE output availability, external
key commitment and real signature. It accounts for the whole batch before
signature verification and rejects reserved IDs. Success covers these
inputs only. The caller must ensure the digest covers the transaction and
prevouts, include every relevant input once and enforce block weight.
No network, key issuance or script interpreter calls this package.

Run `go test -count=1 ./pkg/dip360`. The signed examples use synthetic
domain-separated messages. The two original encoding fixtures exercise
commitment checks with deliberately invalid signatures. Full upstream
spend interoperability still requires pinned signed transactions.

The CI test job runs the eight-input Go benchmark above without race
instrumentation. Match the logged Go version, sample count and CPU
setting when comparing hardware. Record architecture and runner class.
Use the relative costs within each machine. Hosted runner timings are
observations and do not select protocol parameters.

### Raw native spend experiment

[VerifyTransaction](../pkg/dip360/transaction.go) takes canonical SegWit
bytes (marker 0, flag 1), one selected witness version, a trusted unspent
output map keyed by wire-order outpoint and two remaining budgets. Use
only for transactions where **all** inputs spend the selected native
program. It checks the full encoding, distinct non-null inputs, amount
ranges and fee, and rejects overweight or over-budget spends before
signature verification. The experimental ceiling is 4,000,000 WU.
Stripped size excludes the marker, flag and witnesses. Subtract the
returned weight and units from the caller's block budgets only on success.

[Discussion 4139 §2.4](https://github.com/dogecoin/dogecoin/discussions/4139)
references the [C++ digest prototype](https://github.com/xanimo/dogecoin/blob/d005db065dcdff73439d66a672828f9c0a77b351/src/script/interpreter.cpp#L1248-L1324).
Follow its DogecoinPQSighash tag, epoch zero, CompactSize-prefixed
script serialization, ANYONECANPAY input substitution and explicit
ALL/NONE/SINGLE selection. For this experiment the spent native program
is the script code. Cache the shared input and output hashes once.
The [24 expected digests](../vectors/dip360_digest.json) were computed
by that C++ hash function with Core serialization, supplying two synthetic
native scripts for each version. They test digest bytes, not the opcode
branch's script rules. The signed wire tests generate separate real keys.

These are local draft interpretations. Neither the external signature
domain nor the algorithm registry is shared with local v3. A trusted
chain view must still enforce maturity, finality, UTXO eligibility,
cross-transaction double spends and full block validation. No upstream
signed native transaction or deployment is implied.
