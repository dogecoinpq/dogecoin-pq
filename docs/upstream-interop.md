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
