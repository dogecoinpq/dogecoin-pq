# P2MR on isolated Dogecoin Regtest

This read-only experiment checks individual native spends against a supplied
UTXO view. It does not activate a rule, sign, access wallets, connect to a
node or submit transactions. No mainnet or testnet profile is available.

## P0 · What is being compared

| Reference | Role |
| --- | --- |
| [P2MR draft at 7ea26be](https://github.com/skardas/dips/blob/7ea26be47723c1c7707e9d298273dd18d1d0cab7/DIP-P2MR.md) | Draft rules, no network activation decision |
| [Core at 05e0ef9](https://github.com/skardas/dogecoin/blob/05e0ef9ec487157293e4883b7b69a15ab7dc4ecc/src/dip.h) | P2MR-only reference for the witness profile |
| [DogeGo at 56d9bc7](https://github.com/skardas/dogego/tree/56d9bc7100b82301e30401bd14d7a2d1eb1e6281/core/pqcrypto) | External SHRINCS and Falcon-padded signature providers only |
| [Public wallet vectors at 81441b3](https://github.com/skardas/dogecoin/tree/81441b3a9481fd1d97af91a5ca21da510f96632c/wallet-vectors) | Unmodified P2MR and PSTB transaction bytes, pinned JSON file hashes |

### Compatibility decisions

| Layer | Read-only behavior | Boundary |
| --- | --- | --- |
| Address | Bech32m `dcrt`, witness version 2, one opaque 32-byte root | An address alone cannot identify the leaf or prove activation. No re-encoding from `rdpq`. |
| Output | Exact native `52 20` followed by the root | This script form overlaps other experiments. The caller explicitly selects P2MR. No P2SH wrapping. |
| Inputs | Require every prevout, an empty scriptSig and the active single-leaf policy on every input | Reject missing, duplicate and null outpoints. No legacy script or migration execution. |
| Witness | Empty hash-type item, one or two signer items, body and one-byte control `d3`, optional final annex | Verify the depth-zero `d2` leaf. Reserved leaves never count as verified. Inactive leaves can have different consensus handling. An annex contributes to the digest even when relay policy would refuse it. |
| Digest | Rebuild ordered prevouts, amounts, scripts, sequences, outputs, version, locktime, input index and annex under the Regtest genesis | Use the draft's tagged SHA-256 construction and CompactSize framing exactly. No local domains, commitments or algorithm translations. |
| Height | Caller supplies candidate height for the P2MR-only fixture schedule starting at 120 | No chain lookup or deployment inference. The PSTB fixture has its own schedule, used here only for reading. |
| Accounting | Check value conservation and precharge all clauses before verification. Limits are 16,000 units per input and 40,000 per transaction. | The proposed shared 400,000-unit block limit, weight, legacy checks and activation across a reorg require a node. |

The key, leaf, spend and signer hashes use the external tags
`DogePQ/SegWitKey/v1`, `TapLeaf`, `DogePQ/SegWitSpend/v1` and
`DogePQ/SegWitSign/v1`. These are external wire values. The local P2PQH,
DPQ1, Tx v3, CHECKSIGPQ and DIP-360 registries and validators are unchanged.

| Policy | Suite bytes in order | Verification units |
| --- | --- | --- |
| A | `05` P-521, compressed key and fixed-width low-S ECDSA | 2,650. Classical only. |
| B | `04` SHRINCS | 200 stateful or 750 stateless |
| C | `06` Falcon-padded-1024 | 350 |
| D | `04` then `06`, both required | 550 or 1,100 |

The P-521 and Falcon identifiers are provisional in this external profile.
The fixed positive examples exercise stateless SHRINCS. They do not establish
coverage for every signature variant, annex, multi-input policy combination
or future leaf. The external providers are experimental dependencies. This
comparison makes no independent security or production-readiness claim.

## P1 · Run the checks

Use Go 1.25 or newer. The ordinary build verifies A with the Go standard
library. It returns a provider error for B, C and D. The included text
fixture is the public `spend-A` record and its previous output from the
pinned P2MR JSON. Run these commands from the repository root.

~~~sh
go test -race -count=1 ./pkg/address ./pkg/p2mr ./cmd/p2mrverify
go run ./cmd/p2mrverify < pkg/p2mr/testdata/spend-a.txt
printf '%s\n' 'address dcrt1zusyg6j7z3329677pde8j5aueffa47apj8kwh9j4y5tmuxzm7k29qq6x7v5' | go run ./cmd/p2mrverify
~~~

For the complete build, supply two Git repositories containing the exact
commits above. The script reads Git objects directly, ignores uncommitted
code and uses a temporary module file. The two upstream checkouts, local
module files and default binary remain unchanged. Fetch dependencies only
on a build host. The resulting verifier operates offline.

~~~sh
dest="$(mktemp -d)"
bash integration/p2mr/check.sh "$DOGEGO_REPO" "$DOGECOIN_REPO" "$dest/p2mrverify"
"$dest/p2mrverify" < pkg/p2mr/testdata/spend-a.txt
~~~

The optional last argument must be a new absolute file path. Omitting it
runs the same checks without retaining the executable. The CI job shows
how to fetch the two fixed revisions from public repositories.

### Public input only

The command accepts an address line as shown above or whitespace-separated
rows on standard input. The first row contains candidate height in decimal
and raw transaction hex. Each following row supplies one 36-byte outpoint
in wire order (including little-endian vout), amount in decimal koinu and
previous script hex. Provide exactly one row per input. Never supply a
mnemonic, wallet dump or private key. Exit status zero for a spend confirms
the signatures against the supplied rows. Independently authenticate
prevouts and candidate height before interpreting the result.

Library callers can use `address.DecodeP2MRRegtest`, `address.EncodeP2MRRegtest`,
`p2mr.Inspect` and `p2mr.VerifyRegtest`. The reader bounds input to 400,000
bytes, 4,096 inputs, 4,096 outputs and eight items per witness, with each
item capped at 8,192 bytes. These are tool limits. Parsing makes no validity
claim. Signature checks exclude chain membership, unspentness, maturity,
relative locks, full Script evaluation, block commitments and relay policy.

### Acceptance criteria

- Reconstruct wire and stripped encodings, txid, wtxid and weight for all
  five P2MR and eight PSTB transactions. Round-trip four and nine distinct
  output addresses respectively and check each against its actual script.
- Derive the P2MR coin view from the funding transaction. Verify the four
  spends, all five clause commitments and signatures, spend and signer
  digests, fees and units. The funding transaction itself is a legacy input.
- Parse all 18 original P2MR negative transactions. Require the expected
  failure class for height, signature, changed amount, root or control.
  Both independent D signature failures must identify the correct clause.
  This tests transaction semantics, without comparing node reject strings.
- PSTB data is used solely for encoding checks. No PSTB or PMKB migration
  validation, address payment support, peer exchange or block replay is
  implied by a passing run.
