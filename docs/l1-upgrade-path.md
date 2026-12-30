# L1 research on the existing Dogecoin chain

This project targets Dogecoin's existing chain, DOGE balances, transaction
history, UTXO set and AuxPoW mining. It proposes no new genesis block, token,
bridge or swap. The repository includes a Go reference implementation and a Regtest Core overlay. Only
a rule enforced by validating Dogecoin nodes can change which spends are valid.

## Deployment decision

Start with an opt-in native spend check on an isolated Core regtest network.
Keep current payments valid and give wallets a separate migration decision.
Compare typed witnesses only after measuring the base-chain cost of this path.

| Change | Compatibility requirement | Working decision |
|---|---|---|
| Offline proofs, wallet experiments, public fixtures | Old nodes need no new validity rule | No fork. Publishing a proof alone does not restrict spending. |
| [Opcode proposal](https://github.com/dogecoin/dips/pull/12) | Upgraded nodes impose a stricter check on a former NOP. Every upgraded-valid block must still be valid to an old node. | Soft-fork candidate. Keep 520-byte push boundaries. Relay and mining policy need separate testing. |
| [Witness alternative](https://github.com/dogecoin/dogecoin/discussions/4139) or [local v3](DIP-PQ-0003-op-checkpqsig.md) | Demonstrate that the old-node view of every valid block still passes old consensus. Prove transport, commitment, weight and activation compatibility. | Experimental. A new version number or witness discount alone proves neither compatibility nor a fork requirement. |
| Permit blocks above the old base-size limit or larger elements in existing script execution | Old nodes reject newly allowed blocks | Hard fork if adopted. Excluded from the first experiment. |
| Legacy migration restrictions | Needs independent ownership, recovery, fee and reorg rules and stakeholder agreement | No automatic sunset. No activation schedule. |

Dogecoin Core v1.14.9 separates [base size and weight](https://github.com/dogecoin/dogecoin/blob/v1.14.9/src/consensus/consensus.h).
An 8,000,000 WU research budget is not permission to send an 8 MB legacy block.
For a soft fork, upgraded nodes must also refuse premature use by wallets and
coordinate [AuxPoW-compatible signalling](https://github.com/dogecoin/dips/pull/13).
A signal count alone cannot demonstrate rule enforcement.

## What carries over from Bitcoin?

| Bitcoin work | Reusable design | Dogecoin-specific work |
|---|---|---|
| [BIP 360, P2MR draft](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki) | Commit to spending conditions and omit the exposed key path. Distinguish exposure while idle from exposure when spending. | P2PQH commits to one public key, not a Bitcoin script tree. P2PQMR is reserved. P2MR by itself does not provide PQ signature verification or protect every in-flight spend. |
| [BIP 361, informational draft](https://github.com/bitcoin/bips/blob/master/bip-0361.mediawiki) | Separate new-output adoption from long-term legacy policy. | No imported deadline, freeze or automatic reassignment. Test restore paths and consult users, wallets, exchanges and miners before considering any restriction. |
| [BIP 141](https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki) | Separate witness commitment and stripped transaction identity. | No assumption of active mainnet SegWit. Test old/new node views, coinbase commitment, AuxPoW, bandwidth and sync in Core. |
| [BIP 143](https://github.com/bitcoin/bips/blob/master/bip-0143.mediawiki) and [BIP 341](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki) | Hash transaction components and bind prevout data according to the hash type. | The opcode draft uses its own DogecoinPQSighash tag, scriptCode and context. The local v3 experiment has a different transcript. Signatures are not interchangeable. |
| [BIP 350](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki) | Bech32m checksum | Local prefixes and payloads do not imply a Bitcoin witness version or a Dogecoin payment standard. |

## Reproducing the input experiment

The Go API `checksigpq.VerifyInput(raw, index, prevouts)` verifies a selected
input against the pinned [external draft](upstream-interop.md). It parses
legacy serialized transactions and accepts the draft's canonical bare or P2SH
single-key templates. It checks the commitment and the signature after
recomputing the digest. Each prevout must correspond to the input at the same
index. Amounts are integer koinu. Prevouts are supplied, not fetched.

This is a bounded offline reader. Raw bytes and the sum of supplied prevout
script lengths are each limited to 1,000,000 bytes. `VerifyInput` checks one
input; for multi-input transactions, `ParseTransaction` + `(*ParsedTx).VerifyInputs`
(or `VerifyInputs`) parses and defensively snapshots the transaction once and
reuses the precomputed `DogecoinPQSighash` aggregate digests across all selected
inputs in linear `O(N)` time. A successful call says nothing about unchecked
inputs, chain state, amount conservation, lock time, double spending, activation
or relay. The CLI command `verify-draft` remains signature-only.

Run the three bundled examples offline with `go test -run TestBareInput ./pkg/checksigpq`.
For the external comparison, use the following commands from the repository root.

~~~sh
tmp=$(mktemp -d)
curl -fsSL https://raw.githubusercontent.com/xanimo/dips/3ca2c1559b1831d9065607731371fc637effe8c7/dip-xanimo-checksigpq/spends.json -o "$tmp/spends.json"
DOGEPQ_SPENDS_JSON="$tmp/spends.json" go test -count=1 -v -run '^TestPinnedSpends$' ./pkg/checksigpq
~~~

The test checks the file digest before decoding and executes no downloaded
code. The pinned corpus has 50 cases and two headings. The selected 39
ML-DSA-44, ML-DSA-87 and SLH-DSA-SHA2-128s cases match on input zero, with
17 accepts and 22 rejects. The cases include ALL, NONE and SINGLE, each with
and without ANYONECANPAY. Eleven Falcon or generic commitment cases are
outside this profile. These results compare binary outcomes only. A template
rejection is not evidence of an identical interpreter error.

Next acceptance gate: run these same transactions on a pinned Dogecoin Core
reference build with old and upgraded peers. Test inclusion, relay, activation
boundaries, reorg and restart before considering any public deployment.

## Reproducible Core baseline

The [stock Core Regtest test](../integration/regtest/README.md) checks the audit
against the node's UTXO totals across a tip replacement. It also distinguishes
a matching stripped txid from support for the full local Tx v3 encoding.

The [C++ Regtest overlay](../integration/regtest/README.md#c-signature-experiment)
checks a local ML-DSA-44 signature against a live funding output. With only `-pqregtest=1` it keeps the
ordinary transaction decoder, mempool and consensus rules unchanged. Its result
is specific to the reported tip and cannot authorize a spend.

The separate [dual-signature Regtest experiment](regtest-dual-spend.md)
adds an opt-in input rule for one legacy-serialized v2 template. It tests
mempool admission, stock-peer relay, AuxPoW inclusion and block rejection.
Standard policy rejects its large scriptSig. It does not implement the
upstream opcode or activate the local Tx v3 format.
