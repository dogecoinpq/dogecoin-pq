# Dual-signature spends on disposable Core Regtest nodes

This experiment asks whether stock Dogecoin Core 1.14.9 can forward and mine
a transaction while upgraded nodes enforce an additional ML-DSA-44 proof in
both the mempool and block validation. It uses the existing legacy wire format
and txid. It assigns no algorithm ID and changes no DIP. Local Hybrid 0x11,
the Tx v3 witness and the upstream opcode draft each have different transcripts.

## Rule and wire format

The [overlay](../integration/regtest/core/pqdual.h) requires Regtest,
`-pqregtest=1` and `-pqdual=1`. All three conditions must hold. Use fresh
data directories for each run. Changing validation flags on an existing chain
does not revalidate its history. The fixture RPC accepts only public data and
mines a synthetic height-one coinbase. Never send real funds.

The rule matches the entire 68-byte previous output script. Angle brackets
denote a minimal direct push. The marker contains ASCII DPQH, byte 01 and a
32-byte local P2PQH commitment to the ML-DSA-44 public key (local ID 01).

```
<"DPQH" || 01 || commitment> OP_DROP
OP_2DROP OP_2DROP OP_2DROP OP_2DROP
OP_DUP OP_HASH160 <HASH160(compressed ECDSA key)> OP_EQUALVERIFY OP_CHECKSIG
```

Both public keys are revealed at spend time. A matching input requires version
2, one input, one output and no witness. The unlocking script contains exact
direct pushes of the DER signature with SIGHASH_ALL byte and the 33-byte
compressed public key, followed by eight OP_PUSHDATA2 chunks in order.

| Field | Chunk lengths in bytes |
| --- | --- |
| ML-DSA-44 signature | 520, 520, 520, 520, 340 |
| ML-DSA-44 public key | 520, 520, 272 |

Core computes its legacy SIGHASH_ALL digest using the full previous script.
Let E be the DER signature including the final 01 byte. Go signs the following
32-byte message with pure ML-DSA-44 and context `dogecoin-pq:dual:regtest:v1`
(without a trailing NUL). C++ computes it independently from the live UTXO.

```
SHA256("dogecoin-pq:dual-spend:v1" || 00 || legacy_digest_bytes ||
       int64_le(previous_value_koinu) || CompactSize(len(E)) || E)
```

Stock Script drops the marker and eight chunks and verifies the classical
spend. Upgraded CheckInputs also requires exact framing, the commitment and
the ML-DSA signature after Core's value and maturity checks. It retains Core
Script verification with strict encodings, DER and low-S for this input.
Every byte counts toward the legacy txid and the base block size.

## What the test establishes

Run [the Linux harness](../integration/regtest/README.md#c-signature-experiment).
The test uses temporary, wallet-disabled daemons on loopback.

- A submits one valid transaction. A stock peer relays it to B. All three
  mempools contain the same txid. B mines an AuxPoW block at height 61.
  The stock peer relays it to A. All three verify the block, new UTXO and
  mempool removal. A disconnects and reconsiders the block to test readmission.
- A separate stock miner includes a correctly ECDSA-signed transaction with
  the wrong ML-DSA context. A rejects the submitted block with
  `bad-pq-signature` and retains its prior tip. This control uses RPC.
- A separate upgraded peer with `-acceptnonstdtxn=0` checks the distinction
  between relay policy and consensus. The input exceeds the 1,650-byte
  standard scriptSig limit. It rejects the transaction with `scriptsig-size`
  and accepts the valid mined block via RPC. The three-peer test uses
  permissive Regtest policy.

This is a limited compatibility result. Stock nodes cannot enforce the extra
proof. The test does not establish public relay, activation safety, universal
soft-fork compatibility or support for extended Tx v3 bytes. The prototype
does synchronous verification without a dedicated cost budget or cache.
Provider failure handling, sustained load, restart and activation boundaries
need separate evaluation before any broader use.

## Separate multi-input Regtest rule

Only on a fresh isolated chain, `-pqmultidual=1` in addition to both
existing validation flags permits one to eight dual inputs and one to
nine dual outputs. The original one-input, one-output case retains its
existing rules. If either count is greater than one and any input is
dual, every input and output must be dual. Ordinary legacy funding with
no dual inputs is unaffected. Version 2 and no witness remain mandatory.

Each input uses the same proof framing, public commitment, context and
transcript as above. Compute the legacy SIGHASH_ALL for the actual input
index with its own previous script. Each ML-DSA proof includes that
digest, its own previous amount and its own classical proof. Verify all
inputs through both the added checks and normal Script validation. The
bounds limit repeated legacy hashing and synchronous verification per
transaction. They do not provide a block-level resource budget.

An enforcing node running the earlier experiment rejects these extended
transactions with `bad-pq-shape`. Stock Core still checks only classical
Script. This deliberately divergent Regtest experiment must not be used
on public networks or enabled partway through a running test chain.
The [wallet test](../integration/regtest/selection_test.go) checks the
earlier rule, a modified second proof, independent signatures, stock
block acceptance, disconnection and reconnection.
