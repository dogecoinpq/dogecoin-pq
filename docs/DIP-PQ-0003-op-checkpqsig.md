# DIP-PQ-0003: Native `OP_CHECKPQSIG`, Structured PQ Witness & Transaction v3 for Dogecoin Core

- **Status**: Draft / Scoped Capacity & Witness Prototype Spec (Regtest Comparison Track)
- **Tracks**: GitHub Issue #4
- **Depends On**: [DIP-PQ-0001](DIP-PQ-0001-architecture.md), [DIP-PQ-0002](DIP-PQ-0002-commit-reveal-migration.md)
- **Target**: Dogecoin Core C++ (`regtest` prototype — no mainnet activation parameters assumed)
- **Prototype Scope**: Covers `nVersion = 3` serialization, native `P2PQH` (`entry_type = 0x01`), coinbase witness nonce (`entry_type = 0xFE`), linear `PQSigHash`, and DoS weight/SigOps accounting. Scriptable opcodes (`OP_CHECKPQSIG` / `OP_CHECKSIGPQVERIFY`), `P2PQMR` Merkle trees, and on-chain legacy Commit-Reveal migration witness layouts are explicitly **reserved** for separate specifications.

---

## 1. Design Goals & Constraints

Dogecoin Core v1.14.9 has SegWit disabled on mainnet, caps stack elements at `MAX_SCRIPT_ELEMENT_SIZE = 520` bytes, and caps legacy blocks at `1,000,000` bytes. A production L1 post-quantum upgrade for Dogecoin MUST satisfy five constraints simultaneously:

1. **Transaction identity** — Exclude PQ authentication bytes from the txid. Legacy input scriptSigs remain part of the stripped transaction.
2. **Anti-bloat by construction**: Unlike Bitcoin Taproot's unconstrained witness scripts, Dogecoin's PQ witness MUST be **strictly typed** so arbitrary unexecuted payload data (spam/inscriptions) cannot piggyback on the witness weight discount.
3. **Zero quadratic sighash DoS**: Sighash digests MUST be computed in linear `O(n)` time per transaction (BIP-143/341 style).
4. **Bounded CPU & memory verification DoS**: Every block MUST enforce an explicit PQ SigOps budget so 60-second block propagation stays fast on commodity nodes.
5. **Cryptographic agility**: Outputs and opcodes MUST dispatch cleanly on `algID` (`0x01`, `0x02`, `0x03`, `0x11`, and future IDs).

---

## 2. Transaction Version 3 (`nVersion = 3`) Serialization

Legacy `nVersion = 1` and `nVersion = 2` transactions remain unchanged. A post-quantum transaction uses `nVersion = 3` and the extended network serialization:

```text
[nVersion: int32 LE = 3]
[marker:   uint8    = 0x00]
[flag:     uint8    = 0x02]   // Distinct from Bitcoin SegWit 0x01; indicates Structured PQ Witness
[tx_in_count:  CompactSize]
[tx_in[0..N-1]]               // Legacy inputs keep scriptSig; P2PQH inputs MUST have empty scriptSig (0x00)
[tx_out_count: CompactSize]
[tx_out[0..M-1]]
[pq_witness[0..N-1]]          // Exactly one PQWitnessEntry per input (empty entry for legacy inputs)
[nLockTime: uint32 LE]
```

### 2.1 `txid` vs. `wtxid` & Block Commitment
- **`txid`** is SHA256d of the stripped serialization, omitting marker, flag and pq_witness. Mixed-input transactions retain legacy scriptSig semantics.
- **`wtxid`**: `SHA256d` of the **full** serialization including `pq_witness`. For legacy `nVersion < 3` transactions, `wtxid == txid`.
- **Coinbase PQ witness commitment** — A block with a non-coinbase v3 transaction MUST use a v3 coinbase with exactly one commitment output. Its sole input carries the 0xFE entry defined below. A block without a non-coinbase v3 transaction uses a legacy coinbase.
  ```text
  OP_RETURN <36 bytes: 0x64 0x70 0x71 0x77 ("dpqw") || SHA256d(pq_witness_merkle_root || witness_nonce_32B)>
  ```
  where `pq_witness_merkle_root` is the Bitcoin-style double-SHA256 Merkle root of all transaction `wtxid`s in the block (with coinbase `wtxid` set to `32` zero bytes), and `witness_nonce_32B` is committed in the coinbase `pq_witness[0]`.

### 2.2 Strictly Typed `PQWitnessEntry` (Anti-Bloat Guarantee)
Use minimal CompactSize encodings. Each input `i` carries a `PQWitnessEntry`.

```text
PQWitnessEntry:
  entry_type: uint8
    - 0x00: Empty (required for legacy non-coinbase inputs, no data)
    - 0x01: P2PQH Single/Hybrid Authentication
    - 0xFE: Coinbase Witness Nonce (REQUIRED on coinbase input 0 when block has v3 txs; invalid on all non-coinbase inputs)
    - 0x02..0xFD, 0xFF: Reserved (consensus-invalid until specified and activated; e.g. future legacy migration or P2PQMR layouts)
```

For `entry_type == 0xFE` (Coinbase Witness Nonce, coinbase input `0` only):
```text
  witness_nonce: [32]byte           // Exact 32 bytes; 0 trailing bytes permitted
```

For `entry_type == 0x01` (`P2PQH` spend):
```text
  alg_id:       uint8
  sighash_type: uint8               // Allowed: 0x01 (SIGHASH_ALL), 0x81 (ALL|ANYONECANPAY), 0x03 (SINGLE), 0x83
  pubkey_len:   CompactSize         // MUST exactly equal Spec(alg_id).PubKeyBytes
  pubkey:       [pubkey_len]byte
  sig_len:      CompactSize         // MUST exactly equal Spec(alg_id).SigBytes
  sig:          [sig_len]byte
```

**Anti-Bloat Consensus Rules:**
- Each entry ends immediately after its declared fields. Reject reserved types, extra bytes in an entry and bytes after the final lock time.
- Any mismatch between `pubkey_len` / `sig_len` and the frozen `Spec(alg_id)` table makes the transaction **consensus-invalid**.
- Legacy `scriptSig` for a `P2PQH` input MUST be empty (`0x00`).
- The only spending entry in the first experiment is 0x01. The 0xFE nonce is exclusive to coinbase. Admission, propagation and resource costs require node tests.

---

## 3. Native `P2PQH` ScriptPubKey & `OP_CHECKPQSIG` Semantics

### 3.1 Native `P2PQH` Output Program (36 Bytes)
A Bech32m `P2PQH` address (`dq1...` / `tdq1...` / `rdq1...`) decodes to a 34-byte payload `[version(1B=0x00) || algID(1B) || pk_hash(32B)]` and maps 1:1 to a native 36-byte `scriptPubKey`:

```text
OP_0 (0x00)  OP_PUSHBYTES_34 (0x22)  <version:1B=0x00 || algID:1B || pk_hash:32B>
```

> This local program is a candidate for isolated regtest only. Network assignment, compatibility with witness rules and activation remain unresolved. The proposed native validation steps are
> 1. Confirm `tx.nVersion == 3`, input `scriptSig` is empty, and `pq_witness[i].entry_type == 0x01`.
> 2. Confirm `pq_witness[i].alg_id == scriptPubKey.algID` and `algID` is active.
> 3. Compute `SHA256("dogecoin-pq:p2pqh:v1" || 0x00 || algID || pubkey)` and require exact 32-byte equality with `scriptPubKey.pk_hash`.
> 4. Compute `sighash = PQSigHash(tx, input_idx, sighash_type)` (Section 4).
> 5. Execute `VerifyPQ(algID, pubkey, sighash, sig, ctx="dogecoin-pq:tx:v3:<net>")` and require `true`.

### 3.2 Script-Level Opcodes (`OP_CHECKPQSIG` / `OP_CHECKSIGPQVERIFY`)
These are unassigned design sketches outside the initial regtest scope. There is no witness-slot table in entry 0x01. A later proposal must define it before scriptable policies can be implemented.

- **`OP_CHECKPQSIG`**:
  - Stack input (top → bottom): `<algID:1B> <pk_hash:32B> <witness_slot_index:1B>`
  - Pops the 3 small items (all ≤ 32 bytes — **never exceeds the 520 B stack element limit!**).
  - Looks up `(pubkey, sig, sighash_type)` from `pq_witness[input_idx]` slot `witness_slot_index`.
  - Verifies `PubKeyHash(algID, pubkey) == pk_hash` and `VerifyPQ(...)`.
  - Pushes `0x01` on success, `0x00` (empty vector) on failure.
- **`OP_CHECKSIGPQVERIFY`**:
  - Local shorthand for the preceding operation followed by OP_VERIFY. This differs from [upstream PR 12](upstream-interop.md) in stack semantics, algorithm IDs and digest.

> No opcode number has been assigned. The initial profile uses native validation only.

---

## 4. Linear-Time `PQSigHash` Construction (Anti-Quadratic DoS)

A v3 implementation precomputes five reusable SHA256 values per transaction. Each list is concatenated in transaction order, with outpoints in wire order and script lengths encoded as CompactSize.

```text
hashPrevouts      = SHA256(for each in: prev_txid(32B) || prev_vout(4B LE))
hashAmounts       = SHA256(for each in: spent_value_koinu(8B LE))
hashScriptPubKeys = SHA256(for each in: varint(len(spk)) || spk)
hashSequences     = SHA256(for each in: nSequence(4B LE))
hashOutputs       = SHA256(for each out: value_koinu(8B LE) || varint(len(spk)) || spk)
```

For input `i`, the 32-byte `PQSigHash` digest is:

```text
Tag = SHA256("dogecoin-pq:sighash:v3")
PQSigHash(tx, i, sighash_type) = SHA256(
    Tag || Tag ||
    uint8(0x00) ||                          // epoch
    uint8(sighash_type) ||
    int32_LE(tx.nVersion) ||
    uint32_LE(tx.nLockTime) ||
    hashPrevouts      (or 32x00 if ANYONECANPAY) ||
    hashAmounts       (or 32x00 if ANYONECANPAY) ||
    hashScriptPubKeys (or 32x00 if ANYONECANPAY) ||
    hashSequences     (or 32x00 if ANYONECANPAY / SINGLE) ||
    hashOutputs       (or single output hash if SINGLE) ||
    uint32_LE(i) ||                         // input index
    spent_prev_txid(32B) ||
    uint32_LE(spent_prev_vout) ||
    int64_LE(spent_amount_koinu) ||
    uint8(alg_id)
)
```

- For SINGLE, hash the serialized output at index i and reject a missing output. ANYONECANPAY omits the aggregate input commitments as shown above.
- Hashing work scales strictly as `O(N)` instead of legacy ECDSA's `O(N^2)`.
- Signing domain context passed to FIPS 204/205 is network-bound:
  - Mainnet: `"dogecoin-pq:tx:v3:mainnet"`
  - Testnet: `"dogecoin-pq:tx:v3:testnet"`
  - Regtest: `"dogecoin-pq:tx:v3:regtest"`

---

## 5. Algorithm Dispatch Table, Block Weight & DoS Bounds

### 5.1 Proposed algorithm parameters and provisional costs

| Local ID | Profile | Public key bytes | Signature bytes | Proposed units |
|---|---|---:|---:|---:|
| 0x01 | ML-DSA-44 | 1,312 | 2,420 | 1 |
| 0x02 | ML-DSA-65 | 1,952 | 3,309 | 2 |
| 0x03 | SLH-DSA-SHA2-128s | 32 | 7,856 | 3 |
| 0x11 | Hybrid secp256k1 + ML-DSA-44 | 1,345 | 2,484 | 2 |

### 5.2 Capacity experiment

The candidate limits are 8,000,000 weight units, 1,000,000 base bytes and
4,000 PQ verification units per block. Charge four units per stripped byte and
one per remaining serialized byte, including the marker and flag. Candidate
transaction limits are 400,000 weight units for relay and 200 PQ verification
units. All limits require calibration.

The Go benchmark approximates a one-input, two-output transaction with 120
base bytes and nine bytes of witness framing. For ML-DSA-44 the estimate is
4 × 120 + 9 + 1,312 + 2,420 = 4,221 WU. That gives at most 1,895 model
transactions per 60 seconds before block overhead. This calculation omits
exact framing, coinbase, AuxPoW, network, storage and validation overhead.
It cannot establish propagation time, worst-case CPU or peak memory.

## 6. Regtest Prototype & Coordinated Activation Plan

1. **Regtest Phase (`dogecoind -regtest`)**:
   - Activate `nVersion = 3` at block height `1` on regtest.
   - Integrate NIST reference C implementations (`pqclean` / `liboqs` / audited standalone C99 ML-DSA & SLH-DSA) + existing `secp256k1` library for `0x11` Hybrid.
   - Validate cross-compatibility against [`vectors/`](../vectors/) JSON test vectors generated by this repository.
2. **Deployment decision deferred**
   - Compare the opcode and typed witness experiments under the [same node workloads](upstream-interop.md).
   - Resolve AuxPoW signalling, old-node behavior and wallet recovery before proposing deployment. No public activation bit, threshold or date is assigned.
   - Evaluate migration separately. The offline DPQ1 proof does not authorize a legacy spend.
