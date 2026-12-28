# DIP-PQ-0003: Native `OP_CHECKPQSIG`, Structured PQ Witness & Transaction v3 for Dogecoin Core

- **Status**: Draft / Scoped Capacity & Witness Prototype Spec (Regtest Comparison Track)
- **Tracks**: GitHub Issue #4
- **Depends On**: [DIP-PQ-0001](DIP-PQ-0001-architecture.md), [DIP-PQ-0002](DIP-PQ-0002-commit-reveal-migration.md)
- **Target**: Dogecoin Core C++ (`regtest` prototype — no mainnet activation parameters assumed)
- **Prototype Scope**: Covers `nVersion = 3` serialization, native `P2PQH` (`entry_type = 0x01`), coinbase witness nonce (`entry_type = 0xFE`), linear `PQSigHash`, and DoS weight/SigOps accounting. Scriptable opcodes (`OP_CHECKPQSIG` / `OP_CHECKSIGPQVERIFY`), `P2PQMR` Merkle trees, and on-chain legacy Commit-Reveal migration witness layouts are explicitly **reserved** for separate specifications.

---

## 1. Design Goals & Constraints

Dogecoin Core (`1.14.x`) currently has no SegWit/Taproot, caps stack elements at `MAX_SCRIPT_ELEMENT_SIZE = 520` bytes, and caps legacy blocks at `1,000,000` bytes. A production L1 post-quantum upgrade for Dogecoin MUST satisfy five constraints simultaneously:

1. **Zero `txid` malleability**: PQ signatures (`2.4 KB–7.8 KB`) MUST be segregated from `txid` calculation.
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
- **`txid`**: `SHA256d` of the **stripped** serialization (omitting `marker`, `flag`, and `pq_witness`). This preserves backwards-compatible UTXO referencing and eliminates signature malleability.
- **`wtxid`**: `SHA256d` of the **full** serialization including `pq_witness`. For legacy `nVersion < 3` transactions, `wtxid == txid`.
- **Coinbase PQ Witness Commitment**: Any block containing at least one `nVersion == 3` transaction MUST include an `OP_RETURN` output in the coinbase transaction:
  ```text
  OP_RETURN <36 bytes: 0x64 0x70 0x71 0x77 ("dpqw") || SHA256d(pq_witness_merkle_root || witness_nonce_32B)>
  ```
  where `pq_witness_merkle_root` is the Bitcoin-style double-SHA256 Merkle root of all transaction `wtxid`s in the block (with coinbase `wtxid` set to `32` zero bytes), and `witness_nonce_32B` is committed in the coinbase `pq_witness[0]`.

### 2.2 Strictly Typed `PQWitnessEntry` (Anti-Bloat Guarantee)
Each input `i` carries a `PQWitnessEntry`:

```text
PQWitnessEntry:
  entry_type: uint8
    - 0x00: Empty (REQUIRED for legacy P2PKH/P2SH/P2PK inputs; 0 trailing bytes)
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
- Any trailing bytes after `sig` (for `0x01`) or after `witness_nonce` (for `0xFE`) make the transaction **consensus-invalid**.
- Any reserved `entry_type` (`0x02..0xFD`, `0xFF`) is **consensus-invalid** until a dedicated DIP defines its exact wire layout and activation rules.
- Any mismatch between `pubkey_len` / `sig_len` and the frozen `Spec(alg_id)` table makes the transaction **consensus-invalid**.
- Legacy `scriptSig` for a `P2PQH` input MUST be empty (`0x00`).
- Result: **zero arbitrary bytes can ever be smuggled into the discounted PQ witness region**.

---

## 3. Native `P2PQH` ScriptPubKey & `OP_CHECKPQSIG` Semantics

### 3.1 Native `P2PQH` Output Program (36 Bytes)
A Bech32m `P2PQH` address (`dq1...` / `tdq1...` / `rdq1...`) decodes to a 34-byte payload `[version(1B=0x00) || algID(1B) || pk_hash(32B)]` and maps 1:1 to a native 36-byte `scriptPubKey`:

```text
OP_0 (0x00)  OP_PUSHBYTES_34 (0x22)  <version:1B=0x00 || algID:1B || pk_hash:32B>
```

> Note: Because Dogecoin currently has no SegWit, `OP_0 <34B>` is non-standard on `1.14.x` and cleanly unambiguous for `nVersion = 3` consensus activation. Native `P2PQH` verification executes directly in C++ without pushing kilobyte blobs onto the legacy 520 B script stack:
> 1. Confirm `tx.nVersion == 3`, input `scriptSig` is empty, and `pq_witness[i].entry_type == 0x01`.
> 2. Confirm `pq_witness[i].alg_id == scriptPubKey.algID` and `algID` is active.
> 3. Compute `SHA256("dogecoin-pq:p2pqh:v1" || 0x00 || algID || pubkey)` and require exact 32-byte equality with `scriptPubKey.pk_hash`.
> 4. Compute `sighash = PQSigHash(tx, input_idx, sighash_type)` (Section 4).
> 5. Execute `VerifyPQ(algID, pubkey, sighash, sig, ctx="dogecoin-pq:tx:v3:<net>")` and require `true`.

### 3.2 Script-Level Opcodes (`OP_CHECKPQSIG` / `OP_CHECKSIGPQVERIFY`)
For future scriptable policies (multisig, HTLCs, timelocks, and `P2PQMR` `version=0x01` leaves), Dogecoin Core reserves two opcodes (replacing unused `OP_NOP4` / `OP_NOP5` or dedicated v3 script context):

- **`OP_CHECKPQSIG`**:
  - Stack input (top → bottom): `<algID:1B> <pk_hash:32B> <witness_slot_index:1B>`
  - Pops the 3 small items (all ≤ 32 bytes — **never exceeds the 520 B stack element limit!**).
  - Looks up `(pubkey, sig, sighash_type)` from `pq_witness[input_idx]` slot `witness_slot_index`.
  - Verifies `PubKeyHash(algID, pubkey) == pk_hash` and `VerifyPQ(...)`.
  - Pushes `0x01` on success, `0x00` (empty vector) on failure.
- **`OP_CHECKSIGPQVERIFY`**:
  - Identical to `OP_CHECKPQSIG` followed by `OP_VERIFY` (aligning with community proposals such as `xanimo`'s `pqc-opcode` exploration).

> **Key Architectural Benefit**: Keeping kilobyte public keys and signatures in the indexed `PQWitness` table and passing only 32-byte hashes on the script stack avoids rewriting legacy script memory limits while remaining 100% immune to stack-bomb DoS.

---

## 4. Linear-Time `PQSigHash` Construction (Anti-Quadratic DoS)

Modeled on BIP-143/BIP-341, every `nVersion = 3` transaction precomputes four reusable 32-byte hashes **once per transaction**:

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

- Commits to **all input amounts and scriptPubKeys** (eliminating hardware-wallet fee-overpayment attacks).
- Hashing work scales strictly as `O(N)` instead of legacy ECDSA's `O(N^2)`.
- Signing domain context passed to FIPS 204/205 is network-bound:
  - Mainnet: `"dogecoin-pq:tx:v3:mainnet"`
  - Testnet: `"dogecoin-pq:tx:v3:testnet"`
  - Regtest: `"dogecoin-pq:tx:v3:regtest"`

---

## 5. Algorithm Dispatch Table, Block Weight & DoS Bounds

### 5.1 Frozen Algorithm Parameters & PQ SigOps Cost

| `algID` | Scheme | PubKey (B) | Sig (B) | Measured Verify (arm64) | PQ SigOps Weight | Peak Verify RAM |
|:---:|---|---:|---:|---:|---:|---:|
| `0x01` | `ML-DSA-44` (FIPS 204) | 1,312 | 2,420 | ~0.11 ms | **1 unit** | < 64 KB |
| `0x02` | `ML-DSA-65` (FIPS 204) | 1,952 | 3,309 | ~0.18 ms | **2 units** | < 96 KB |
| `0x03` | `SLH-DSA-SHA2-128s` (FIPS 205) | 32 | 7,856 | ~0.27 ms | **3 units** | < 64 KB |
| `0x11` | `Hybrid secp256k1 + ML-DSA-44` | 1,345 | 2,484 | ~0.16 ms | **2 units** | < 64 KB |
| `0x04` | `FN-DSA-512` (Reserved / Inactive) | 897 | ~666 | TBD | TBD | TBD |

### 5.2 Block Capacity & DoS Budgets
- **Block Weight Formula**:
  $$\text{Weight} = 4 \times \text{BaseBytes} + 1 \times \text{PQWitnessBytes}$$
- **`MAX_BLOCK_WEIGHT = 8,000,000` WU**:
  - Legacy transactions (`PQWitnessBytes == 0`) remain bounded at `<= 2,000,000` base bytes (or capped at existing `1,000,000` legacy base bytes via `MAX_LEGACY_BASE_BYTES = 1,000,000` so legacy non-PQ spam cannot double).
  - Under 100% `ML-DSA-44` usage (~120 B base + ~3,738 B PQ witness = ~4,218 WU per 1-in-2-out tx), a block fits **~1,896 transactions (~31.6 TPS)** at ~7.3 MB raw serialized block size.
- **`MAX_BLOCK_PQ_SIGOPS = 4,000` units**:
  - Worst-case single-thread verification time for a completely full adversarial block:
    - All `ML-DSA-44` (4,000 units): `~440 ms` (1 core) / `~110 ms` (4 cores).
    - All `SLH-DSA-128s` (1,333 sigs = 3,999 units): `~360 ms` (1 core) / `~90 ms` (4 cores).
  - Well below 1% of Dogecoin's 60-second block interval, guaranteeing fast block relay and DoS resistance.
- **Per-Transaction Limits**:
  - `MAX_STANDARD_TX_WEIGHT = 400,000` WU (~100 KB legacy equivalent).
  - `MAX_TX_PQ_SIGOPS = 200` units.
  - Verification memory per thread is strictly bounded to `< 256 KB` with zero dynamic unbounded allocations.

---

## 6. Regtest Prototype & Coordinated Activation Plan

1. **Regtest Phase (`dogecoind -regtest`)**:
   - Activate `nVersion = 3` at block height `1` on regtest.
   - Integrate NIST reference C implementations (`pqclean` / `liboqs` / audited standalone C99 ML-DSA & SLH-DSA) + existing `secp256k1` library for `0x11` Hybrid.
   - Validate cross-compatibility against [`vectors/`](../vectors/) JSON test vectors generated by this repository.
2. **Testnet & Mainnet Activation**:
   - Coordinated hard fork via version-bits signaling (`bit 4`, 2-week / `20,160`-block retarget window, 90% miner threshold) + mandatory minimum lock-in grace period of `43,200` blocks (~30 days) for node and exchange upgrades.
   - Enable `DIP-PQ-0002` Commit-Reveal enforcement simultaneously so dormant `P2PKH` holders can migrate safely with zero mempool front-running risk.
