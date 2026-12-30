# DIP-PQ-0004: `P2PQMR` — Pay-to-Post-Quantum-Merkle-Root Outputs (`version = 0x01`)

- **Status**: Draft / Scoped Offline Merkle Output & Recovery Prototype
- **Depends On**: [DIP-PQ-0001](DIP-PQ-0001-architecture.md), [DIP-PQ-0003](DIP-PQ-0003-op-checkpqsig.md)
- **Inspired By**: Bitcoin BIP-360 (`P2MR`, Pay-to-Merkle-Root — zero exposed key-path)
- **Scope Boundary**: Defines the offline Merkle commitment tree, sorted-branch inclusion proofs, Bech32m `version = 0x01` address encoding (`dq1...` / `tdq1...` / `rdq1...`), and domain-separated spend proof verification in `pkg/p2pqmr`. Does **not** assign a Dogecoin Core L1 consensus witness entry type, opcode number, or mainnet activation schedule.

---

## 1. Motivation: Eliminating Single-Assumption Systemic Risk

A single-algorithm `P2PQH` (`version = 0x00`) output commits to exactly one algorithm ID. While `Hybrid 0x11` (`secp256k1 + ML-DSA-44`) protects against both quantum Shor attacks and classical lattice breaks during spending, a long-term vault holder still faces a recovery dilemma if a future cryptanalytic break disables lattice assumptions altogether: recovering funds locked strictly to `Hybrid 0x11` would require an emergency network-wide consensus intervention.

`P2PQMR` (`version = 0x01`) adapts Bitcoin **BIP-360 (`P2MR`)** to Dogecoin's post-quantum algorithm matrix:
1. **Zero key-path exposure**: Like BIP-360, `P2PQMR` has **no raw key-path spend**. Every output commits exclusively to a 256-bit SHA-256 Merkle root (128-bit Grover-resistant security).
2. **Dual-assumption vaults in one output**: A single `P2PQMR` address can commit to:
   - **Leaf 0 (Daily / Low-Fee Path)**: `Hybrid 0x11` (`secp256k1 + ML-DSA-44`) or `ML-DSA-44`, `RelativeLockBlocks = 0`;
   - **Leaf 1 (Hash-Only Emergency Recovery Path)**: `SLH-DSA-SHA2-128s` (pure SHA-256 stateless hash signature, zero lattice assumption), optionally gated by `RelativeLockBlocks > 0` (e.g. `43,200` blocks ≈ 30 days on Dogecoin).
3. **Zero unused-leaf leakage & bounded proof size**: Spending reveals only the selected leaf plus at most `MaxTreeDepth = 16` 32-byte sibling hashes (`<= 512 B`). Unused leaves remain hidden behind SHA-256.

---

## 2. Tagged Hash Construction & Odd-Node Promotion Rule

To prevent leaf/internal-node confusion and duplicate-tail malleability (CVE-2012-2459):

### 2.1 Leaf Hash (`LeafVersion0 = 0x00`)
```text
TagLeaf = SHA256("dogecoin-pq:p2pqmr-leaf:v1")

LeafHash(leaf) = SHA256(
    TagLeaf || TagLeaf ||
    uint8(leaf.Version) ||                  // MUST be 0x00 in v1
    uint8(leaf.AlgID) ||                    // Active local pkg/pqc AlgorithmID (0x01, 0x02, 0x03, 0x11)
    uint32_LE(leaf.RelativeLockBlocks) ||   // 0 = immediate; >0 = required confirmation age
    leaf.PubKeyHash(32B)                    // SHA256("dogecoin-pq:p2pqh:v1" || 0x00 || algID || pubkey)
)
```
- Duplicate leaf hashes within a single tree MUST be rejected during tree construction.
- Tree depth MUST NOT exceed `MaxTreeDepth = 16` (`<= 65,536` leaves).

### 2.2 Sorted Branch Hash & Odd-Node Promotion
```text
TagBranch = SHA256("dogecoin-pq:p2pqmr-branch:v1")

BranchHash(a, b) = SHA256(
    TagBranch || TagBranch ||
    min_lex(a, b) ||
    max_lex(a, b)
)
```
- **Lexicographical child ordering** eliminates direction-bit ambiguity from inclusion proofs: a proof is simply an ordered slice of `<= 16` 32-byte sibling hashes from leaf to root.
- **Odd-node promotion (no self-duplication)**: When a tree level has an odd number of nodes, the final unpaired node is **promoted directly** to the next level without hashing it with itself. This guarantees every tree has a unique canonical root and minimal proof length for non-power-of-two leaf counts.

---

## 3. Address Encoding & Candidate ScriptPubKey Layout

### 3.1 Bech32m Address (`version = 0x01`, 33-Byte Payload)
- Networks (HRPs): `dq` (mainnet), `tdq` (testnet), `rdq` (regtest).
- Raw payload (**33 bytes**, strictly distinct from `P2PQH` `version = 0x00` 34-byte payloads):
  ```text
  [version: 1B = 0x01] || [merkle_root: 32B]
  ```
- Encoded with BIP-350 Bech32m (90-char maximum, lowercase canonical, no mixed case).
- **Strict isolation**: `P2PQMR` decoders MUST reject `version != 0x01` or `len(raw) != 33`, and MUST NEVER be confused with upstream `dogecoin/dips#15` (`dpq`/`tdpq`/`rdpq`) addresses.

### 3.2 Candidate Native ScriptPubKey (35 Bytes, Regtest Sketch Only)
```text
OP_1 (0x51)  OP_PUSHBYTES_33 (0x21)  <version:1B=0x01 || merkle_root:32B>
```
> **Note**: Distinct from `DIP-PQ-0003` native `P2PQH` (`OP_0 <34B>`). Exact `Tx v3` witness entry type (reserved range `0x02..0xFD`) and consensus relative-locktime enforcement (`OP_CHECKSEQUENCEVERIFY` equivalent) remain deferred to a dedicated consensus DIP after regtest benchmarking.

---

## 4. Offline Spend Proof Transcript & Verification Rules

For offline prototyping and cross-language verification (`pkg/p2pqmr`), spending a leaf over a caller-supplied 32-byte digest `sighash` signs the bound transcript:

```text
SpendTranscript(root, leafHash, sighash) =
    "dogecoin-pq:p2pqmr-spend:v1" || 0x00 ||
    merkle_root(32B) ||
    leaf_hash(32B) ||
    sighash(32B)
```

Using network-bound signing context:
- Mainnet: `"dogecoin-pq:p2pqmr:v1:mainnet"`
- Testnet: `"dogecoin-pq:p2pqmr:v1:testnet"`
- Regtest: `"dogecoin-pq:p2pqmr:v1:regtest"`

Verification requires **all five** checks to pass:
1. `observedRelBlocks >= leaf.RelativeLockBlocks` (caller-supplied UTXO age check; offline only — does not query chain state).
2. `PubKeyHash(leaf.AlgID, pubKey) == leaf.PubKeyHash` (constant-time 32-byte compare) and `len(pubKey) == Spec(alg).PubKeyBytes`.
3. `VerifyInclusion(root, leaf, proof)` matches `root` in constant time with `len(proof.Siblings) <= MaxTreeDepth`.
4. `pqc.Verify(leaf.AlgID, pubKey, SpendTranscript(root, leafHash, sighash), sig, ctx)` returns `true`.
5. Any mismatch, unknown algorithm, reserved leaf version, or oversized proof fails closed.

---

## 5. Cross-Language Test Vectors

Deterministic positive and negative vectors are maintained in [`vectors/p2pqmr_v1.json`](../vectors/p2pqmr_v1.json) and verified in `pkg/p2pqmr/p2pqmr_test.go`.
