# DIP-PQ-0001: Dogecoin Post-Quantum Architecture & Optimal Upgrade Strategy

- **Status**: Draft v2 / Maintainer Recommended Architecture
- **Target**: Dogecoin Ecosystem (L1 Core Consensus, `libdogecoin`, Wallets & L2 Protocols)
- **Authors**: dogecoinpq Maintainers & Open-Source Contributors

---

## 1. Threat Model on Dogecoin Mainnet

| Attack Surface | Quantum Algorithm | Severity on Dogecoin | Notes |
|---|---|---|---|
| **Reused `P2PKH` (`D...`) & Legacy `P2PK` outputs** | Shor's algorithm | **Critical** | Once a `P2PKH` address spends once, its raw `secp256k1` public key is permanently revealed on-chain; offline private-key recovery becomes possible (long-exposure attack). |
| **In-flight Mempool Hijacking** | Shor's algorithm | **High** | Even a never-spent `P2PKH` address reveals its public key upon broadcast. Dogecoin's ~60s block interval gives a fast CRQC a window to front-run with a higher-fee tx (short-exposure attack). |
| **Protocol / Asset Layers (DRC-20, Doginals, P2SH, Custody)** | Shor's algorithm | **Critical** | Upper-layer protocols and exchanges frequently reuse a single `D...` address for holding and transacting, magnifying exposure. |
| **160-bit `HASH160` Address Collision / Preimage** | Grover's algorithm | **Medium** | Reduces 160-bit preimage resistance to ~80 bits; new PQ outputs must upgrade to 256-bit hashes (128-bit post-quantum security). |
| **Scrypt AuxPoW Mining & SHA-256 / BLAKE3 Hashes** | Grover's algorithm | **Low** | Quadratic speedup only; PoW difficulty naturally adjusts and 256-bit hash commitments remain fundamentally sound. |

---

## 2. Evaluation of Community Proposals (2025–2026 Landscape)

Before choosing an L1 architecture, we evaluate the four main approaches discussed across Dogecoin and Bitcoin PQC communities:

| Approach | Community Examples | Strengths | Critical Limitations for Dogecoin | Verdict |
|---|---|---|---|---|
| **A. `OP_RETURN`-Only Commitments** | 2026 Dogecoin Foundation / `libdogecoin` mainnet commitment proofs | Zero fork, SPV-scannable, validates wallet UX immediately | **Zero consensus enforcement** — actual DOGE UTXOs remain 100% secured by vulnerable ECDSA | **Transitional tool only** (Phase 0 & Phase 1 of Commit-Reveal) |
| **B. Direct Bitcoin `BIP-360` (`P2MR`) + SegWit Copy** | Bitcoin BIP-360 (SegWit v2 Merkle-root output removing Taproot key-path) | Eliminates long-exposure key-path leaks cleanly via Merkle-root hash | Dogecoin Core `1.14.x` has **no SegWit / no Taproot**; moreover, unconstrained Taproot-style witness scripts risk arbitrary data bloat (Doginals spam) | **Adopt its core principle** (zero key-path exposure / Merkle-root agility), **reject unconstrained witness bloat** |
| **C. Single-Algorithm PQC Soft Fork via `P2SH` Chunks** | Packing Falcon-512 or ML-DSA into `520 B` script pushes | Avoids hard fork signaling | Breaks under `520 B` push limit & `1 MB` block cap (TPS drops 17×–35×); single math assumption (lattice-only or floating-point Falcon) creates systemic risk | **Reject** for L1 consensus |
| **D. Modular Clean-Room PQ Upgrade (Recommended)** | Combines `xanimo` destination-commitment + `OP_CHECKSIGPQVERIFY` direction, BIP-360 zero-exposure outputs, structured anti-bloat Tx v3, and NIST FIPS 204/205 + Hybrid agility | Preserves low-fee payment TPS (~30+ TPS), blocks witness spam, defends against both CRQCs and hypothetical lattice breaks, stops 60s mempool hijacking | Requires a coordinated L1 hard fork (or clean Tx v3 activation) with multi-year wallet transition | **Optimal Solution for Dogecoin** |

---

## 3. Why Dogecoin Cannot Copy Bitcoin's SegWit Soft-Fork Path

**Dogecoin Core (`1.14.x`) currently enforces:**
- **No SegWit / No Taproot / No witness serialization**;
- `MAX_BLOCK_SIZE = 1,000,000` bytes (1 MB legacy limit);
- `MAX_SCRIPT_ELEMENT_SIZE = 520` bytes per stack push;
- `MAX_SCRIPT_SIZE = 10,000` bytes;
- `MAX_STANDARD_TX_SIZE = 100,000` bytes.

### Size & Throughput Reality vs. Dogecoin's 520 B / 1 MB Limits

| Scheme | AlgID | Standard | Public Key | Signature | Fits `520 B` Push? | Est. 1-in-2-out Tx | Max Tx / 1 MB Block (~TPS) | Max Tx / 8 MB PQ-Weight Block (~TPS)* |
|---|:---:|---|---:|---:|:---:|---:|---:|---:|
| `secp256k1` (Legacy) | — | ECDSA (Vulnerable) | 33 B | ~72 B | Yes | ~225 B | ~4,444 (~74.1 TPS) | — |
| **`ML-DSA-44`** | `0x01` | **NIST FIPS 204** | **1,312 B** | **2,420 B** | **No** | **~3,852 B** | ~259 (~4.3 TPS) | **~1,900 (~31.7 TPS)** |
| **`Hybrid secp256k1+ML-DSA-44`** | `0x11` | **ECDSA + FIPS 204** | **1,345 B** | **2,484 B** | **No** | **~3,949 B** | ~253 (~4.2 TPS) | **~1,850 (~30.8 TPS)** |
| **`ML-DSA-65`** | `0x02` | **NIST FIPS 204** | **1,952 B** | **3,309 B** | **No** | **~5,381 B** | ~185 (~3.1 TPS) | **~1,380 (~23.0 TPS)** |
| `FN-DSA-512` (Reserved) | `0x04` | FIPS 206 (Draft) | 897 B | ~666 B | **No** | ~1,683 B | ~594 (~9.9 TPS) | ~3,800 (~63.3 TPS) |
| **`SLH-DSA-SHA2-128s`** | `0x03` | **NIST FIPS 205** | **32 B** | **7,856 B** | **No** | **~8,008 B** | ~124 (~2.1 TPS) | **~950 (~15.8 TPS)** |

*\*Under DIP-PQ-0003 structured PQ witness accounting (`MAX_BLOCK_WEIGHT = 8,000,000` WU, base bytes × 4 + typed PQ auth bytes × 1), where a full block of `ML-DSA-44` verifies in <250 ms on a single ARM64 core (<0.5% of Dogecoin's 60s block interval).*

---

## 4. The Optimal Four-Pillar Dogecoin Post-Quantum Architecture

### Pillar 1: Cryptographic Agility with Hybrid Transition Default
Never bet Dogecoin's entire monetary base on a single unproven hardness assumption:
- **`0x11` — `Hybrid secp256k1 + ML-DSA-44` (Candidate Transition Profile)**: Combines classical compressed `secp256k1` ECDSA (`33 B` pubkey, `64 B` compact RFC 6979 low-S `R||S` signature over the §6 domain-separated digest `SHA256("dogecoin-pq:hybrid-ecdsa:v1" || 0x00 || len(ctx)(1B) || ctx || msg)`) with `ML-DSA-44` (`1,312 B` pubkey, `2,420 B` signature). **Both** verifications MUST pass. Even if a novel cryptanalytic attack weakens lattices tomorrow, security never drops below legacy Dogecoin ECDSA. (Requires independent recovery, hardware-signer, and fee testing before any wallet-default recommendation.)
- **`0x01` — `ML-DSA-44` (FIPS 204)**: Fast pure-PQ workhorse for everyday micro-payments (`~0.11 ms` verify).
- **`0x02` — `ML-DSA-65` (FIPS 204)**: NIST Category 3 margin for exchanges and institutional treasuries.
- **`0x03` — `SLH-DSA-SHA2-128s` (FIPS 205)**: Ultra-conservative stateless hash-based vault profile (zero lattice assumption; relies exclusively on SHA-256).
- **`0x04` — Reserved for `FN-DSA-512` (FIPS 206)**: Deferred until NIST finalizes FIPS 206 and deterministic/side-channel-safe signing implementations mature.
- **`0x20..0x2F` — Reserved for Future PQ Signature Aggregation / STARK Batch Verification**.

### Pillar 2: Zero-Exposure Outputs (`P2PQH` + Future `P2PQMR`)
Absorbing the core lesson of Bitcoin BIP-360: **never put a raw public key in a scriptPubKey or key-path spend**.
- **`P2PQH` (`version = 0x00`, Bech32m `dq1...` / `tdq1...` / `rdq1...`)**:
  - 34-byte payload: `[version(1B=0x00) || algID(1B) || SHA256("dogecoin-pq:p2pqh:v1" || 0x00 || algID || pubkey)(32B)]`.
  - 256-bit hash provides 128-bit Grover-resistant preimage/collision security.
- **`P2PQMR` (`version = 0x01`, Reserved for Merkle-Root Script Trees)**:
  - Commits to a 32-byte Merkle root of spending leaves (e.g., primary leaf: `Hybrid 0x11` for cheap daily spending; emergency timelock fallback leaf: `SLH-DSA-128s` hash-only recovery). No key-path spend exists, eliminating long-exposure leaks while allowing dual-assumption vaults.

### Pillar 3: Structured Anti-Bloat Tx v3 PQ Witness + `OP_CHECKPQSIG`
Specified at byte level in [`docs/DIP-PQ-0003-op-checkpqsig.md`](DIP-PQ-0003-op-checkpqsig.md):
- Introduces **Transaction Version 3** with segregated, **strictly typed PQ authentication entries** (fixing `txid` malleability via separate `wtxid` coinbase commitment).
- Unlike Taproot's arbitrary witness script data, **strictly forbids unexecuted/arbitrary payload bytes inside PQ witness slots**, directly addressing the Dogecoin community's concern over inscription/spam bloat.
- Lifts the `520 B` stack restriction exclusively for PQ witness validation and enforces explicit **per-block PQ SigOps CPU budgets** to prevent verification DoS.

### Pillar 4: Anti-Mempool-Hijack Commit-Reveal Migration & Objective Auditing
- **Unspent `P2PKH` (`D...`) UTXOs**: Protected against 60s mempool front-running by [`DIP-PQ-0002`](DIP-PQ-0002-commit-reveal-migration.md) two-phase `DPQ1` Commit-Reveal (aligned with community destination-commitment proposals such as Dogecoin PR #14).
- **Exposed `P2PK` / Reused `P2PKH` UTXOs**: Quantified continuously via read-only chain auditing (`pkg/audit`) so exchanges, wallets, and governance have objective on-chain exposure metrics before any future legacy-sunset debate.

---

## 5. Phased Rollout Roadmap

1. **Phase 0 — Zero-Fork Immediate Actions (Now)**
   - Wallet zero-reuse hygiene & exposed-pubkey auditing (`pkg/audit`).
   - Deterministic cross-language test vectors (`vectors/`) for `libdogecoin` (C), Rust, TypeScript, and Python wallets.
   - Off-consensus `OP_RETURN` (`DPQ1`) tooling & L2/protocol-layer Hybrid `0x11` adoption.
2. **Phase 1 — Dogecoin Core Regtest Prototype (Next)**
   - Implement `DIP-PQ-0003` (`Tx v3`, structured PQ witness, `OP_CHECKPQSIG` / `OP_CHECKSIGPQVERIFY`, `PQSigHash`) on Dogecoin Core regtest.
   - End-to-end stress testing of 8 MB PQ-weight blocks, IBD sync speed, and Commit-Reveal reorg handling.
3. **Phase 2 — Coordinated L1 Activation**
   - Miner & node signaling activation of `Tx v3` + `P2PQH` + Commit-Reveal migration rules.
   - Multi-year voluntary migration window with Hybrid `0x11` as default wallet target, before any governance evaluation of legacy exposed outputs.

---

## 6. Hybrid `0x11` Binary Encoding Specification

To ensure cross-language interoperability across Go, C (`libdogecoin`), Rust, and TypeScript:

| Artifact | Exact Byte Layout | Total Size |
|---|---|---:|
| **Public Key** | `secp256k1_compressed_pubkey(33B) \|\| mldsa44_pubkey(1312B)` | `1,345 B` |
| **Private Key** | `secp256k1_scalar(32B) \|\| mldsa44_privkey(2560B)` | `2,592 B` |
| **Signature** | `ecdsa_compact_low_s(r:32B \|\| s:32B) \|\| mldsa44_sig(2420B)` | `2,484 B` |
| **ECDSA Digest** | `SHA256("dogecoin-pq:hybrid-ecdsa:v1" \|\| 0x00 \|\| len(ctx)(1B) \|\| ctx \|\| msg)` | `32 B` |

- `ecdsa_compact_low_s` MUST use RFC 6979 deterministic nonce generation and canonical low-S (`s <= N/2`) to prevent ECDSA signature malleability.
- Verification MUST check `len(sig) == 2484`, verify low-S canonicality, verify the `secp256k1` ECDSA signature over the domain-separated digest, **and** verify the `ML-DSA-44` signature over `(msg, ctx)`. Failure of either component rejects the signature.
