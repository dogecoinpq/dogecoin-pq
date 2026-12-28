# DIP-PQ-0001: Dogecoin Post-Quantum Architecture & Soft Fork vs. Hard Fork Analysis

- **Status**: Draft / Open for Community Review
- **Target**: Dogecoin Ecosystem (L1 Core Consensus & L2 / Protocol Layers)
- **Authors**: dogecoinpq Research & Open-Source Contributors

---

## 1. Threat Model on Dogecoin Mainnet

| Attack Surface | Quantum Algorithm | Severity on Dogecoin | Notes |
|---|---|---|---|
| **Reused `P2PKH` (`D...`) & Legacy `P2PK` outputs** | Shor's algorithm | **Critical** | Once a `P2PKH` address spends once, its raw `secp256k1` public key is permanently revealed on-chain; offline private-key recovery becomes possible. |
| **In-flight Mempool Hijacking** | Shor's algorithm | **High** | Even a brand-new `P2PKH` address reveals its public key upon broadcast. Dogecoin's ~60s block time gives a fast CRQC a window to front-run with a higher-fee tx. |
| **Protocol / Asset Layers (DRC-20, Inscriptions, P2SH, Stakes)** | Shor's algorithm | **Critical** | Upper-layer protocols frequently reuse a single `D...` address for holding and transacting, magnifying exposure. |
| **160-bit `HASH160` Address Collision / Preimage** | Grover's algorithm | **Medium** | Reduces 160-bit preimage resistance to ~80 bits; new PQ addresses should upgrade to 256-bit hashes (128-bit post-quantum security). |
| **Scrypt PoW Mining & SHA-256 / BLAKE3 Hashes** | Grover's algorithm | **Low** | Quadratic speedup only; PoW difficulty naturally adjusts and hash-based commitments remain fundamentally sound. |

---

## 2. Why Dogecoin Cannot Simply Copy Bitcoin's SegWit Soft-Fork Path

Bitcoin has **SegWit (BIP-141)** and **Taproot (BIP-341)** active on mainnet, which provide:
1. Extensible witness version outputs (`v2..v16`) deployable via soft fork;
2. A witness weight discount (4 MB weight budget) to absorb multi-kilobyte PQC signatures.

**Dogecoin Core (`1.14.x`) currently has:**
- **No SegWit / No Taproot / No witness serialization**;
- `MAX_BLOCK_SIZE = 1,000,000` bytes (1 MB legacy limit);
- `MAX_SCRIPT_ELEMENT_SIZE = 520` bytes per stack push;
- `MAX_SCRIPT_SIZE = 10,000` bytes;
- `MAX_STANDARD_TX_SIZE = 100,000` bytes.

### Size Reality of NIST PQC Standards vs. Dogecoin's 520 B Limit

| Scheme | Standard | Public Key | Signature | Fits `520 B` Stack Push? | Est. 1-in-2-out Tx | Max Tx / 1 MB Block (~TPS) |
|---|---|---:|---:|:---:|---:|---:|
| `secp256k1` (Legacy) | ECDSA | 33 B | ~72 B | Yes | ~225 B | ~4,444 (~74.1 TPS) |
| **`ML-DSA-44`** | **FIPS 204** | **1,312 B** | **2,420 B** | **No** | **~3,852 B** | **~259 (~4.3 TPS)** |
| **`ML-DSA-65`** | **FIPS 204** | **1,952 B** | **3,309 B** | **No** | **~5,381 B** | **~185 (~3.1 TPS)** |
| `FN-DSA-512` (Falcon) | FIPS 206 (Draft) | 897 B | ~666 B | **No** | ~1,683 B | ~594 (~9.9 TPS) |
| **`SLH-DSA-SHA2-128s`** | **FIPS 205** | **32 B** | **7,856 B** | **No** | **~8,008 B** | **~124 (~2.1 TPS)** |

---

## 3. Decision: Soft Fork vs. Hard Fork?

### Can Dogecoin do a pure L1 Soft Fork?
Technically, one *could* abuse `OP_NOP` + multi-chunk `520 B` pushes inside `P2SH` `scriptSig`, **but it is strongly discouraged** because:
1. Old nodes enforce `IsStandard` / `520 B` push limits and relay constraints;
2. Without segregated witness or a block-size increase, a `1 MB` Dogecoin block can fit only **~259 `ML-DSA-44` transactions (~4.3 TPS)** or **~124 `SLH-DSA-128s` transactions (~2.1 TPS)**, crippling Dogecoin's low-fee payment utility;
3. Anyone-can-spend soft-fork hacks are fragile if not paired with clean witness commitments.

### Recommended Strategy: Phased Rollout → Clean Coordinated L1 Hard Fork

1. **Phase 0 — Zero-Fork Immediate Mitigations (Today)**
   - Enforce **zero address reuse** across Dogecoin wallets and indexers.
   - Deploy UTXO exposure scanners so users know which `D...` addresses already have exposed public keys.
   - Adopt **hybrid or pure NIST PQC signatures** at the L2 / protocol / inscription layer (e.g., DRC-20 / inscription protocols, cross-chain bridges, off-chain compute gateways) without waiting for L1 changes.

2. **Phase 1 — Standardize `P2PQH` (`dq1...`), Testnet Prototyping & Multi-Algorithm Agility**
   - Standardize Bech32m `P2PQH` (`dq1...` mainnet, `tdq1...` testnet) with `[version(1B) || algID(1B) || SHA256(pubkey)(32B)]` (256-bit digest = 128-bit post-quantum collision resistance).
   - Support **algorithm agility** from day one:
     - `0x01`: `ML-DSA-44` (FIPS 204) — fast daily payments & wallet transactions;
     - `0x02`: `ML-DSA-65` (FIPS 204) — institutional/treasury margin;
     - `0x03`: `SLH-DSA-SHA2-128s` (FIPS 205) — conservative hash-only cold storage (zero lattice assumption);
     - `0x04`: reserved for `FN-DSA-512` (FIPS 206) once finalized.

3. **Phase 2 — Coordinated L1 Hard Fork (Dogecoin Native Post-Quantum)**
   - Introduce a clean **segregated signature/witness area** (or extended transaction version `v3`) lifting the `520 B` push limit for PQ scripts and introducing native `OP_CHECKPQSIG` + `P2PQH` output validation.
   - Adjust effective block capacity (e.g., 4 MB–8 MB witness-adjusted budget) so everyday Dogecoin throughput remains >20–40 TPS even under 100% PQC usage.
   - Activate **Commit-Reveal Migration** ([DIP-PQ-0002](DIP-PQ-0002-commit-reveal-migration.md)) so legacy UTXOs can migrate to `dq1...` safely even if a CRQC is actively scanning the mempool.
   - Multi-year transition period before community governance evaluates any sunset policy for unmigrated legacy exposed outputs.

---

## 4. Open Questions for Contributors

1. Should Phase 2 bundle **Hybrid (`secp256k1 + ML-DSA-44`)** as a first-class algorithm ID (`0x11`) so a hypothetical lattice break never weakens security below today's ECDSA?
2. What target block weight / witness discount best balances Dogecoin node bandwidth with `ML-DSA-44` + `SLH-DSA-128s` adoption?
3. How should DRC-20 / inscription indexers bind legacy `D...` balances to `dq1...` vaults during Phase 0 before L1 activation?
