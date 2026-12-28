# DIP-PQ-0005: Deterministic Post-Quantum Key Derivation & Wallet Recovery (`pkg/hd`)

- **Status**: Draft / Reference Implementation in `pkg/hd`
- **Tracks**: GitHub Issue #18
- **Depends On**: [DIP-PQ-0001](DIP-PQ-0001-architecture.md), [DIP-PQ-0003](DIP-PQ-0003-op-checkpqsig.md)
- **Scope Boundary**: Defines hardened-only, domain-separated HKDF-SHA256 deterministic key derivation from a single 256..1024-bit master seed (e.g., BIP-39 64-byte seed) to all local `pkg/pqc` keypairs (`0x01` `ML-DSA-44`, `0x02` `ML-DSA-65`, `0x03` `SLH-DSA-SHA2-128s`, `0x11` `Hybrid secp256k1 + ML-DSA-44`), plus a public, versioned `BackupManifest` for policy-bound recovery. Does **not** alter Dogecoin consensus or provide a production wallet storage format.

---

## 1. Why Post-Quantum Wallets Cannot Reuse BIP-32 Non-Hardened Derivation

Classical BIP-32 relies on additive homomorphism on `secp256k1` (`child_pub = parent_pub + tweak * G`). Neither NIST FIPS 204 (`ML-DSA`) nor NIST FIPS 205 (`SLH-DSA`) admits an analogous public-key-only tweak. Attempting to emulate non-hardened derivation would leak secrets or break NIST key-generation distributions.

Therefore, `DIP-PQ-0005` specifies **hardened-only HKDF-SHA256 (RFC 5869)** derivation directly from a master seed, allowing one PQ derivation seed to deterministically reproduce:
- Daily `Hybrid 0x11` (`secp256k1 + ML-DSA-44`) keys;
- Pure `ML-DSA-44` (`0x01`) / `ML-DSA-65` (`0x02`) keys;
- Hash-only `SLH-DSA-SHA2-128s` (`0x03`) cold-storage / emergency fallback keys.

---

## 2. Deterministic Derivation Specification

### 2.1 Master Seed, Extract Step & Explicit Lifecycle
- `master_seed`: MUST be between **32 and 128 bytes** inclusive (minimum 256-bit entropy for 128-bit post-quantum Grover security; accepts 64-byte BIP-39 seeds natively).
- Master pseudorandom key:
  ```text
  PRK_master = HKDF-Extract-SHA256(salt = "dogecoin-pq:hd-master:v1", IKM = master_seed)
  ```
- Public 4-byte master fingerprint (domain-isolated from every signing key):
  ```text
  fingerprint = SHA256(HKDF-Expand-SHA256(PRK_master, "dogecoin-pq:hd-fingerprint:v1", 32))[0:4]
  ```
- **Explicit lifecycle**: A `Master` object transitions strictly `uninitialized -> active (NewMaster) -> retired (Zeroize)`. Calling `DeriveKeyPair`, `DeriveP2PQHAddress`, `Fingerprint`, or `RecoverEntry` on a `nil`, uninitialized, or retired `Master` MUST return an explicit error and zero key material. Repeated `Zeroize()` calls MUST be safe and idempotent.

### 2.2 Path & Domain-Separated `info` Encoding
Each derived leaf is uniquely identified by `(network, algID, account, change, index)`:
- `network`: `"dq"` (mainnet), `"tdq"` (testnet), or `"rdq"` (regtest).
- `algID`: active local `pkg/pqc` algorithm ID (`0x01`, `0x02`, `0x03`, `0x11`).
- `account`: `uint32` (big-endian).
- `change`: `uint32` (big-endian) — `0` (external receive), `1` (internal change), `2` (emergency recovery branch, e.g., hash-only fallback). Values `> 2` are rejected in v1.
- `index`: `uint32` (big-endian).

For component role string `role`:
```text
info(role) =
    "dogecoin-pq:hd-derive:v1" || 0x00 ||
    uint8(len(network)) || network ||
    uint8(algID) ||
    uint32_BE(account) ||
    uint32_BE(change) ||
    uint32_BE(index) ||
    uint8(len(role)) || role
```

### 2.3 Per-Algorithm Key Generation (Zero External RNG)

| `algID` | Algorithm | Seed Material via `HKDF-Expand-SHA256(PRK_master, ...)` | Standard KeyGen |
|:---:|---|---|---|
| `0x01` | `ML-DSA-44` | `xi = Expand(info("mldsa44"), 32)` | FIPS 204 `ML-DSA.KeyGen_internal(xi)` |
| `0x02` | `ML-DSA-65` | `xi = Expand(info("mldsa65"), 32)` | FIPS 204 `ML-DSA.KeyGen_internal(xi)` |
| `0x03` | `SLH-DSA-SHA2-128s` | `seed48 = Expand(info("slhdsa128s"), 48)` (`SK.seed \|\| SK.prf \|\| PK.seed`) | FIPS 205 `SLH-DSA.KeyGen_internal(seed48)` |
| `0x11` | `Hybrid secp256k1+ML-DSA-44` | `ec = Expand(info("secp256k1") \|\| uint8(ctr), 32)` (first `ctr` in `0..255` where `1 <= ec < N`) **and** `xi = Expand(info("mldsa44"), 32)` | Compressed `secp256k1` pubkey `\|\|` FIPS 204 `ML-DSA-44` pubkey |

> **Isolation guarantee**: Because `algID` is encoded inside `info`, deriving `ML-DSA-44` (`0x01`) and `Hybrid 0x11` (`0x11`) at the same `(account, change, index)` yields completely independent ML-DSA-44 keypairs, preventing cross-profile key reuse.

---

## 3. Recovery Model, Backup Manifest & Legacy Backup Distinction

### 3.1 Narrowing What a Seed Alone Can Recover
Reproducing a keypair from a known `(network, algID, account, change, index)` path recovers **only** standard single-key **`P2PQH` outputs** within scanned account/address gap limits.

Reproducing a key from a path does **not** reconstruct an arbitrary Merkle spending policy (such as `P2PQMR` multi-leaf trees, external co-signer public keys, timelock or custom leaf scripts, or Merkle inclusion paths). Spending any policy-bound output requires **both** the master seed **and** the public `BackupManifest` describing the exact policy tree.

### 3.2 Public Versioned `BackupManifest` (`dogecoin-pq/hd-backup-manifest/v1`)
`pkg/hd/manifest.go` defines a strict, public-only JSON `BackupManifest` (decoded with `DisallowUnknownFields`, zero private keys allowed) containing:
- `schema` (`"dogecoin-pq/hd-backup-manifest/v1"`) and `version` (`1`);
- `network` (`dq` / `tdq` / `rdq`) and `master_fingerprint_hex` (4 bytes);
- `discovery_bounds`: explicit non-zero bounded scan limits (`max_account_gap`, `max_address_gap`, `max_change_gap`, each `<= 10,000`);
- `accounts`: registered `(alg_id, account, change)` branches;
- `entries`: output descriptors supporting:
  - `kind: "p2pqh"` — single-key path, expected Bech32m address, and 36-byte `P2PQH` `scriptPubKey`;
  - `kind: "policy_tree"` — explicit `leaf_domain`, `branch_domain`, `participants` (local derivation path OR external co-signer `pubkey_hex`), ordered `leaves` (with participant ID and optional `script_hex` spending conditions), and expected 32-byte Merkle root commitment.

On restore, `Master.RecoverEntry` verifies the master fingerprint, reconstructs the expected output commitment (or Merkle root + sibling proof for the chosen local leaf), and fails explicitly (`ErrMissingPolicyMetadata`, `ErrFingerprintMismatch`, `ErrRecoveredOutputMismatch`) if any required policy data is missing or inconsistent.

### 3.3 Legacy Wallet Backup vs. New PQ Derivation Seed

Users migrating opt-in from Dogecoin Core 1.14.x MUST NOT confuse their old wallet backup with a new PQ derivation seed:

| Backup Artifact | What It Recovers | What It CANNOT Recover | Retention Requirement |
|---|---|---|---|
| **Legacy Core `wallet.dat` / legacy BIP-32 seed** | Ordinary legacy P2PKH/ECDSA UTXOs and legacy change outputs | Any `DIP-PQ-0005` `ML-DSA`, `SLH-DSA`, or `Hybrid 0x11` PQ key | Keep until all legacy UTXOs and legacy change outputs are spent and reconciled ([`docs/legacy-wallet-migration.md`](legacy-wallet-migration.md)) |
| **New `DIP-PQ-0005` PQ Master Seed** | Deterministic private keys for single-key `P2PQH` outputs and local policy leaves | Arbitrary Merkle policy trees, external co-signers, custom scripts, or legacy Core `wallet.dat` keys | Keep permanently offline for all migrated PQ funds |
| **Public `BackupManifest` JSON** (zero private keys) | Discovery bounds, policy trees, external co-signer public keys, custom leaf scripts, and Merkle proofs | Any private signing key | Keep alongside the PQ seed whenever using non-default discovery bounds or any `policy_tree` / `P2PQMR` output |

### 3.4 Constrained Hardware-Signer RAM Targets

| Profile | Derived Seed RAM | Expanded KeyPair RAM | Signing Stack/Temp Target |
|---|---:|---:|---:|
| `ML-DSA-44` (`0x01`) | 32 B | ~3.9 KB | < 64 KB (streamable sighash) |
| `Hybrid 0x11` (`0x11`) | 64 B | ~3.9 KB | < 64 KB (ECDSA + ML-DSA-44 sequentially) |
| `ML-DSA-65` (`0x02`) | 32 B | ~6.0 KB | < 96 KB |
| `SLH-DSA-SHA2-128s` (`0x03`) | 48 B | 96 B | < 32 KB (slow signing; cold recovery only) |

Implementations MUST zeroize `PRK_master` and intermediate derived seed buffers immediately after key generation.

---

## 4. Test Vectors & Current Verification Status

- Public synthetic seed recovery fixtures (emitting only public key hashes and Bech32m addresses — zero private keys stored) live in [`vectors/hd_pq_v1.json`](../vectors/hd_pq_v1.json) and are verified in Go CI via `pkg/hd/hd_test.go`.
- **Verification status**:
  - Go reference derivation, lifecycle guards, and `BackupManifest` round-trip spendability (both `P2PQH` `Tx v3` signing and multi-participant `policy_tree` Merkle-proof + PQ signature verification) are verified in Go CI.
  - **Pending independent verification**: Cross-implementation key-generation parity in C/Rust/Python and physical hardware-signer backup/restore testing have **not yet been independently verified** and remain open prerequisites before production wallet adoption.
