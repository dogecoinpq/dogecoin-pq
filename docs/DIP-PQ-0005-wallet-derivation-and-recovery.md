# DIP-PQ-0005: Deterministic Post-Quantum Key Derivation & Wallet Recovery (`pkg/hd`)

- **Status**: Draft / Reference Implementation in `pkg/hd`
- **Tracks**: GitHub Issue #18
- **Depends On**: [DIP-PQ-0001](DIP-PQ-0001-architecture.md), [DIP-PQ-0004](DIP-PQ-0004-p2pqmr-merkle-outputs.md)
- **Scope Boundary**: Defines hardened-only, domain-separated HKDF-SHA256 deterministic key derivation from a single 256..1024-bit master seed (e.g., BIP-39 64-byte seed) to all local `pkg/pqc` keypairs (`0x01` `ML-DSA-44`, `0x02` `ML-DSA-65`, `0x03` `SLH-DSA-SHA2-128s`, `0x11` `Hybrid secp256k1 + ML-DSA-44`). Does **not** alter Dogecoin consensus or provide a production wallet storage format.

---

## 1. Why Post-Quantum Wallets Cannot Reuse BIP-32 Non-Hardened Derivation

Classical BIP-32 relies on additive homomorphism on `secp256k1` (`child_pub = parent_pub + tweak * G`). Neither NIST FIPS 204 (`ML-DSA`) nor NIST FIPS 205 (`SLH-DSA`) admits an analogous public-key-only tweak. Attempting to emulate non-hardened derivation would leak secrets or break NIST key-generation distributions.

Therefore, `DIP-PQ-0005` specifies **hardened-only HKDF-SHA256 (RFC 5869)** derivation directly from a master seed, allowing one backup phrase to deterministically recover:
- Daily `Hybrid 0x11` (`secp256k1 + ML-DSA-44`) keys;
- Pure `ML-DSA-44` (`0x01`) / `ML-DSA-65` (`0x02`) keys;
- Hash-only `SLH-DSA-SHA2-128s` (`0x03`) cold-storage / `P2PQMR` emergency fallback keys.

---

## 2. Deterministic Derivation Specification

### 2.1 Master Seed & Extract Step
- `master_seed`: MUST be between **32 and 128 bytes** inclusive (minimum 256-bit entropy for 128-bit post-quantum Grover security; accepts 64-byte BIP-39 seeds natively).
- Master pseudorandom key:
  ```text
  PRK_master = HKDF-Extract-SHA256(salt = "dogecoin-pq:hd-master:v1", IKM = master_seed)
  ```

### 2.2 Path & Domain-Separated `info` Encoding
Each derived leaf is uniquely identified by `(network, algID, account, change, index)`:
- `network`: `"dq"` (mainnet), `"tdq"` (testnet), or `"rdq"` (regtest).
- `algID`: active local `pkg/pqc` algorithm ID (`0x01`, `0x02`, `0x03`, `0x11`).
- `account`: `uint32` (big-endian).
- `change`: `uint32` (big-endian) — `0` (external receive), `1` (internal change), `2` (emergency recovery branch, e.g., `P2PQMR` hash-only fallback). Values `> 2` are rejected in v1.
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

## 3. Hardware-Signer Memory & Recovery Guidance

| Profile | Derived Seed RAM | Expanded KeyPair RAM | Signing Stack/Temp Target |
|---|---:|---:|---:|
| `ML-DSA-44` (`0x01`) | 32 B | ~3.9 KB | < 64 KB (streamable sighash) |
| `Hybrid 0x11` (`0x11`) | 64 B | ~3.9 KB | < 64 KB (ECDSA + ML-DSA-44 sequentially) |
| `ML-DSA-65` (`0x02`) | 32 B | ~6.0 KB | < 96 KB |
| `SLH-DSA-SHA2-128s` (`0x03`) | 48 B | 96 B | < 32 KB (slow signing; cold recovery only) |

- **Zeroization**: Implementations MUST zeroize `PRK_master` and intermediate derived seed buffers immediately after key generation.
- **Backup & Restore**: A wallet backup consists solely of the master seed (plus optional user passphrase) and discovery of `(account, change, index)` gaps. Because `P2PQH` and `P2PQMR` outputs depend only on public keys derived from the seed, recovery is 100% deterministic across Go, C, Rust, and hardware signers.

---

## 4. Cross-Language Test Vectors

Public synthetic seed recovery vectors (emitting only public key hashes and Bech32m addresses — zero private keys stored) are maintained in [`vectors/hd_pq_v1.json`](../vectors/hd_pq_v1.json) and verified in `pkg/hd/hd_test.go`.
