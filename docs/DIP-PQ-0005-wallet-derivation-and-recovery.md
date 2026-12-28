# DIP-PQ-0005 deterministic key derivation and account recovery

This draft tracks [issue 18](https://github.com/dogecoinpq/dogecoin-pq/issues/18)
and uses the [local algorithm registry](DIP-PQ-0001-architecture.md).
The reference code lives in `pkg/hd` and `pkg/recovery`. It makes no public
network changes. Use synthetic funds only.

## 1. Scope

The master seed and a complete path reproduce one key. The caller must
supply the seed bytes. This API does not parse mnemonic phrases, import
BIP-32 accounts or convert a Dogecoin Core wallet. Every derivation requires
secret master material. A public key alone cannot derive a child here.

## 2. Deterministic Derivation Specification

### 2.1 Master Seed & Extract Step
- Use 32 to 128 bytes from a cryptographic random source. A length check cannot establish entropy. The snapshot generator uses 32 fresh random bytes.
- Compute the master pseudorandom key as follows.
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

Each component uses a separate role string.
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

The algorithm ID separates the standalone and Hybrid ML-DSA-44 derivation paths.

---

## 3. Account snapshot v1

`recovery.Generate(plan)` returns a live wallet, an encrypted 84-byte
snapshot and an independent random 32-byte recovery key. Keep the key
separate from the blob. Restoring requires both artifacts and an explicit
network. Anyone with both artifacts can spend. There is no password mode
or recovery service. Neither artifact belongs in logs or version control.

The envelope starts with ASCII `DPQB` and byte 01. These five bytes are
the entire AES-256-GCM associated data. Go's `cipher.NewGCMWithRandomNonce`
appends a 12-byte nonce, 51 bytes of ciphertext and a 16-byte tag. Each
generation uses a fresh key. The authenticated plaintext has fixed offsets.

| Offset | Bytes | Field |
|---|---|---|
| 0 | 32 | Random seed |
| 32 | 1 | Network, 1 for dq, 2 for tdq, 3 for rdq |
| 33 | 1 | Profile, 1 for P2PQH, 2 for the dual Regtest template |
| 34 | 1 | Local key generation algorithm ID |
| 35 | 4 | Account, big endian |
| 39 | 12 | Receive, change and emergency counts, three big-endian uint32 values |

A snapshot covers a single fixed account. Enumerate each branch from zero
up to its count, exclusive, including unused slots. The total must be at
most 4,096 and receive must have at least one slot. No gap heuristic or
unbounded discovery is required. The reference API rejects out-of-range
paths and unsupported profiles. It stores no balances or transaction history.
Reconcile the recovered scripts against a trusted chain view before spending.
There is no external freshness or rollback protection for old snapshots.

Profile 1 uses the seed directly with section 2. Profile 2 is Regtest-only,
requires key generation ID 0x11 and disallows emergency slots. First derive a
separate 32-byte seed using HKDF-SHA256 with the snapshot seed as IKM, no
salt and info `"dogecoin-pq:dual-regtest-wallet:v1" || 00`. Apply section 2
to that seed. Split the resulting key material into the two components of
the [v2 input experiment](regtest-dual-spend.md). Its ECDSA and ML-DSA
transcripts differ from those of Hybrid 0x11. No P2PQH address is issued
for this profile.

Zero-value and retired masters reject derivation. Copies share retirement.
`Close` waits for in-flight derivation. Callers must separately clear any
returned private bytes and recovery keys. Clearing Go buffers cannot
guarantee erasure of compiler, library or operating system copies.

## 4. Recovery boundaries and tests

- The [public fixtures](../vectors/hd_pq_v1.json) contain a synthetic seed,
  public commitments and addresses. Never use that seed for funds. Go
  verifies derivation and signing. An independent Python check decodes the
  Bech32m addresses and checks public-key commitments where keys are provided.
- `go test -race ./pkg/hd ./pkg/recovery` covers retirement, wrong networks,
  tampering, all four algorithms across three networks and a fresh process
  that restores a Hybrid account and signs an offline v3 input.
- The [Core harness](../integration/regtest/README.md) restores the separate
  v2 signing profile after funding and checks a confirmed spend. The old
  P2PKH wallet backup remains necessary for legacy change.
- Arbitrary Merkle and multisigner policies are unsupported. A future backup
  for those policies must preserve tree layout, leaf versions, scripts,
  participant keys, derivation paths, timelocks and any external proofs. A
  missing policy must stop recovery. An emergency key alone cannot reconstruct
  those conditions.
- Independent seed derivation in another language, hardware memory measurements,
  encrypted historical wallet imports and signer display verification remain
  open. This is a research format without a production wallet interface.
