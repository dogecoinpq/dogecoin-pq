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

### 3.1 Multi-account snapshot v2

Use `Generate` for each new account or retain the original v1 artifacts.
Pass one `AccountSource` per account to `PackMulti(sources, expectedNetwork)`.
Supply the exact plan and the first unissued index on each branch, including
all reservations. Compare recovered public scripts with trusted records.
The input plan alone cannot tell two independently seeded wallets with
identical plans apart. Packing preserves all original seeds and replaces
the set of v1 artifacts with one encrypted backup and a fresh separate
32-byte key for recovery. Keep the old backups until restoration is verified.
Anyone holding an old backup and its key can still sign.

The five-byte header is ASCII `DPQB` followed by 02. Use the v1 AEAD
construction with this header as associated data. The plaintext concatenates
1 to 64 records in the supplied order. Each 63-byte record consists of
the 51-byte v1 plaintext followed by three big-endian uint32 issuance
cursors in receive, change, emergency order. Total size is 33 + 63 × N bytes.
The length reveals the number of accounts. Each record retains its own
4,096-slot limit. All records must match one explicitly selected network.
Each (profile, algorithm, account) tuple must be unique. Multiple wallets
with identical tuples require separate archives. No remapping is performed.

`RestoreMulti` authenticates the entire backup and checks every record
before returning any wallet. Select accounts with `Lookup` using the full
tuple. `States` returns a copy. A cursor at the branch limit means exhausted.
Cursors do not restrict historical signing or bound a rescan. Reconcile
**all** reserved scripts against a trusted chain view before reuse.
Close the set after use and clear any returned keys separately.

To checkpoint reservations, pass the complete updated state list to
`AdvanceMulti` in its original order. Plans stay fixed. Cursors can only
increase or stay unchanged, up to each count. Store and verify the new
snapshot and its fresh separate recovery key before handing out addresses.
Serialize writers and maintain a trusted record of the latest backup.
An older valid snapshot or a concurrent writer can otherwise restore stale
cursors. This API does not persist files or prevent external rollback.

The set covers the selected accounts and their issuance metadata. It does
not contain an old Core wallet, transaction history, external signer keys,
policy manifests, address book or labels. Keep separate backups for those.
There is no change to v1 decoding, address derivation or transaction encoding.

## 4. Separate public recovery manifest

The lower-level `hd.Master` API supports a second workflow for callers that
already hold a seed and require explicit descriptors. It uses a separate
`dogecoin-pq/hd-backup-manifest/v1` JSON file. The compact snapshot in
section 3 does not contain this file. Keep legacy backups, the new secret
material and any required policy metadata independently recoverable.

The manifest includes its version, network, discovery bounds, registered
algorithm/account/branch triples and an ordered output list. Each discovery
gap is in 1..10,000. A four-byte fingerprint is the prefix of SHA-256 over
32 bytes of HKDF-Expand using the master PRK and ASCII info
`dogecoin-pq:hd-fingerprint:v1`. It is a lookup hint. Verify recovered
commitments against a trusted record before use. A manifest is unauthenticated
and privacy-sensitive, even though its schema contains no private-key fields.
Do not publish real descriptors, labels, paths or co-signer keys.

- A `p2pqh` entry supplies a registered path, expected 36-byte script
  and optional address. Recovery checks the network and the complete script.
- A `policy_tree` entry supplies participants, ordered leaves, script bytes
  and a 32-byte expected root. Preserve local paths and external public keys.
  At most 64 participants and 64 leaves are accepted per tree. Leaf hashes
  commit to the fixed domain, a zero separator, algorithm byte, and public
  key and script each prefixed by its uint32 big-endian byte length.
  The leaf domain is `dogecoin-pq:policy-leaf:v1`. Branches hash the domain
  `dogecoin-pq:policy-branch:v1`, a zero separator and two sorted hashes.
  Both operations use SHA-256. Odd nodes are promoted unchanged.
  For the public SLH-DSA fixture in `vectors/hd_pq_v1.json` and script
  `010203`, the two length fields are `00000020` and `00000003`. The leaf
  digest is `0c8e4259512358c64704a608c3b8e255dc49db8b863baadbc35cacacdf0edbe1`. This checks serialization only.
- This tree is a local recovery fixture. Its root does not represent a
  DIP-PQ-0004 address. The verifier checks a selected signature and inclusion
  proof only. It does not execute scripts, enforce timelocks or implement
  threshold authorization. Retain every independent signer's own backup.
- The decoder limits JSON input to 1 MiB. Recovery checks the supplied
  expected output, without querying a node. Recovered private keys are
  excluded from the result's JSON encoding and still require caller cleanup.

## 5. Recovery boundaries and tests

- The [public fixtures](../vectors/hd_pq_v1.json) contain a synthetic seed,
  public commitments and addresses. Never use that seed for funds. Go
  verifies derivation and signing. An independent Python check decodes the
  Bech32m addresses. The Linux job also recomputes the four published HD
  paths with Python and OpenSSL 3.5+ and compares public commitments.
  The Hybrid fixture uses the first valid counter, zero. This check covers
  only the public corpus.
- `go test -race ./pkg/hd ./pkg/recovery` covers retirement, wrong networks,
  tampering, all four algorithms across three networks and a fresh process
  that restores a Hybrid account and signs an offline v3 input. A second
  fresh process recovers six v2 records and signs a five-input v3 fixture
  spanning all four local algorithms against the original public scripts.
- The [Core harness](../integration/regtest/README.md) restores the separate
  v2 signing profile after funding and checks a confirmed spend. The old
  P2PKH wallet backup remains necessary for legacy change.
- The fixed snapshot excludes arbitrary policies. The separate manifest
  test restores a three-leaf fixture and checks missing metadata, wrong
  seeds, changed scripts and altered proofs. No hardware device was used.
- Hardware memory measurements,
  encrypted historical wallet imports and signer display verification remain
  open. This is a research format without a production wallet interface.

### 5.1 Native Core Regtest recovery experiment

The [opt-in wallet RPCs](../integration/regtest/README.md#deterministic-recovery-and-dual-payments)
apply the profile 2 pre-derivation to an independent encrypted 32-byte
root in Core. The root covers account paths with at most 2,048 indices
on each of two branches. A separate test compares both public components
derived from a fresh synthetic root by the native header and the Go
reference. The Core record format is independent of the Go envelopes.
Recovery requires the full wallet backup containing the root, its wallet
passphrase, the relevant account and branch ranges, and a trusted chain
view. This experiment does not import old random slots into the HD tree.
