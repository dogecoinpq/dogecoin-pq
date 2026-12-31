# Architecture Decision Record: Dogecoin L1 Post-Quantum Baseline & Activation Gates

- **Status**: Living Research Record (Experimental — No Mainnet Activation)
- **Target**: Existing Dogecoin Layer 1 chain (`Dogecoin Core v1.14.9` baseline, Scrypt AuxPoW, 60-second target block interval)
- **Related Documents**:
  - [L1 research & Bitcoin comparison](l1-upgrade-path.md)
  - [Upstream interoperability & verification boundary](upstream-interop.md)
  - [Dual-signature Regtest experiment](regtest-dual-spend.md)
  - [DIP-360 transaction & Core/DogeGo interoperability](../integration/dip360/README.md)
  - [DIP-360 wallet lifecycle](../integration/regtest/dip360-lifecycle.md) · [DIP-360 migration](../integration/regtest/dip360-migration.md) · [DIP-360 wallet upgrade](../integration/regtest/dip360-upgrade.md)
  - [Legacy wallet migration & recovery](legacy-wallet-migration.md)
  - [DIP-PQ-0001](DIP-PQ-0001-architecture.md) · [DIP-PQ-0002](DIP-PQ-0002-commit-reveal-migration.md) · [DIP-PQ-0003](DIP-PQ-0003-op-checkpqsig.md) · [DIP-PQ-0005](DIP-PQ-0005-wallet-derivation-and-recovery.md) · [DIP-PQ-0006](DIP-PQ-0006-psbt-pq-envelope.md) · [DIP-PQ-0007](DIP-PQ-0007-message-proofs.md)

---

## 1. Architectural Context & Decision Summary

Dogecoin Core `v1.14.9` runs on the existing L1 chain with Scrypt AuxPoW, disabled mainnet SegWit, a `520`-byte per-push script element limit (`MAX_SCRIPT_ELEMENT_SIZE`), a `1,650`-byte standard `scriptSig` relay cap, and a `1,000,000`-byte base block limit.

This repository pursues **evidence-driven Layer 1 compatibility** on the existing Dogecoin chain (no new chain, no token swap, no bridge) along three strictly isolated research tracks:

1. **Track A — Upstream Opcode Interoperability (`dogecoin/dips#12`)**:
   - Legacy-serialized transactions with 520-byte chunked pushes and `OP_CHECKSIGPQ` / `OP_CHECKSIGPQVERIFY` over a NOP-upgrade soft-fork candidate.
   - Strictly isolated in `pkg/checksigpq` with zero ID/HRP cross-translation against local research formats.
2. **Track B — Native SegWit-Style Witness Experiment (`DIP-360` / discussion `#4139`)**:
   - Native `OP_2` / `OP_3` 32-byte witness programs (`rdpq1...`) with `DogecoinPQSighash` tagged digests, multi-dimensional block limits (`-pqdip360limits=1`: 6 txs, 8 inputs, 34,000 stack bytes, 28 units), encrypted HD wallet custody, sealed migration archives, and live cross-implementation Regtest interop between Core `1.14.9` C++ (`pqdip360.h`) and pinned `DogeGo` (`b254eba`).
   - Strictly isolated in `pkg/dip360` and `integration/dip360` with zero registry translation into local `pkg/pqc` IDs.
3. **Track C — Local Structured-Witness Capacity & Wallet Stack (`DIP-PQ-0001..0007`)**:
   - Cryptographic agility (`0x01` ML-DSA-44, `0x02` ML-DSA-65, `0x03` SLH-DSA-SHA2-128s, `0x11` Hybrid `secp256k1` low-S + ML-DSA-44), zero-exposure `P2PQH` commitments, strictly typed anti-bloat `Tx v3` witness (`flag = 0x02`, `dpqw` coinbase commitment, linear `PQSigHash`), deterministic HD derivation + encrypted multi-account snapshots, air-gapped `PSBT-PQ v1` signing + framed `DPQF` v1 transport, and detached `DIP-PQ-0007` message proofs.

**Working Decision**: Do **not** declare a mainnet fork type, weight discount, activation bit, or legacy sunset schedule until these tracks have been compared under identical Dogecoin Core Regtest P2P, AuxPoW, reorg, disk, and verification workloads and reviewed by independent maintainers and ecosystem stakeholders.

---

## 2. Verified Engineering Evidence Landed in `main`

Every item below is backed by reproducible automated checks in this repository:

| Area | What is Verified in `main` | Reproducible Check |
|---|---|---|
| **PQ Cryptography & Hybrid `0x11`** | Real NIST FIPS 204 (`ML-DSA-44/65`), FIPS 205 (`SLH-DSA-SHA2-128s`), and RFC 6979 canonical low-S `secp256k1` + `ML-DSA-44` logical-AND verification; domain-separated prehashes; strict length checks. | `go test -race -count=1 ./pkg/pqc ./pkg/address` |
| **Upstream `dips#12` Isolation** | Independent Go verifier matches all **39/39** supported `ML-DSA-44`, `ML-DSA-87`, and `SLH-DSA-SHA2-128s` rows (17 accept / 22 reject across `ALL`/`NONE`/`SINGLE` ± `ANYONECANPAY`) in the SHA-256-pinned `spends.json` corpus. | `go test -count=1 ./pkg/checksigpq` (offline) and `DOGEPQ_SPENDS_JSON=...` |
| **Stock Core `1.14.9` Regtest Audit & Tx v3 Boundary** | Read-only exposure auditor (`pkg/audit`) matches live Core UTXO totals across tip reorgs; stock Core accepts stripped `Tx v3` identity boundaries while rejecting unrecognized extended witness bytes. | `DOGEPQ_CORE_REGTEST=1 go test -count=1 ./integration/regtest` |
| **C++ Core `1.14.9` Overlay (`pqregtest` + `pqdual`)** | Live `dogecoind` + OpenSSL 3.5+ C++ verification of local ML-DSA-44 outputs (`pqregtest.h`) and 3-node loopback P2P relay/AuxPoW mining/reorg/rejection of opt-in dual-signature `v2` spends (`pqdual.h`), including `-acceptnonstdtxn=0` (`scriptsig-size`) policy vs consensus separation and invalid-context block rejection (`bad-pq-signature`). | `DOGEPQ_CORE_PQ_INTEROP=1 go test -count=1 -run 'Test(CoreMLDSA44Interop|Dual|Restored|Historical)' ./integration/regtest` |
| **Historical Wallet Backup & Restore (`1.14.6 → 1.14.9`)** | Checksum-pinned historical Core `1.14.6` encrypted `wallet.dat` restores cleanly on stock Core `1.14.9`, enforces lock/passphrase semantics (`-13` / `-14`), preserves `signmessage`/`verifymessage`, and completes opt-in migration with rollback parity. | `TestRestoredLegacyMigration`, `TestHistoricalEncryptedMigration` |
| **Wallet Derivation, Recovery & C++ OpenSSL Parity** | `DIP-PQ-0005` HKDF-SHA256 derivation (`pkg/hd`), single & multi-account AES-256-GCM encrypted snapshots (`DPQB\x01`/`DPQB\x02`, `pkg/recovery`), fresh-process restore, and independent Python + C++ OpenSSL 3.5+ byte-for-byte keygen verification (`tools/hd_fixture.cpp`). | `python3 tools/check_p2pqh_vectors.py --openssl-oracle` |
| **Air-Gapped `PSBT-PQ v1` & Device Boundary** | `DIP-PQ-0006` offline envelope (`pkg/psbtpq`), conservative pre-verification fee accounting, 4-mode `SIGHASH` fee-scope warnings, constrained hardware-signer adapter (`SignOnDevice`: 48 KiB wire cap, `<= 8` inputs / `<= 16` outputs, device-local trusted UTXOs, detached `DeviceReview`), framed `DPQF` v1 64-byte transport (`tools/check_device_link.py` raw/paired PTY), and TLS 1.3 (`X25519MLKEM768`) + ML-DSA-44 exporter-authenticated pairing, revocation, loss reporting, and rotation (`cmd/device-sim`). | `go test -race -count=1 ./pkg/psbtpq ./cmd/device-sim` & `python3 tools/check_device_link.py` |
| **Detached Message Proofs (`DIP-PQ-0007`)** | Address-bound detached PQ message signing/verification (`pkg/message`, `dogepq sign-message` / `verify-message`) cross-checked by Go, Python, and OpenSSL 3.5+. | `go test -race -count=1 ./pkg/message ./cmd/dogepq` |
| **Native `Tx v3` Serialization & Block Budgets** | Strictly typed `flag = 0x02` witness, non-malleable `TxID` vs `WTxID`, linear `PQSigHash`, odd-leaf `dpqw` coinbase witness Merkle root, mixed legacy+P2PQH input handling, and exact block-consensus vs standard-relay cap separation (`pkg/txv3`). | `go test -race -count=1 ./pkg/txv3` |
| **DIP-360 Core C++ Overlay & Encrypted HD Custody** | Native `OP_2`/`OP_3` witness verification in Core `1.14.9` (`pqdip360.h`, `dip360.patch`), peer-profile isolation, multi-dimensional block limits (`-pqdip360limits=1`), multi-account encrypted HD wallets, sealed compressed migration archives (`pkg/migration/dip360_archive.go`), detached suffix rollback, single-approval legacy-to-DIP-360 sweeps (`upgrade-regtest`, multi-batch `upgrade-wallet-regtest` with isolated `/dev/tty` wizard, and loopback-only capability-URL browser wizard `upgrade-wallet-pages-regtest` covering up to 16 pages / 128 batches / 1,024 inputs), independent Active/Restored ML-DSA-44 challenge proofs (`provedip360upgrade`), exclusive `flock` + AES-256-GCM role/plan-bound state (`wallet-attempt.dpq`/`wallet-watch.dpq`), offline inspection (`inspect-wallet-regtest`), read-only active-node output reconciliation (`reconcile-wallet-regtest`), persistent locked-wallet monitoring (`watch-wallet-regtest`), strict duplicate-key JSON validation (`internal/strictjson`), and 1-hour 3-wallet deep-fork soak workflow (`.github/workflows/dip360-soak.yml`). | `go test -race -count=1 ./pkg/dip360 ./pkg/migration ./internal/strictjson ./cmd/dogepq` and `TestDIP360Upgrade`, `TestDIP360WalletSweep`, `TestDIP360WalletPages`, `run-linux.sh` |
| **Cross-Implementation Core vs `DogeGo` (`b254eba`) Interop** | Byte-exact signed vector parity (`vectors/dip360_interop.json`: `11,085 B`, `11,421 WU`, `2,856 vB`, `8 units`), live loopback P2P `InvTypeWitnessTx` relay & AuxPoW coinbase witness commitment verification, 128-block & 1,024-block reorgs across halving/tail emission, 100,000-block 50-page parallel sync with live peer hot-replacement, 2,048-bucket authenticated on-demand disk UTXO ranges (`Resident == 0`) with background snapshot audit, 16,384 vs 16,385-block dual-slot streaming reorg & receipt-gated `DIP360_REPAIR_COINS=1` / missing-floor `DIP360_RESTORE_FLOOR=1` recovery, compact sorted UTXO shards + two-phase stream indexing with 256-partition parent writer, in-process staged continuation & durable `advance` extensions, 4,096-outpoint authenticated candidate UTXO spilling with untrusted `R`-checksummed resumable download windows, bounded low-memory (`288 MiB`, `GOGC=40`) peer policy, dense 16,384 vs 16,385-block burst reorg (`TestDIP360DogeGoBurstReorg`), and 16,384-block mixed ML-DSA-44/87 payment parity (`TestDIP360DogeGoMixed`, opt-in `DIP360_SOAK=3`). | `bash integration/dip360/dogego/check.sh <dogego> --relay` |

---

## 3. Fork-Requirement & Compatibility Classification

| Mechanism | Old-Node Compatibility (`Core 1.14.9`) | Fork Classification | Status in `dogecoin-pq` |
|---|---|---|---|
| Exposure audit (`pkg/audit`), HD derivation (`pkg/hd`), encrypted snapshots (`pkg/recovery`), `PSBT-PQ` (`pkg/psbtpq`), detached message proofs (`pkg/message`), offline `DPQ1` proofs (`pkg/migration`) | Unchanged — no new consensus rule | **No fork** | Implemented & verified in `main` |
| Legacy-framed opt-in spend rule with `<= 520 B` pushes (`dips#12` NOP-upgrade opcode or `pqdual` template) | Upgraded nodes tighten validity; old nodes see valid legacy blocks (standard relay policy still rejects `> 1,650 B` `scriptSig` unless updated) | **Soft-fork candidate** (requires activation & relay policy coordination) | `dips#12` input verifier + `pqdual` Regtest overlay in `main` |
| Native `DIP-360` witness outputs (`OP_2`/`OP_3` 32-byte programs, BIP-141 witness commitment) | Requires proving old-node stripped-block compatibility, mainnet SegWit activation posture, P2P negotiation, and weight limits across independent implementations | **Experimental Regtest track** (separate activation & soft/hard-fork review required before any public network) | Go verifier, Core `1.14.9` C++ overlay & pinned `DogeGo` Regtest relay/reorg/100k-block interop in `main` |
| Structured `Tx v3` PQ witness (`DIP-PQ-0003`, `flag = 0x02`, `dpqw` coinbase commitment, `8M WU` candidate budget) | Requires proving exact old-node stripped-block view, P2P negotiation, AuxPoW compatibility, and weight accounting inside Core | **Unclassified until Core proof** (witness-style soft fork only if old-node view stays valid; hard fork if base-size or legacy rules relax) | Go reference, JSON vectors & boundary tests in `main`; C++ Core transport/consensus not yet built |
| Raising `MAX_BLOCK_BASE_SIZE` (`> 1 MB`) or `MAX_SCRIPT_ELEMENT_SIZE` (`> 520 B`) in existing legacy script execution | Old `1.14.9` nodes reject such blocks | **Hard fork** | Explicitly out of scope for initial rollout |
| Restricting or sunsetting legacy ECDSA UTXOs | Alters spendability of existing balances | **Consensus & governance decision** | Explicitly deferred — zero automatic deadline or sunset |

---

## 4. Remaining Engineering Gates Before Any Public Network Proposal

Before any testnet or mainnet activation proposal can be recommended, all six gates below must be closed with reproducible public evidence:

1. **Full Upstream Reference Branch Parity**:
   - Cross-verify full serialized transactions, script interpreter error categories, bare & P2SH templates, and multi-input cases directly against a pinned `dogecoin/dips#12` Core reference commit (extending beyond the offline 39-case `spends.json` input-0 check).
2. **Comparative P2P, Saturated-Block & Resource Telemetry**:
   - Measure identical 0% / 10% / 50% / 100% PQ workloads and saturated-block spillover on loopback and multi-host Core Regtest networks across commodity x86-64 and ARM64 hardware: wire bytes, `size_on_disk` growth, UTXO set growth, `AcceptToMemoryPool` throughput, AuxPoW block assembly, 2-hop relay p95/p99, and deep reorg recovery.
3. **Independent C++ `Tx v3` & Full-Algorithm Interop**:
   - Verify multi-input `PQSigHash` across all four sighash modes (`0x01`, `0x03`, `0x81`, `0x83`) and all four local PQ profiles (`0x01`, `0x02`, `0x03`, `0x11`) in independent C++17 / OpenSSL 3.5+ code and in the Core Regtest overlay.
4. **AuxPoW Signalling, Activation & Old-Node Boundary Tests**:
   - Validate version-bits / AuxPoW signalling compatibility (`dogecoin/dips#13`), pre-activation refusal of premature wallet spends, post-activation enforcement, restart persistence, and mixed old/upgraded peer topologies.
5. **Physical Hardware-Signer & Constrained-Memory Measurements**:
   - Measure actual RAM/stack usage, signing latency, and transport chunking for `ML-DSA-44`, `SLH-DSA-SHA2-128s`, and `Hybrid 0x11` under the `DIP-PQ-0006` `SignOnDevice` envelope on physical embedded / hardware-wallet targets.
6. **Wallet Recovery & Legacy Migration Consensus**:
   - Complete multi-implementation interoperability for backups (`DIP-PQ-0005`), air-gapped signing (`DIP-PQ-0006`), and independent stakeholder review before proposing any on-chain legacy claim or transition rule.
