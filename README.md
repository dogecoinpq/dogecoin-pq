# dogecoin-pq

> Open-source Post-Quantum Cryptography (PQC) specifications, migration protocols, cross-language test vectors, and Go reference implementation for the **Dogecoin** ecosystem.
>
> 面向 **Dogecoin** 生态的开源抗量子密码（PQC）最优解架构规范、平滑迁移协议、跨语言测试向量与 Go 参考实现。欢迎全球开发者提交 DIP 提案与 PR。

[![CI](https://github.com/dogecoinpq/dogecoin-pq/actions/workflows/ci.yml/badge.svg)](https://github.com/dogecoinpq/dogecoin-pq/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

## Current research track

**Target: the existing Dogecoin L1.** Read the [fork decision, Bitcoin proposal
comparison and input verification experiment](docs/l1-upgrade-path.md). No
mainnet changes are active through this repository.

Start with the [upstream comparison and regtest acceptance criteria](docs/upstream-interop.md).
Treat the local L1 roadmap below as a candidate for comparison. Block capacity
figures are model estimates. The local P2PQH and DPQ1 formats are experimental. They do not enable mainnet
payments or enforce migration. The offline verifier checks the signature layer
of a pinned [Dogecoin draft](https://github.com/dogecoin/dips/pull/12) on public data.

```sh
go run ./cmd/dogepq verify-draft < pkg/checksigpq/testdata/ml44.json
```

The separate [P2MR Regtest verifier](integration/p2mr/README.md) reads
public wallet fixtures and checks native signatures against supplied
prevouts. The full comparison uses pinned external signature providers.
PSTB examples exercise encoding only.

## Why `dogecoin-pq`?

Cryptographically relevant quantum computers (CRQCs) threaten Dogecoin's elliptic-curve signatures (`secp256k1`) via **Shor's algorithm**, while hash-based primitives (Scrypt AuxPoW, SHA-256, BLAKE3) only face a quadratic speedup from **Grover's algorithm**.

The research baseline is Dogecoin Core v1.14.9. Mainnet SegWit is disabled. The 520-byte stack element limit and 1 MB base block limit constrain transaction design.

## Candidate Research Architecture (4 Pillars)

1. **Cryptographic Agility with Hybrid Transition Profile**:
   - `0x11` **`Hybrid secp256k1 + ML-DSA-44`** *(Candidate Transition Profile)* — classical compressed ECDSA (RFC 6979 low-S) **AND** NIST FIPS 204 `ML-DSA-44`; requires both checks to pass so security never falls below legacy ECDSA while adding quantum resistance.
   - `0x01` `ML-DSA-44` (FIPS 204), `0x02` `ML-DSA-65` (FIPS 204), `0x03` `SLH-DSA-SHA2-128s` (FIPS 205 hash-only vault), `0x04` reserved for `FN-DSA-512` (FIPS 206).
2. **Zero-Exposure Outputs (`P2PQH` + Reserved `P2PQMR`)**:
   - 256-bit SHA-256 Bech32m `P2PQH` (`dq1...` / `tdq1...` / `rdq1...`) providing 128-bit Grover-resistant commitments with zero raw pubkeys on-chain before spend (absorbing Bitcoin BIP-360's zero key-path principle).
3. **Structured Anti-Bloat Tx v3 PQ Witness Experiment (`DIP-PQ-0003`)**:
   - Explore typed authentication data and separately account for its weight. The model estimates capacity. Full-block validation time and propagation remain unmeasured.
4. **Offline Commit-Reveal Migration Prototype (`DIP-PQ-0002`)**:
   - Two-phase `DPQ1` commitment + reveal proof format designed to study anti-front-running migration during Dogecoin's ~60s block interval. **Current Go code is an offline proof verifier only**: it checks caller-supplied heights, commitment hashes, and destination PQC signatures, and does **not** inspect chain state, verify legacy spends, or enforce consensus rules.

### Technical Specifications (DIPs)
- [DIP-PQ-0001](docs/DIP-PQ-0001-architecture.md) — Local architecture candidates and Hybrid 0x11 binary encoding.
- [DIP-PQ-0002](docs/DIP-PQ-0002-commit-reveal-migration.md) — Offline migration proof and proposed chain requirements.
- [DIP-PQ-0003](docs/DIP-PQ-0003-op-checkpqsig.md) — Proposed Tx v3 laboratory format and resource model. The opcode names in this local draft do not imply compatibility with upstream PR 12.

## What's Included

Signature adapters use [CIRCL](https://github.com/cloudflare/circl) and [Decred secp256k1](https://github.com/decred/dcrd). The composition remains experimental.

- **`pkg/pqc`** — Domain-separated `Hybrid secp256k1 + ML-DSA-44` (`0x11`), NIST FIPS 204 (`ML-DSA-44`, `ML-DSA-65`), and NIST FIPS 205 (`SLH-DSA-SHA2-128s`).
- **`pkg/checksigpq`** — Offline signature and selected input-template verifier for pinned upstream `dogecoin/dips#12` fixtures (strictly isolated from local `pkg/pqc` algorithm IDs).
- **`pkg/address`** — Self-contained BIP-350 **Bech32m `P2PQH`** addresses (`dq1...` / `tdq1...` / `rdq1...`).
- **`pkg/migration`** — Two-phase **Commit-Reveal** proof generator/verifier with strict Dogecoin Base58Check + network-match validation and constant-time digest checks.
- **`pkg/hd` and `pkg/recovery`** — [Experimental derivation and encrypted account recovery](docs/DIP-PQ-0005-wallet-derivation-and-recovery.md) for synthetic funds.
- **`pkg/message`** — [Detached address-bound message proofs](docs/DIP-PQ-0007-message-proofs.md) and offline `sign-message` / `verify-message` commands. A proof reveals the full public key.
- **`pkg/bench`** — Live keygen/sign/verify benchmark comparing legacy `1 MB` vs. `DIP-PQ-0003` `8 MB` PQ-weight blocks.
- **`vectors/`** — Deterministic, language-neutral JSON test vectors (`p2pqh_v1.json`, `migration_v1.json`, `message_v1.json`) for C++ (`Dogecoin Core` / `libdogecoin`), Rust, TypeScript, and Python implementers.
- **`cmd/dogepq`** — Runnable CLI (`keygen`, `decode-addr`, `migrate-commit`, `migrate-verify`, `verify-draft`, `sign-message`, `verify-message`, `bench`).

## Quick Start

Requires **Go 1.25+**:

```bash
git clone https://github.com/dogecoinpq/dogecoin-pq.git
cd dogecoin-pq

# Run full race-checked test suite (including cross-language JSON vector checks)
go vet ./...
go test -race -count=1 ./...

# Benchmark Hybrid-0x11, ML-DSA-44/65, and SLH-DSA-128s on legacy 1MB vs. DIP-PQ-0003 8MB PQ-weight blocks
go run ./cmd/dogepq bench

# Generate a Hybrid secp256k1 + ML-DSA-44 P2PQH address (recommended default)
go run ./cmd/dogepq keygen -alg hybrid-mldsa44 -net dq

# Decode and inspect any P2PQH address
go run ./cmd/dogepq decode-addr -addr dq1qqgjadkh7h6nvk963we33u93f8sv4y59alwr9v349vx0fgt7zqkxdusx4epk0

# Build an offline migration commitment with example data
go run ./cmd/dogepq migrate-commit \
  -legacy DDogepartyxxxxxxxxxxxxxxxxxxw1dfzr \
  -dest dq1qqgjadkh7h6nvk963we33u93f8sv4y59alwr9v349vx0fgt7zqkxdusx4epk0 \
  -txid 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef \
  -vout 0
```

## Run the paired device simulator

Run `go run ./cmd/device-sim approve` to inspect a synthetic Regtest payment,
verified change and fee. Use `decline` or `wrong-pin` to exercise refusal
and failed pairing. The [authenticated simulator](docs/DIP-PQ-0006-psbt-pq-envelope.md#paired-regtest-simulator-experimental)
uses an in-memory link and accepts no real wallet data. On macOS or Linux,
run `go run ./cmd/device-sim process revoke` to exercise a separate signer
process, on-disk host revocation and a blocked reconnect.

## Review a wallet upgrade on Regtest

The [wallet migration wizard](integration/regtest/dip360-upgrade.md#wallet-wide-review)
shows which confirmed P2PKH outputs can move, the fee estimate and each
new DIP-360 destination. One approval can cover multiple transactions.
Use disposable Regtest wallets only. Keep the old backup for late deposits.

For larger wallets, the [local graphical wizard](integration/regtest/dip360-upgrade.md#graphical-review-and-reconciliation)
paginates the review, shows progress and checks candidate outputs on the
active Regtest node. It requires a trusted wallet host and private pipes.

## View migration progress offline

Open [the standalone viewer](tools/migration-view.html) locally in a
modern browser. It starts with labeled synthetic Regtest data. Select
only the **redacted JSON output** of `dogepq reconcile-regtest` or a
nonempty `dogepq journal-regtest` report. Never select wallet data,
checkpoints, signing material or raw journal files. The viewer accepts
up to 1 MiB and 4096 batches. It counts a lost confirmation as a review
item even if the transaction has returned to the mempool.

Choose **Recovery guide** for a batch-level checklist. It starts with
lost confirmations when present. Independently check the report source,
both backups and the current Core observation. An inspection-only report,
missing evidence or a changed observation requires a fresh review.
The guide cannot restore files, compare private records or sign a spend.
It does not request any addresses, passwords, keys or transaction IDs.

The page uses no network resources or persistent storage. It cannot
authenticate a report, establish freshness or authorize any action.
Recheck independent records and current node observations before
acting. Run `node --test tools/check_migration_view.mjs` for parser tests.

## Cross-Language Test Vectors

Implementers in C++, Rust, TypeScript, or Python can validate byte-for-byte compatibility against:
- [Hybrid verification vector](vectors/hybrid_v1.json) — Public synthetic regtest example for local 0x11, including the ECDSA digest.
- [`vectors/p2pqh_v1.json`](vectors/p2pqh_v1.json) — Positive & negative Bech32m `P2PQH` vectors across `dq`/`tdq`/`rdq` and `0x01`/`0x02`/`0x03`/`0x11`.
- [`vectors/hd_pq_v1.json`](vectors/hd_pq_v1.json) — Synthetic recovery paths, public commitments and addresses for independent checks.
- [`vectors/message_v1.json`](vectors/message_v1.json) — Synthetic ML-DSA-44 proof and byte-exact message transcript checked by Go, Python and OpenSSL.
- [`vectors/migration_v1.json`](vectors/migration_v1.json) — Deterministic `DPQ1` Commit-Reveal hashes, 36-byte `OP_RETURN` payloads, and invalid address/network/salt rejections.
- [DIP-360 transaction](vectors/dip360_interop.json) — Two signed synthetic inputs, prevouts, wire IDs, accounting and [Core / DogeGo checks](integration/dip360/README.md).

## Contributing

Please read [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`AGENTS.md`](AGENTS.md) before opening a PR. All PRs to `main` require passing CI (`go vet`, `go test -race -count=1 ./...`, `go build ./cmd/dogepq`) and maintainer review.

## Disclaimer

This repository contains **experimental cryptographic research and draft proposals**. Do **not** use these experimental keys or address formats to custody real mainnet funds until formally audited and adopted by consensus.

### Read-only exposure report

Use a public snapshot or a trusted local Core node. The RPC client accepts a
numeric loopback address only, without URL credentials, paths or query strings.
Set `DOGECOIN_RPC_USER` and `DOGECOIN_RPC_PASS` in the environment of the audit
process if authentication is required. Do not put credentials in command lines.
Only `getblockcount`, `getblockhash` and `getblock` are requested.

```sh
dogepq audit-exposure -snapshot pkg/audit/testdata/synthetic_regtest_snapshot.json
dogepq audit-exposure -rpc-url http://127.0.0.1:18443 -net regtest -end-height 10
```

The network name is a report label. Scans use memory proportional to the UTXO
set and observed public key hashes. Use a stable chain tip and repeat the scan
after a reorganization. Partial ranges omit earlier outputs and disclosures.
The report is a script-pattern estimate, not a wallet balance or a safety guarantee.
