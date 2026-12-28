# dogecoin-pq

> Open-source Post-Quantum Cryptography (PQC) specifications, migration protocols, cross-language test vectors, and Go reference implementation for the **Dogecoin** ecosystem.
>
> 面向 **Dogecoin** 生态的开源抗量子密码（PQC）最优解架构规范、平滑迁移协议、跨语言测试向量与 Go 参考实现。欢迎全球开发者提交 DIP 提案与 PR。

[![CI](https://github.com/dogecoinpq/dogecoin-pq/actions/workflows/ci.yml/badge.svg)](https://github.com/dogecoinpq/dogecoin-pq/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

## Current research track

Start with the [upstream comparison and regtest acceptance criteria](docs/upstream-interop.md).
Treat the local L1 roadmap below as a candidate for comparison. Block capacity
figures are model estimates. The local P2PQH and DPQ1 formats are experimental. They do not enable mainnet
payments or enforce migration. The offline verifier checks the signature layer
of a pinned [Dogecoin draft](https://github.com/dogecoin/dips/pull/12) on public data.

```sh
go run ./cmd/dogepq verify-draft < pkg/checksigpq/testdata/ml44.json
```

## Why `dogecoin-pq`?

Cryptographically relevant quantum computers (CRQCs) threaten Dogecoin's elliptic-curve signatures (`secp256k1`) via **Shor's algorithm**, while hash-based primitives (Scrypt AuxPoW, SHA-256, BLAKE3) only face a quadratic speedup from **Grover's algorithm**.

Because Dogecoin Core (`1.14.x`) currently has **no SegWit, no Taproot, a `520`-byte script push limit (`MAX_SCRIPT_ELEMENT_SIZE`), and a `1 MB` legacy block size limit**, Dogecoin cannot blindly copy Bitcoin's SegWit soft-fork path — nor should it remain on non-consensus `OP_RETURN`-only experiments.

## Candidate Research Architecture (4 Pillars)

1. **Cryptographic Agility with Hybrid Transition Profile**:
   - `0x11` **`Hybrid secp256k1 + ML-DSA-44`** *(Candidate Transition Profile)* — classical compressed ECDSA (RFC 6979 low-S) **AND** NIST FIPS 204 `ML-DSA-44`; requires both checks to pass so security never falls below legacy ECDSA while adding quantum resistance.
   - `0x01` `ML-DSA-44` (FIPS 204), `0x02` `ML-DSA-65` (FIPS 204), `0x03` `SLH-DSA-SHA2-128s` (FIPS 205 hash-only vault), `0x04` reserved for `FN-DSA-512` (FIPS 206).
2. **Zero-Exposure Outputs (`P2PQH` + Reserved `P2PQMR`)**:
   - 256-bit SHA-256 Bech32m `P2PQH` (`dq1...` / `tdq1...` / `rdq1...`) providing 128-bit Grover-resistant commitments with zero raw pubkeys on-chain before spend (absorbing Bitcoin BIP-360's zero key-path principle).
3. **Structured Anti-Bloat Tx v3 PQ Witness Experiment (`DIP-PQ-0003`)**:
   - Segregated, **strictly typed** PQ authentication entries eliminate `txid` malleability and forbid arbitrary unexecuted bytes in witness slots. Modeled 8 MB PQ-weight capacity (~30+ TPS, ~250 ms single-core signature verify) is a **payload/CPU estimate only** — not a full-node relay, disk, or IBD benchmark (a weight discount does not reduce wire bytes).
4. **Offline Commit-Reveal Migration Prototype (`DIP-PQ-0002`)**:
   - Two-phase `DPQ1` commitment + reveal proof format designed to study anti-front-running migration during Dogecoin's ~60s block interval. **Current Go code is an offline proof verifier only**: it checks caller-supplied heights, commitment hashes, and destination PQC signatures, and does **not** inspect chain state, verify legacy spends, or enforce consensus rules.

### Technical Specifications (DIPs)
- [`docs/DIP-PQ-0001-architecture.md`](docs/DIP-PQ-0001-architecture.md) — Threat model, 2025–2026 community comparison, 4-pillar optimal architecture & Hybrid `0x11` binary encoding.
- [`docs/DIP-PQ-0002-commit-reveal-migration.md`](docs/DIP-PQ-0002-commit-reveal-migration.md) — Two-phase Commit-Reveal migration protocol to stop 60s mempool front-running.
- [`docs/DIP-PQ-0003-op-checkpqsig.md`](docs/DIP-PQ-0003-op-checkpqsig.md) — Byte-level `Tx v3`, anti-bloat structured PQ witness, `OP_CHECKPQSIG` / `OP_CHECKSIGPQVERIFY`, linear `PQSigHash`, and DoS bounds for Dogecoin Core regtest.

## What's Included

All cryptography uses real audited libraries ([`cloudflare/circl`](https://github.com/cloudflare/circl) & [`decred/dcrd/dcrec/secp256k1/v4`](https://github.com/decred/dcrd)) with zero mocks:

- **`pkg/pqc`** — Domain-separated `Hybrid secp256k1 + ML-DSA-44` (`0x11`), NIST FIPS 204 (`ML-DSA-44`, `ML-DSA-65`), and NIST FIPS 205 (`SLH-DSA-SHA2-128s`).
- **`pkg/checksigpq`** — Offline public-data verifier for pinned upstream `dogecoin/dips#12` fixtures (strictly isolated from local `pkg/pqc` algorithm IDs).
- **`pkg/address`** — Self-contained BIP-350 **Bech32m `P2PQH`** addresses (`dq1...` / `tdq1...` / `rdq1...`).
- **`pkg/migration`** — Two-phase **Commit-Reveal** proof generator/verifier with strict Dogecoin Base58Check + network-match validation and constant-time digest checks.
- **`pkg/bench`** — Live keygen/sign/verify benchmark comparing legacy `1 MB` vs. `DIP-PQ-0003` `8 MB` PQ-weight blocks.
- **`vectors/`** — Deterministic, language-neutral JSON test vectors (`p2pqh_v1.json`, `migration_v1.json`) for C++ (`Dogecoin Core` / `libdogecoin`), Rust, TypeScript, and Python implementers.
- **`cmd/dogepq`** — Runnable CLI (`keygen`, `decode-addr`, `migrate-commit`, `migrate-verify`, `verify-draft`, `bench`).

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

# Build a Phase-1 anti-mempool-hijack Commit-Reveal migration commitment
go run ./cmd/dogepq migrate-commit \
  -legacy DDogepartyxxxxxxxxxxxxxxxxxxw1dfzr \
  -dest dq1qqgjadkh7h6nvk963we33u93f8sv4y59alwr9v349vx0fgt7zqkxdusx4epk0 \
  -txid 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef \
  -vout 0
```

## Cross-Language Test Vectors

Implementers in C++, Rust, TypeScript, or Python can validate byte-for-byte compatibility against:
- [`vectors/p2pqh_v1.json`](vectors/p2pqh_v1.json) — Positive & negative Bech32m `P2PQH` vectors across `dq`/`tdq`/`rdq` and `0x01`/`0x02`/`0x03`/`0x11`.
- [`vectors/migration_v1.json`](vectors/migration_v1.json) — Deterministic `DPQ1` Commit-Reveal hashes, 36-byte `OP_RETURN` payloads, and invalid address/network/salt rejections.

## Contributing & Multi-Agent Collaboration

Please read [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`AGENTS.md`](AGENTS.md) before opening a PR. All PRs to `main` require passing CI (`go vet`, `go test -race -count=1 ./...`, `go build ./cmd/dogepq`) and maintainer review.

## Disclaimer

This repository contains **experimental cryptographic research and draft proposals**. Do **not** use these experimental keys or address formats to custody real mainnet funds until formally audited and adopted by consensus.
