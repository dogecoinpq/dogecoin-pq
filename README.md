# dogecoin-pq

> Open-source Post-Quantum Cryptography (PQC) specifications, migration protocols, and Go reference implementation for the **Dogecoin** ecosystem.
>
> 面向 **Dogecoin** 生态的开源抗量子密码（PQC）技术规范、平滑迁移协议与 Go 参考实现。欢迎全球开发者提交 DIP 提案与 PR。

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

Cryptographically relevant quantum computers (CRQCs) threaten Dogecoin's elliptic-curve signatures (`secp256k1`) via **Shor's algorithm**, while hash-based primitives (Scrypt PoW, SHA-256, BLAKE3) only face a quadratic speedup from **Grover's algorithm**.

Because Dogecoin Core (`1.14.x`) currently has **no SegWit, no Taproot, a `520`-byte script push limit (`MAX_SCRIPT_ELEMENT_SIZE`), and a `1 MB` legacy block size limit**, post-quantum upgrades on Dogecoin have distinct architectural constraints compared to Bitcoin.

This repository is an **open, neutral, community-driven R&D workspace** to design, benchmark, and prototype Dogecoin's post-quantum transition well before "Q-Day".

## Soft Fork vs. Hard Fork for Dogecoin (TL;DR)

| Layer / Phase | Fork Type | What It Solves | Why |
|---|---|---|---|
| **Phase 0 (Today)** | **Zero Fork** | Wallet zero-reuse hygiene, exposed-pubkey auditing, off-chain / L2 / protocol-layer PQC auth, Commit-Reveal migration tooling | Works immediately on today's Dogecoin mainnet without waiting for L1 consensus changes |
| **Phase 1 (Preparation)** | **Testnet / Regtest Prototype** | Reference `P2PQH` (`dq1...`) Bech32m addresses, NIST FIPS 204/205 benchmarks, script & witness sizing | Validates real verification CPU cost and block capacity trade-offs |
| **Phase 2 (L1 Native PQ)** | **Coordinated Hard Fork** *(Recommended for L1)* | Native `P2PQH` output type (`OP_CHECKPQSIG`), lifting the `520 B` stack-element limit, segregated witness / block capacity adjustment, and Commit-Reveal safe migration window | Every NIST PQC signature (`ML-DSA-44`: `2,420 B`, `FN-DSA-512`: `~666 B`, `SLH-DSA-128s`: `7,856 B`) exceeds Dogecoin's `520 B` script element limit and would cut `1 MB` block TPS by 10×–35× without a clean witness/block-size upgrade |

Read the full technical analysis in:
- [`docs/DIP-PQ-0001-architecture.md`](docs/DIP-PQ-0001-architecture.md) — Threat model, Soft Fork vs. Hard Fork trade-offs, and phased L1/L2 roadmap.
- [`docs/DIP-PQ-0002-commit-reveal-migration.md`](docs/DIP-PQ-0002-commit-reveal-migration.md) — Two-phase Commit-Reveal migration protocol to stop quantum mempool front-running during Dogecoin's ~60s block interval.

## What's Included in the Reference Implementation

All cryptography in this repo uses real audited NIST standards via [`cloudflare/circl`](https://github.com/cloudflare/circl) (zero mocks):

- **`pkg/pqc`** — Domain-separated **NIST FIPS 204 (`ML-DSA-44`, `ML-DSA-65`)** and **NIST FIPS 205 (`SLH-DSA-SHA2-128s`)** signing & verification.
- **`pkg/address`** — Self-contained BIP-350 **Bech32m `P2PQH`** addresses (`dq1...` mainnet / `tdq1...` testnet / `rdq1...` regtest) using 256-bit SHA-256 commitments (128-bit Grover-resistant security vs. legacy 160-bit `HASH160`).
- **`pkg/migration`** — Two-phase **Commit-Reveal** anti-front-running migration proof generator & verifier (`DPQ1` 36-byte `OP_RETURN` commitment + 6-block maturity + PQC destination ownership proof).
- **`pkg/bench`** — Live keygen/sign/verify benchmark and Dogecoin `1 MB / 60s` block throughput simulator.
- **`cmd/dogepq`** — Runnable CLI for key generation, migration commitments, and live benchmarks.

## Quick Start

Requires **Go 1.25+**:

```bash
git clone https://github.com/dogecoinpq/dogecoin-pq.git
cd dogecoin-pq

# Run full race-checked test suite
go test -race ./...

# Benchmark ML-DSA-44, ML-DSA-65, and SLH-DSA-SHA2-128s vs legacy secp256k1 on Dogecoin 1MB blocks
go run ./cmd/dogepq bench

# Generate a Post-Quantum Dogecoin P2PQH address (dq1...)
go run ./cmd/dogepq keygen -alg mldsa44 -net dq

# Build a Phase-1 anti-mempool-hijack Commit-Reveal migration commitment
go run ./cmd/dogepq migrate-commit \
  -legacy DDogepartyxxxxxxxxxxxxxxxxxxw1dfzr \
  -dest <your_dq1_address> \
  -txid 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef \
  -vout 0
```

## Contributing

**Everyone is welcome to contribute!** Open a PR for:
- New PQC algorithm adapters (e.g., NIST FIPS 206 `FN-DSA-512` / Falcon, hybrid `secp256k1 + ML-DSA-44`)
- Dogecoin Core C++ regtest prototypes & script opcode specs (`OP_CHECKPQSIG`)
- Legacy Dogecoin UTXO exposed-pubkey exposure scanners
- Wallet / hardware-wallet integration specs & test vectors

Please read [`CONTRIBUTING.md`](CONTRIBUTING.md) before opening a pull request. All PRs to `main` are reviewed and merged by maintainers.

## Disclaimer

This repository contains **experimental cryptographic research and draft proposals**. Do **not** use these experimental keys or address formats to custody real mainnet funds until formally audited and adopted by consensus.
