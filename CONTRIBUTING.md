# Contributing to `dogecoin-pq`

Thank you for helping secure Dogecoin for the post-quantum era! This repository is open to everyone — cryptographers, Dogecoin Core contributors, wallet developers, protocol researchers, and reviewers.

## How to Contribute

1. **Fork** this repository and create a feature branch from `main` (e.g. `feat/fndsa-512`, `dip/hybrid-ecdsa-mldsa`, `fix/bech32m-edge-case`).
2. Keep pull requests focused and include unit tests + deterministic test vectors for any cryptographic or encoding change.
3. Run checks locally before opening a PR:
   ```bash
   go vet ./...
   go test -race -count=1 ./...
   ```
4. Open a **Pull Request** against `main` using the PR template. Maintainers will review and merge approved PRs.

## High-Priority Areas Seeking PRs

- **Algorithm Adapters**: `FN-DSA-512` (FIPS 206 / Falcon), Hybrid `secp256k1 + ML-DSA-44` composite signatures.
- **Dogecoin Core L1 Prototyping**: Regtest C++ patches for `OP_CHECKPQSIG`, segregated witness / extended tx v3, and block weight analysis.
- **UTXO Exposure Auditing**: Read-only tooling to estimate how much DOGE / DRC-20 sits on reused or exposed public keys.
- **Cross-Language Test Vectors**: Deterministic JSON test vectors for `P2PQH` Bech32m encoding and `DPQ1` Commit-Reveal hashes (Rust, TypeScript, Python, C++).
- **DIP Proposals**: Submit new `docs/DIP-PQ-XXXX-*.md` specifications for community debate.

## Security Policy

Please do **not** open public issues for exploitable vulnerabilities in live wallets or nodes. See [`SECURITY.md`](SECURITY.md).
