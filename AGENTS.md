# AGENTS.md — Maintainer & Multi-Agent Engineering Guide (`dogecoin-pq`)

This repository is the open-source Post-Quantum Cryptography (PQC) specification, migration protocol, and Go reference implementation for the **Dogecoin** ecosystem (`github.com/dogecoinpq/dogecoin-pq`).

This file defines the architectural invariants, collaboration workflow (Human Maintainers, Antigravity Chief Architect, and Codex Contributors), and PR review/merge gates.

---

## 1. Architecture & Single Source of Truth

All code MUST stay strictly synchronized with the DIP specifications:
- `docs/DIP-PQ-0001-architecture.md` — Threat model, optimal four-pillar architecture, algorithm matrix, Hybrid `0x11` binary encoding.
- `docs/DIP-PQ-0002-commit-reveal-migration.md` — Anti-mempool-hijack Commit-Reveal (`DPQ1`) migration protocol.
- `docs/DIP-PQ-0003-op-checkpqsig.md` — Byte-level L1 `Tx v3`, structured anti-bloat PQ Witness, `OP_CHECKPQSIG`, `PQSigHash`, and DoS bounds.

### Frozen Protocol Constants (NEVER mutate without a new version bump)
- `AlgMLDSA44 = 0x01` (FIPS 204 ML-DSA-44)
- `AlgMLDSA65 = 0x02` (FIPS 204 ML-DSA-65)
- `AlgSLHDSASHA2128s = 0x03` (FIPS 205 SLH-DSA-SHA2-128s)
- `AlgFNDSA512 = 0x04` (Reserved for FIPS 206)
- `AlgHybridSecp256k1MLDSA44 = 0x11` (Composite `secp256k1` compressed ECDSA + `ML-DSA-44`)
- Bech32m HRPs: `dq` (mainnet), `tdq` (testnet), `rdq` (regtest)
- Domain separation prefixes:
  - `dogecoin-pq:v1` (default signing context)
  - `dogecoin-pq:hybrid-ecdsa:v1` (hybrid ECDSA prehash domain)
  - `dogecoin-pq:p2pqh:v1` (P2PQH 256-bit pubkey commitment)
  - `dogecoin-pq:migrate-commit:v1` / `dogecoin-pq:migrate-reveal:v1` (DIP-PQ-0002)

---

## 2. Cryptographic & Security Red Lines

1. **Zero Mocks**: Use audited, real cryptographic implementations only (`cloudflare/circl`, `decred/dcrd/dcrec/secp256k1/v4`).
2. **Strict Domain Separation**: Every signature and hash commitment MUST include an explicit ASCII domain tag + `0x00` separator.
3. **Strict Length & Canonical Validation**:
   - Reject keys or signatures whose byte length does not match `SpecOf(alg)` before or during verification.
   - All `secp256k1` ECDSA signatures MUST be RFC 6979 deterministic and canonical **low-S** (`s <= N/2`); verification MUST reject high-S malleable signatures.
   - Hybrid `0x11` verification MUST require **both** `secp256k1` and `ML-DSA-44` to succeed (logical AND, never OR).
4. **Constant-Time / Case-Insensitive Hash Checks**: Decode hex digests to fixed `[32]byte` arrays and compare via `crypto/subtle.ConstantTimeCompare` rather than raw case-sensitive string inequality.
5. **Read-Only Safety for Auditing Tools**: Exposure auditors (`pkg/audit`) MUST be strictly read-only and NEVER accept, store, or touch private keys.

### Upstream Isolation Boundary
- `pkg/checksigpq` verifies pinned upstream `dogecoin/dips#12` fixtures (`0x02` SLH-DSA-128s, `0x03` ML-DSA-44, `0x05` ML-DSA-87, `dogecoin-checksigpq-v1`).
- NEVER cross-translate or conflate `pkg/checksigpq` upstream draft IDs/commitments with local `pkg/pqc` / `pkg/address` registries (see `docs/upstream-interop.md`).

---

## 3. Collaboration Workflow (Antigravity Architect ↔ Codex PR Reviewer)

### Role Split
- **Antigravity (Chief Architect & Core R&D)**: Designs architecture, drafts DIP specs, implements core packages/vectors, opens focused PRs, resolves merge conflicts, and keeps CI green.
- **Codex (Dedicated PR Reviewer & Interop Contributor)**: **All PR reviews are delegated to Codex.** Do NOT self-merge open feature PRs before Codex review completes.

### Branching & PR Conventions
- Create focused feature branches from `main`: `feat/<topic>`, `fix/<topic>`, `dip/<num>-<topic>`, `test/<topic>`.
- One PR = one cohesive scope (reference the GitHub Issue number, e.g. `Closes #1`).
- Never force-push `main`; never commit secrets, private keys, or mainnet wallet dumps.

### Mandatory Local Verification Before Opening / Updating Any PR
```bash
go version          # Must match go.mod (Go 1.25+)
go vet ./...
go test -race -count=1 -v ./...
go build ./cmd/dogepq
```

### PR Review & Merge Checklist (Enforced by Codex Reviewer)
1. **Spec Alignment**: Does wire/binary encoding match `docs/DIP-PQ-000*.md` and `docs/upstream-interop.md` byte-for-byte?
2. **Negative Tests**: Are tampered messages, tampered signatures (including single-component tamper for Hybrid), wrong domain contexts, wrong lengths, high-S ECDSA, immature commits, and corrupted Bech32m checksums explicitly tested?
3. **Cross-Language Vectors**: If address encoding, commitment hashing, or signature layout changes, are `vectors/*.json` updated and passing?
4. **Zero Regressions & Clean Diff**: No unintended dependency bloat, no flaky timing tests, CI green on GitHub Actions.

---

## 4. Active Roadmap & Issue Ownership

| Issue / Track | Scope | Status |
|---|---|---|
| **#1** | Hybrid `secp256k1 + ML-DSA-44` (`AlgID 0x11`) | Done |
| **#2** | Cross-language deterministic JSON test vectors (`vectors/`) | Done |
| **#3** | Read-only Dogecoin mainnet UTXO exposure auditor (`pkg/audit` + `dogepq audit-exposure`) | Open (ideal for Codex parallel PR) |
| **#4** | `docs/DIP-PQ-0003-op-checkpqsig.md` byte-level consensus spec | Done |
| **Next** | `pkg/txv3` Go reference implementation of `DIP-PQ-0003` (`Tx v3`, structured PQ witness, `txid`/`wtxid`, `PQSigHash`, weight/SigOps validator) | In Progress |
