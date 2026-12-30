# DIP-PQ-0002: Anti-Quantum Commit-Reveal Migration Protocol

- **Status**: Draft / Reference Implementation in `pkg/migration`
- **Problem**: Protecting unspent legacy `P2PKH` (`D...`) UTXOs from mempool front-running during Dogecoin's ~60-second block interval.

---

> **Implementation boundary.** DPQ1 records an offline migration intent. The Go
> verifier takes heights and a commitment from its caller. It checks the height
> difference, intent and destination signature. It does not read the chain,
> prove ownership of a legacy input, enforce transaction outputs, or change
> Dogecoin consensus. The following chain rules are hypothetical. See the
> [upstream comparison](upstream-interop.md) before evaluating migration.

### Legacy address compatibility

Check the intended chain independently before constructing an intent. The
reference validator checks Base58Check against the destination HRP using
[Core 1.14.9 chain parameters](https://github.com/dogecoin/dogecoin/blob/v1.14.9/src/chainparams.cpp).

| Destination | Legacy P2PKH version | Legacy P2SH version |
|---|---|---|
| `dq` | 0x1e | 0x16 |
| `tdq` | 0x71 | 0xc4 |
| `rdq` | 0x6f | 0xc4 |

Earlier prototype versions also allowed 0x71 with `rdq`. Stock Regtest
rejects it. Recreate any such experimental intents on the correct network.
Testnet and Regtest share the P2SH version. Check the actual outpoint and
script on the selected chain. Address validation alone proves neither
ownership nor redeemability. Stock Core cannot pay a draft P2PQH address.

## 1. The Mempool Front-Running Problem

Suppose a user holds DOGE in a **never-spent** `P2PKH` address `D...`. Its `secp256k1` public key is hidden behind `HASH160(pubkey)`, so it is safe from offline Shor attacks while dormant.

However, the moment the user broadcasts a standard transaction to move funds to a new post-quantum `dq1...` address:
1. The raw `secp256k1` public key appears in the **public mempool**;
2. Dogecoin averages **~60 seconds per block**;
3. A fast quantum attacker watching the mempool could recover the private key in seconds and broadcast a competing higher-fee transaction stealing the UTXO before the user's migration confirms.

## 2. Two-Phase Commit-Reveal Solution

Inspired by hash-committed transition schemes, migration is split into two distinct on-chain steps separated by at least `MinCommitConfirmations = 6` blocks (~6 minutes):

### Phase 1: Blind Commitment (No Legacy Pubkey Revealed)
The user generates a 32-byte random `salt` and computes:

```text
commit_hash = SHA256(
    "dogecoin-pq:migrate-commit:v1" || 0x00 ||
    len(legacy_addr) || legacy_addr ||
    len(dest_pq_addr) || dest_pq_addr ||
    utxo_txid(32B) || utxo_vout(uint32 LE) ||
    salt(32B)
)
```

Both string lengths are unsigned 32-bit little-endian byte counts. The address
strings are used verbatim. The txid is decoded from hex in display order with
no reversal. The signed commit height uses eight little-endian bytes.

The user publishes the 36-byte `OP_RETURN` payload `"DPQ1" || commit_hash` using an independent fee input that does not reveal the protected public key. In this model:
- The legacy `secp256k1` public key is **still completely hidden**;
- The payload records a commitment. Publishing it does not authenticate the legacy owner or reserve the UTXO.

### Phase 2: Mature Reveal & PQ-Bound Spend (After `>= 6` Confirmations)
Once the Phase 1 commitment is confirmed at `commit_height` and chain tip reaches `commit_height + 6`:
1. The user reveals `(legacy_addr, dest_pq_addr, utxo, salt)` alongside:
   - Destination PQC public key `dest_pubkey` (matching `dest_pq_addr`);
   - Destination PQC signature over `commit_hash || commit_height` using context `"dogecoin-pq:migrate-reveal:v1"`;
   - Legacy `secp256k1` proof spending the UTXO exclusively to `dest_pq_addr`.
2. Consensus / protocol verifiers reject any spend of that UTXO that lacks a **prior mature commitment** (`>= 6` blocks old).
3. The intended protection depends on an agreed chain rule for claim eligibility,
   authorization, conflicting commitments, fee bounds and reorganizations. These
   conditions remain open. A six-block height difference alone proves none of them.

## 3. Reference Code

See [`pkg/migration/commit_reveal.go`](../pkg/migration/commit_reveal.go) and [`pkg/migration/commit_reveal_test.go`](../pkg/migration/commit_reveal_test.go).
