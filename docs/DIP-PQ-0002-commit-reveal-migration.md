# DIP-PQ-0002: Anti-Quantum Commit-Reveal Migration Protocol

- **Status**: Draft / Reference Implementation in `pkg/migration`
- **Problem**: Protecting unspent legacy `P2PKH` (`D...`) UTXOs from mempool front-running during Dogecoin's ~60-second block interval.

---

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

The user publishes the 36-byte `OP_RETURN` payload `"DPQ1" || commit_hash` from **any** fee-paying UTXO (not necessarily the protected UTXO itself). At this point:
- The legacy `secp256k1` public key is **still completely hidden**;
- Even a quantum adversary cannot link the commitment to the target UTXO or forge a competing commitment for an address whose preimage they don't know.

### Phase 2: Mature Reveal & PQ-Bound Spend (After `>= 6` Confirmations)
Once the Phase 1 commitment is confirmed at `commit_height` and chain tip reaches `commit_height + 6`:
1. The user reveals `(legacy_addr, dest_pq_addr, utxo, salt)` alongside:
   - Destination PQC public key `dest_pubkey` (matching `dest_pq_addr`);
   - Destination PQC signature over `commit_hash || commit_height` using context `"dogecoin-pq:migrate-reveal:v1"`;
   - Legacy `secp256k1` proof spending the UTXO exclusively to `dest_pq_addr`.
2. Consensus / protocol verifiers reject any spend of that UTXO that lacks a **prior mature commitment** (`>= 6` blocks old).
3. Even if a quantum attacker derives the `secp256k1` private key from the Phase 2 mempool reveal in 1 millisecond, **they cannot steal the UTXO** because they do not possess a `>= 6`-block-old commitment pointing to their own address!

## 3. Reference Code

See [`pkg/migration/commit_reveal.go`](../pkg/migration/commit_reveal.go) and [`pkg/migration/commit_reveal_test.go`](../pkg/migration/commit_reveal_test.go).
