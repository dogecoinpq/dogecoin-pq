# Saturated-Block Stress & Storage Telemetry (`integration/regtest/p2p_stress_test.go`)

- **Status**: Reproducible Regtest Stress & Telemetry Harness
- **Tracks**: [Issue #16](https://github.com/dogecoinpq/dogecoin-pq/issues/16) (Phase 2 saturated block capacity, verification throughput, disk growth, and reorg behavior)
- **Scope Boundary**: Exercises Dogecoin Core `1.14.9`'s default block-template ceiling (`DEFAULT_BLOCK_MAX_SIZE = 750,000 B` under the `1,000,000 B` consensus base cap) using 200 independent legacy-serialized `v2` dual-signature (`ECDSA + ML-DSA-44`) transactions (~798 KB total) over a 3-node loopback P2P mesh (`enforcerA ↔ stockRelay ↔ enforcerB`).

---

## 1. What `TestDualSaturatedBlockTelemetry` Measures

1. **Real Mempool Admission Throughput (`AcceptToMemoryPool`)**:
   - Submits 200 independent dual-signature spends (~3,992 B each) to `enforcerA` (`-pqdual=1`), recording wall-clock admission time and sustained `tx/s` under OpenSSL 3.5+ `ML-DSA-44` + `secp256k1` low-S verification.
2. **Real Block-Template Saturation & Mempool Spillover**:
   - Mines AuxPoW blocks on `enforcerA` until the mempool drains, asserting that the 200 transactions saturate block 1 (`700 KB..1 MB`, ~187 dual txs at Core's default `750 KB` template limit) and spill over into block 2 (~13 dual txs), confirming exact wire bytes per block.
3. **2-Hop Saturated-Block Propagation & `ConnectBlock` Latency**:
   - Measures wall-clock propagation and full consensus verification of both blocks from `enforcerA` through unmodified `stockRelay` (Core `1.14.9`) to `enforcerB` (`-pqdual=1`).
4. **On-Disk Block Growth & UTXO Set Telemetry**:
   - Queries `getblockchaininfo` (`size_on_disk`) and `gettxoutsetinfo` (`bytes_serialized`, `txouts`) before and after the saturated batch on `enforcerB`, verifying on-disk growth matches wire payload volume.
5. **Saturated-Block Reorg Recovery**:
   - Runs `invalidateblock` + `reconsiderblock` on `enforcerB` starting at the saturated block 1, measuring full rollback and re-application latency across all 200 dual-signature spends and checking UTXO consistency.

---

## 2. Initial Measured Baseline (Linux CI `CI/core-pq-interop`)

Single-run loopback baseline captured inside `CI/core-pq-interop` (`debian:13-slim`, Dogecoin Core `1.14.9` + `OpenSSL 3.5+`, `TestDualSaturatedBlockTelemetry`):

| Metric | Measured Value |
|---|---|
| Batch size / total spend wire bytes | 200 dual (`ECDSA + ML-DSA-44`) txs / `798,512 B` (~3,992 B/tx) |
| Go keygen (400 EC + 400 ML-DSA-44 keys) / signing (200 txs) | `508 ms` / `684 ms` |
| Core `1.14.9` `AcceptToMemoryPool` (200 dual txs) | `560 ms` (**357.4 tx/s**, ~2.8 ms/tx incl. RPC overhead) |
| Mined AuxPoW blocks (default `750 KB` template ceiling) | **2 blocks**: Block 1 = **187 txs (`747,034 B`)**, Block 2 = **13 txs (`52,340 B`)** |
| AuxPoW mining time (both blocks) | `465 ms` |
| 2-hop P2P block propagation + `ConnectBlock` (`enforcerA → stockRelay → enforcerB`) | `1 ms` |
| On-disk block storage growth (`size_on_disk` on `enforcerB`) | `+814,072 B` (`41,529 B` → `855,601 B`) |
| UTXO set serialized bytes (`gettxoutsetinfo` on `enforcerB`) | `17,884 B` → `25,203 B` (`+7,319 B`) |
| Full 200-tx reorg (`invalidateblock` + `reconsiderblock` on `enforcerB`) | `474 ms` (all UTXOs verified consistent) |

---

## 3. Running Locally or in CI

Runs automatically inside Linux `CI/core-pq-interop`:

```bash
DOGECOIND=/abs/path/to/stock/dogecoind \
DOGECOIND_PQ=/abs/path/to/patched/dogecoind \
go test -race -count=1 -v -run TestDualSaturatedBlockTelemetry ./integration/regtest
```

When `DOGECOIND_PQ` is unset, `TestDualSaturatedBlockTelemetry` skips cleanly while `TestStressHelpers` runs unconditionally in `CI/test`.
