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

## 2. Running Locally or in CI

Runs automatically inside Linux `CI/core-pq-interop`:

```bash
DOGECOIND=/abs/path/to/stock/dogecoind \
DOGECOIND_PQ=/abs/path/to/patched/dogecoind \
go test -race -count=1 -v -run TestDualSaturatedBlockTelemetry ./integration/regtest
```

When `DOGECOIND_PQ` is unset, `TestDualSaturatedBlockTelemetry` skips cleanly while `TestStressHelpers` runs unconditionally in `CI/test`.
