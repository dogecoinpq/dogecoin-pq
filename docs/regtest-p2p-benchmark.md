# Multi-Node Dogecoin Core 1.14.9 Regtest P2P Workload Measurements

- **Status**: Reproducible Regtest Measurement Harness (`integration/regtest/p2p_bench_test.go`)
- **Tracks**: [Issue #16](https://github.com/dogecoinpq/dogecoin-pq/issues/16) (Phase 2 P2P mempool admission, relay, mining & reorg measurements)
- **Scope Boundary**: Measures real loopback P2P behavior of the legacy-serialized `v2` dual-signature (`ECDSA + ML-DSA-44`) Regtest overlay ([`docs/regtest-dual-spend.md`](regtest-dual-spend.md)) across disposable Dogecoin Core `1.14.9` nodes. Does **not** measure native `DIP-PQ-0003` (`Tx v3`) consensus admission (which is not implemented in Core `1.14.9`), WAN latency, or public-network activation.

---

## 1. Topology & Isolation

`TestDualP2PWorkloadMetrics` launches three disposable loopback-only Regtest daemons (`t.TempDir()`, `-disablewallet`, `-dns=0`, `-discover=0`, `-connect=0`, `-onlynet=ipv4`):

```text
enforcerA (-pqregtest=1 -pqdual=1)
    ↕ loopback P2P
stockRelay (unmodified Dogecoin Core 1.14.9)
    ↕ loopback P2P
enforcerB (-pqregtest=1 -pqdual=1)
```

- `enforcerA` and `enforcerB` are **not** directly connected; every transaction and every AuxPoW block must traverse the unmodified `stockRelay` peer over real Dogecoin Core P2P sockets.
- All funding and spend keys are synthetic, disposable in-memory Go keys (zero wallet files, zero real private keys).

---

## 2. Workload Matrix

A single coinbase-funded legacy P2PKH fan-out transaction creates 15 independent legacy P2PKH outputs and 15 independent dual-signature (`ECDSA + ML-DSA-44`) outputs. Three consecutive AuxPoW blocks then compare identical 10-transaction batches:

| Scenario | Legacy P2PKH Spends | Dual (`ECDSA + ML-DSA-44`) Spends | Measured Metrics |
|---|---:|---:|---|
| `0pct_pq` | 10 | 0 | Mempool admission time, 2-hop P2P mempool relay (`enforcerA → stockRelay → enforcerB`), AuxPoW block mining time, exact serialized AuxPoW block wire bytes, 2-hop P2P block propagation + `ConnectBlock` time |
| `50pct_pq` | 5 | 5 | Same metrics on identical 3-node topology |
| `100pct_pq` | 0 | 10 | Same metrics + full 10-tx `invalidateblock` / `reconsiderblock` UTXO rollback & re-application timing on `enforcerB` |

---

## 3. Initial Measured Baseline (Linux CI Run `52295741925`)

Single-run loopback baseline captured inside `CI/core-pq-interop` (`debian:13-slim`, Dogecoin Core `1.14.9` + `OpenSSL 3.5+`, `TestDualP2PWorkloadMetrics`):

| Scenario | Legacy / Dual Txs | Spend Tx Total (Avg) | AuxPoW Block Wire | Mempool Admit (10 txs) | 2-Hop P2P Mempool Relay* | AuxPoW Mine | 2-Hop Block Prop + `ConnectBlock` |
|---|---:|---:|---:|---:|---:|---:|---:|
| `0pct_pq` | 10 / 0 | 1,914 B (191 B) | 2,345 B | 8 ms | 14.523 s | 5 ms | 1 ms |
| `50pct_pq` | 5 / 5 | 20,920 B (2,092 B) | 21,351 B | 13 ms | 5.493 s | 6 ms | 1 ms |
| `100pct_pq` | 0 / 10 | 39,927 B (3,992 B) | 40,358 B | 18 ms | 4.169 s | 8 ms | 1 ms |

- **10-tx `100pct_pq` reorg (`invalidateblock` + `reconsiderblock` on `enforcerB`)**: `22 ms`, all 10 dual UTXOs rolled back and re-confirmed consistently.
- **Measured wire expansion**: `3,992 B` vs `191 B` (`+3,801 B/tx`, ~20.9× per 1-in/1-out spend under legacy `v2` dual serialization).
- **\*Note on 2-hop mempool relay time**: Multi-second variance (`4–15 s`) reflects Dogecoin Core `1.14.9`'s randomized Poisson transaction `inv` trickle interval between peers rather than PQ signature verification CPU cost (which added ~1.0 ms/tx on admission).

---

## 4. Running the Measurement Harness

Runs automatically inside the Linux `CI/core-pq-interop` workflow (which compiles the patched Core `1.14.9` overlay against `OpenSSL 3.5+` alongside the checksum-verified stock `1.14.9` binary):

```bash
DOGECOIND=/abs/path/to/stock/dogecoind \
DOGECOIND_PQ=/abs/path/to/patched/dogecoind \
go test -race -count=1 -v -run TestDualP2PWorkloadMetrics ./integration/regtest
```

When `DOGECOIND_PQ` is unset, `TestDualP2PWorkloadMetrics` skips cleanly while `TestP2PBenchHelpers` still verifies pure-Go serialization and Regtest Base58Check encoding.

---

## 5. What Remains Open for Issue #16

1. **Full 1 MB saturated block stress tests** (~240 dual-signature transactions per block) and peak RSS / disk-growth telemetry over multi-hundred-block runs.
2. **Direct native `Tx v3` (`DIP-PQ-0003`) Core fork comparison** once native witness serialization, `OP_CHECKPQSIG`, and weight accounting are prototyped in C++ alongside the legacy `v2` dual-signature path.
