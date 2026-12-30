# Constrained Device Signer (`SignOnDevice` + `DPQF` v1) Profile Matrix

- **Scope**: Experimental Regtest offline signer (`pkg/psbtpq/device.go`) and 64-byte framed transport (`pkg/psbtpq/transport.go`) specified in [DIP-PQ-0006](DIP-PQ-0006-psbt-pq-envelope.md).
- **Policy Limits**: `DeviceMaxBytes = 49,152` (48 KiB), `DeviceMaxInputs = 8`, `DeviceMaxOutputs = 16`, `ReportSize = 64 B` (`42 B` payload + `18 B` header + `4 B` CRC-32C per report).
- **Reproduce**:
  ```sh
  go test -race -count=1 -v -run '^TestDeviceTransport' ./pkg/psbtpq
  python3 tools/check_device_link.py
  ```

---

## 1. Exact Wire Sizes, `DPQF` v1 Report Counts & Maximum Input Bounds

All wire sizes and `DPQF` v1 report counts (`ceil(bytes / 42)`) below are **deterministic** and verified by `TestDeviceTransportAllFourAlgorithmsAndBudgetLimits` and `TestDeviceTransportMixedFourAlgorithmTransaction` in [`pkg/psbtpq/device_profiles_test.go`](../pkg/psbtpq/device_profiles_test.go).

### 1.1 Single-Algorithm Profile Matrix (2-Output Regtest Tx: 1 Verified Change + 1 External)

| Profile | Alg ID | 1-In Request (`DPQP` / `DPQF` Wire) | 1-In Signed Reply (`DPQP` / `DPQF` Wire) | Max Inputs Under Policy | Limiting Cap at `Max+1` | Max Signed Reply (`DPQP` / `DPQF` Reports) |
|---|---|---:|---:|---:|---|---:|
| `ML-DSA-44` | `0x01` | `250 B` (`6` rep / `384 B`) | `3,989 B` (`95` rep / `6,080 B`) | **8** | `DeviceMaxInputs` (9 > 8) | `30,969 B` (`738` rep) |
| `Hybrid secp256k1 + ML-DSA-44` | `0x11` | `250 B` (`6` rep / `384 B`) | `4,086 B` (`98` rep / `6,272 B`) | **8** | `DeviceMaxInputs` (9 > 8) | `31,745 B` (`756` rep) |
| `ML-DSA-65` | `0x02` | `250 B` (`6` rep / `384 B`) | `5,518 B` (`132` rep / `8,448 B`) | **8** | `DeviceMaxInputs` (9 > 8) | `43,201 B` (`1,029` rep) |
| `SLH-DSA-SHA2-128s` | `0x03` | `250 B` (`6` rep / `384 B`) | `8,143 B` (`194` rep / `12,416 B`) | **6** | `DeviceMaxBytes` (7-in > `49,152 B`) | `48,185 B` (`1,148` rep) |

### 1.2 Mixed 4-Algorithm Multi-Account Transaction

A single Regtest `PSBT-PQ` transaction spending 4 inputs from 4 independent accounts (`ML-DSA-44` + `ML-DSA-65` + `SLH-DSA-SHA2-128s` + `Hybrid 0x11`) with 4 verified internal change outputs plus 1 external output completes in one `DPQF` v1 exchange:

- **Unsigned Request**: `813 B` (`20` `DPQF` reports / `1,280 B` framed wire)
- **Signed Reply**: `21,549 B` (`514` `DPQF` reports / `32,896 B` framed wire)
- **Authenticated PQ Link**: Verified end-to-end over `ServeAuthenticated` / `ExchangeAuthenticated` (TLS 1.3 `X25519MLKEM768` + exporter-bound ML-DSA-44 device pin), producing the identical `21,549 B` signed envelope and rejecting a 1-bit pin tamper (`ErrAuthentication`) before `confirm` is ever invoked.

---

## 2. Pre-Confirmation Refusal Guarantees

For every algorithm profile, `SignOnDevice` computes the exact signed response byte length before invoking the trusted display callback (`confirm`):

- At `Max Inputs`, the request passes pre-sign validation and reaches `confirm` with `DeviceReview.ResponseBytes` matching the exact finalized wire length (`<= 49,152 B`).
- At `Max Inputs + 1`, `SignOnDevice` fails immediately with `ErrBoundsExceeded` **without** invoking `confirm` or deriving/signing any private key.

---

## 3. Scope Boundaries (What Remains Open)

- **No physical MCU certification**: The tests above run in Go over `net.Pipe()` and Unix raw PTYs (`tools/check_device_link.py`). They verify deterministic transport byte budgets and framing semantics, **not** embedded SRAM/stack footprints, USB-HID latency, APDU framing, secure-element power profiles, or physical screen UX on real hardware wallets.
- **Timing is host-dependent**: End-to-end latency in Go (especially `SLH-DSA-SHA2-128s`, which is hash-heavy) depends on CPU architecture and `-race` instrumentation and is not a hardware-device benchmark.
