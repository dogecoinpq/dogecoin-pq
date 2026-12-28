# DIP-PQ-0006: Air-Gapped Partially Signed Post-Quantum Transaction Envelope (`PSBT-PQ v1`)

- **Status**: Draft / Scoped Offline Prototype
- **Scope**: Air-gapped & hardware-wallet interchange format for `DIP-PQ-0003` (`Tx v3`) transactions
- **Dependencies**: `DIP-PQ-0001` (Algorithm Matrix), `DIP-PQ-0003` (`Tx v3`, `PQSigHash`, `P2PQH`), `pkg/pqc`, `pkg/address`, `pkg/txv3`
- **Tracking**: Advances [Issue #18](https://github.com/dogecoinpq/dogecoin-pq/issues/18) (air-gapped PQ signing envelope & hardware display safety)

---

## 1. Motivation & Threat Model

Post-quantum Dogecoin transactions carry multi-kilobyte public keys and signatures (`ML-DSA-44`: 3,732 B pubkey+sig; `Hybrid 0x11`: 3,837 B; `SLH-DSA-SHA2-128s`: 7,888 B). Constrained hardware signers, cold-storage devices, and multi-party watch-only coordinators need a deterministic, strictly bounded interchange format that closes three real-world wallet failure modes:

1. **Fee-Overpayment Attacks**: A compromised watch-only host could omit or falsify prevout values so a hardware display under-reports the miner fee. `PSBT-PQ v1` **mandates** the exact `Prevout` (`ValueKoinu` + `ScriptPubKey`) for **every** input in the envelope, and every `DIP-PQ-0003` `PQSigHash` commits to `hashAmounts` and `hashScriptPubKeys` across all inputs.
2. **Fake Change-Label Attacks**: A compromised host could label an attacker-controlled address as "change". `PSBT-PQ v1` carries optional `ChangeOrigin` derivation metadata (`MasterFingerprint`, `AlgID`, hardened path) that the signer treats as **unverified hint data** (`DeclaredChangeKoinu`) until the device independently derives its own public key for that path and verifies `SHA256("dogecoin-pq:p2pqh:v1\x00" || alg || pubkey) == scriptPubKey[4:36]` in constant time (`VerifyOutputChange`).
3. **Silent Legacy-Rule Fallback**: During opt-in migration ([`docs/legacy-wallet-migration.md`](legacy-wallet-migration.md)), a transaction may mix P2PQH outputs with legacy change or `OP_RETURN` outputs. `Inspect()` explicitly decodes every native `P2PQH` output to its network-bound Bech32m address (`dq`/`tdq`/`rdq`) and flags every non-P2PQH output (`IsLegacyOrOther = true`) so wallet UIs warn users clearly.

`PSBT-PQ v1` **never** carries private keys, seeds, or secret key material.

---

## 2. Frozen Constants & Bounds

| Constant | Value | Rationale |
|---|---|---|
| Magic | `0x44 0x50 0x51 0x50` (`"DPQP"`) | Unambiguously distinct from Bitcoin BIP-174 (`"psbt\xff"`) |
| Format Version | `0x01` | Initial `PSBT-PQ v1` binary schema |
| `EnvelopeID` Domain | `"dogecoin-pq:psbt-pq:v1"` | Domain-separated SHA-256 invariant commitment |
| Network IDs | `0x00` = `dq` (mainnet), `0x01` = `tdq` (testnet), `0x02` = `rdq` (regtest) | Prevents cross-network signing / combining |
| `MaxEnvelopeBytes` | `524,288` (512 KiB) | Bounded RAM/buffer ceiling for SD/USB/animated-QR transfer |
| `MaxInputs` | `128` | Bounded per-envelope input table |
| `MaxOutputs` | `128` | Bounded per-envelope output table |
| `MaxPathDepth` | `8` | Hardened-only BIP-32/DIP-PQ-0005 path depth ceiling |
| `MaxScriptLen` | `10,000` bytes | Matches `pkg/txv3` script decoding bound |
| Hardened Threshold | `0x80000000` | All derivation path indices MUST be hardened (`>= 0x80000000`) |

---

## 3. Binary Wire Format (`DPQP` v1)

All multi-byte integers are **little-endian**. Variable-length counts use canonical Bitcoin/Dogecoin **minimal `CompactSize`**. Non-minimal `CompactSize`, unknown flags, reserved algorithm IDs, non-hardened derivation indices, invalid signatures, or trailing bytes MUST be rejected on decode.

```text
PSBTPQEnvelope :=
    magic[4]             = 0x44 0x50 0x51 0x50 ("DPQP")
    version[1]           = 0x01
    network[1]           = 0x00 (dq) | 0x01 (tdq) | 0x02 (rdq)
    unsigned_tx_len      = CompactSize
    unsigned_tx          = Tx.SerializeStripped()     // Version=3, non-coinbase, empty scriptSig for P2PQH inputs
    inputs[len(tx.Inputs)]   : InputRecord
    outputs[len(tx.Outputs)] : OutputRecord

InputRecord :=
    prevout_value[8]     = int64 LE (must be >= 0)
    prevout_spk_len      = CompactSize (<= 10000)
    prevout_spk          = byte[prevout_spk_len]
    sighash_type[1]      = 0x01 | 0x03 | 0x81 | 0x83
    has_origin[1]        = 0x00 | 0x01
    [if has_origin == 0x01] KeyOrigin
    has_partial_sig[1]   = 0x00 | 0x01
    [if has_partial_sig == 0x01] PartialPQWitness

OutputRecord :=
    has_change_origin[1] = 0x00 | 0x01
    [if has_change_origin == 0x01] KeyOrigin

KeyOrigin :=
    master_fingerprint[4] = byte[4]
    alg_id[1]             = supported AlgorithmID (0x01, 0x02, 0x03, 0x11)
    path_len[1]           = 1..8
    path[path_len]        = uint32 LE (every element MUST be >= 0x80000000)

PartialPQWitness :=
    alg_id[1]             = must match prevout P2PQH alg_id
    pubkey_len            = CompactSize (must equal SpecOf(alg_id).PubKeyBytes)
    pubkey                = byte[pubkey_len]
    sig_len               = CompactSize (must equal SpecOf(alg_id).SigBytes)
    sig                   = byte[sig_len]
```

### Mandatory Decode-Time Verification
An implementation decoding a `PSBT-PQ v1` envelope MUST verify:
1. `total_inputs_koinu >= total_outputs_koinu` using overflow-checked unsigned 64-bit math.
2. Every input whose `prevout_spk` is a native 36-byte P2PQH script has an empty `scriptSig` in `unsigned_tx`.
3. Every `prevout_spk` using the native `v0` 36-byte prefix (`0x00 0x22 0x00 ...`) specifies a supported `AlgorithmID` (reserved algorithms are rejected rather than misclassified as legacy).
4. If `sighash_type` has base `SIGHASH_SINGLE` (`0x03` / `0x83`), then `inputIdx < len(tx.Outputs)`.
5. If `has_partial_sig == 0x01`, the input MUST be a native P2PQH input, `pubkey` MUST hash to `prevout_spk[4:36]` in constant time, and `sig` MUST pass full cryptographic verification (`pqc.Verify`) over `txv3.PQSigHash` under `txv3.SigningContext(network)`.

---

## 4. Invariant `EnvelopeID`

To let hardware displays and independent co-signers verify they are signing the exact same transaction and prevout set before and after signing, `EnvelopeID` is defined as:

```text
EnvelopeID = SHA256(
    "dogecoin-pq:psbt-pq:v1" || 0x00 ||
    network[1] ||
    CompactSize(len(stripped_tx)) || stripped_tx ||
    for i in 0..len(inputs)-1:
        prevout_value_i[8 LE] || CompactSize(len(prevout_spk_i)) || prevout_spk_i
)
```

- `EnvelopeID` is **invariant** under `SetInputOrigin`, `SetOutputChangeOrigin`, `SignInput`, `SignMatching`, and `Combine`.
- Any mutation to `tx`, `network`, any prevout value, or any prevout `scriptPubKey` changes `EnvelopeID` with collision resistance of SHA-256.

---

## 5. Air-Gapped Role Pipeline

1. **Creator (`New`)**: Builds an unsigned envelope from a `Tx v3` and full `prevouts`, validates fee non-negativity, deep-copies all slices, and optionally attaches `KeyOrigin` / `ChangeOrigin` hints.
2. **Inspector / Hardware Display (`Inspect`, `VerifyOutputChange`)**:
   - Displays `EnvelopeID`, `Network`, exact `TotalInputKoinu`, `TotalOutputKoinu`, `FeeKoinu`, per-output Bech32m addresses, and explicit warnings for non-P2PQH outputs.
   - Independently verifies any declared change output via `VerifyOutputChange(outputIdx, derivedPubKey)` before displaying it as "self change".
3. **Air-Gapped Signer (`SignInput`, `SignMatching`)**:
   - Verifies `KeyPair` algorithm and constant-time `PubKeyHash` match against the input's `prevout_spk`.
   - Computes `PQSigHash` via a single `txv3.PrecomputeHashes` pass and attaches the verified `PartialSig`.
   - Leaves the envelope unchanged on any error.
4. **Combiner (`Combine`)**:
   - Merges envelopes that share the exact same `Network`, `EnvelopeID`, and per-input `SigHashType`.
   - Verifies every partial signature cryptographically; rejects conflicting partial signatures or conflicting key origins on the same index.
5. **Finalizer (`Finalize`)**:
   - Ensures every P2PQH input carries a valid `PartialSig` and every non-P2PQH input carries `WitnessEmpty (0x00)`.
   - Produces a ready-to-broadcast `*txv3.Tx` after passing full `txv3.VerifyAllP2PQHInputs`.

---

## 6. Constrained Hardware Signer & Air-Gap Transport Sizing

For a typical 2-input, 2-output P2PQH `Tx v3` migration/spend (including 2× `KeyOrigin` + 1× `ChangeOrigin`, depth 5):

| Signing Profile | Unsigned Envelope | Fully Signed Envelope | Animated QR Frames (~400 B/frame) | Peak Signing Workspace Estimate |
|---|---:|---:|---:|---|
| `ML-DSA-44` (`0x01`) | ~350 B | ~7.8 KiB | 1 frame unsigned / ~20 frames signed | ~64 KiB RAM (streamed hash + FIPS 204 signing) |
| `Hybrid 0x11` (`secp256k1` + `ML-DSA-44`) | ~350 B | ~8.0 KiB | 1 frame unsigned / ~21 frames signed | ~68 KiB RAM (ECDSA RFC 6979 + ML-DSA-44) |
| `SLH-DSA-SHA2-128s` (`0x03`) | ~350 B | ~16.1 KiB | 1 frame unsigned / ~41 frames signed | ~16 KiB RAM (stateless hash-tree, CPU-bound) |

Because unsigned envelopes stay well under 1 KiB even for multi-input transactions, the **host → hardware signer** QR transfer fits in 1–3 static/animated frames, while the **hardware signer → host** signed return fits well inside the 512 KiB `MaxEnvelopeBytes` ceiling.

---

## 7. Scope & Non-Goals

- This specification and Go reference package (`pkg/psbtpq`) define an **offline, standalone `Tx v3` interchange prototype**.
- It does **not** implement legacy ECDSA scriptSig signing for non-P2PQH inputs (mixed transactions preserve non-P2PQH `scriptSig` bytes and emit `WitnessEmpty` `0x00`).
- It does **not** activate any consensus rule on Dogecoin mainnet, testnet, or regtest.
- Hardware wallet firmware integration (NFC/QR transport framing, secure element storage, display UX) requires separate device-specific security audits.
