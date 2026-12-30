# DIP-PQ-0006: Air-Gapped Partially Signed Post-Quantum Transaction Envelope (`PSBT-PQ v1`)

- **Status**: Draft / Scoped Offline Prototype
- **Scope**: Air-gapped & hardware-wallet interchange format for `DIP-PQ-0003` (`Tx v3`) transactions
- **Dependencies**: `DIP-PQ-0001` (Algorithm Matrix), `DIP-PQ-0003` (`Tx v3`, `PQSigHash`, `P2PQH`), `pkg/pqc`, `pkg/address`, `pkg/txv3`
- **Tracking**: Advances [Issue #18](https://github.com/dogecoinpq/dogecoin-pq/issues/18) (air-gapped PQ signing envelope & hardware display safety)

---

## 1. Motivation & Threat Model

Post-quantum Dogecoin transactions carry multi-kilobyte public keys and signatures (`ML-DSA-44`: 3,732 B pubkey+sig; `Hybrid 0x11`: 3,837 B; `SLH-DSA-SHA2-128s`: 7,888 B). Constrained hardware signers, cold-storage devices, and multi-party watch-only coordinators need a deterministic, strictly bounded interchange format that closes three real-world wallet failure modes:

1. **Fee-Overpayment Attacks & Sighash Scope Visibility**: A compromised watch-only host could omit or falsify prevout values so a hardware display under-reports the miner fee. `PSBT-PQ v1` **mandates** the exact `Prevout` (`ValueKoinu` + `ScriptPubKey`) for **every** input in the envelope. Under **`SIGHASH_ALL` (`0x01`)**, `DIP-PQ-0003` `PQSigHash` commits to `hashPrevouts`, `hashAmounts`, `hashScriptPubKeys`, `hashSequences`, and `hashOutputs` across all inputs and outputs (binding the supplied envelope's fee as long as the prevouts themselves are authentic on-chain). By contrast, per `pkg/txv3/sighash.go`, **`ANYONECANPAY` (`0x81`, `0x83`) omits the aggregate input commitments** (`hashPrevouts`/`hashAmounts`/`hashScriptPubKeys`/`hashSequences` are zeroed), and **`SIGHASH_SINGLE` (`0x03`, `0x83`) commits only to the corresponding output `inputIdx`**. Because `Inspect()` evaluates only the supplied envelope — and cannot prove on-chain prevout authenticity or guarantee the final fee across `0x03`, `0x81`, or `0x83` — hardware displays MUST surface `HasRestrictedSigHash`, `EnvelopeFeeBoundByAllP2PQH`, and per-input `RestrictedSigHashScope` / `SigHashScopeLabel` warnings whenever any input uses a non-`SIGHASH_ALL` mode.
2. **Fake Change-Label Attacks**: A compromised host could label an attacker-controlled address as "change". `PSBT-PQ v1` carries optional `ChangeOrigin` derivation metadata (`MasterFingerprint`, `AlgID`, hardened path) that the signer treats strictly as **unverified hint data** (`UnverifiedDeclaredChangeKoinu`). `Inspect()` **never** subtracts unverified change from `ExternalOutputKoinu` (so `ExternalOutputKoinu == TotalOutputKoinu` conservatively). Only after the signer independently derives its own public key for that path and passes constant-time `VerifyOutputChange` via `InspectVerified()` is that output counted in `VerifiedChangeKoinu` and excluded from `ExternalOutputKoinu`.
3. **Silent Legacy-Rule Fallback**: During opt-in migration ([`docs/legacy-wallet-migration.md`](legacy-wallet-migration.md)), a transaction may mix P2PQH outputs with legacy change or `OP_RETURN` outputs. `Inspect()` explicitly decodes every native `P2PQH` output to its network-bound Bech32m address (`dq`/`tdq`/`rdq`) and flags every non-P2PQH output (`IsLegacyOrOther = true`) so wallet UIs warn users clearly.

`PSBT-PQ v1` **never** carries private keys, seeds, or secret key material.

---

## 2. Frozen Constants & Bounds

| Constant | Value | Rationale |
|---|---|---|
| Magic | `0x44 0x50 0x51 0x50` (`"DPQP"`) | Unambiguously distinct from Bitcoin BIP-174 (`"psbt\xff"`) |
| Format Version | `0x01` | Initial `PSBT-PQ v1` binary schema |
| `EnvelopeID` Domain | `"dogecoin-pq:psbt-pq:v1"` | Domain-separated SHA-256 invariant commitment |
| Account Fingerprint Domain | `"dogecoin-pq:psbt-pq-fingerprint:v1"` | 4-byte public account fingerprint from slot-0 external receive key |
| Network IDs | `0x00` = `dq` (mainnet), `0x01` = `tdq` (testnet), `0x02` = `rdq` (regtest) | Prevents cross-network signing / combining |
| `MaxEnvelopeBytes` | `524,288` (512 KiB) | Bounded RAM/buffer ceiling for SD/USB/animated-QR transfer |
| `MaxInputs` | `128` | Bounded per-envelope input table |
| `MaxOutputs` | `128` | Bounded per-envelope output table |
| `MaxPathDepth` | `8` | Hardened-only BIP-32/DIP-PQ-0005 path depth ceiling |
| `MaxScriptLen` | `10,000` bytes | Matches `pkg/txv3` script decoding bound |
| Hardened Threshold | `0x80000000` | All derivation path indices MUST be hardened (`>= 0x80000000`) |
| `MaxRepresentableHDIndex` | `0x7fffffff` (`2^31 - 1`) | Maximum `DIP-PQ-0005` `account` / `index` representable in hardened path elements |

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

### 3.1 Canonical `DIP-PQ-0005` Origin Mapping & Account Fingerprint

Because `DIP-PQ-0005` (`pkg/hd.Path`) stores `Account`, `Change`, and `Index` as raw `uint32` values while `DIP-PQ-0006` `KeyOrigin` reserves the high bit (`0x80000000`) to enforce hardened-only path elements:

- **Canonical 5-level path**: `[44', 3', account', change', index']` where `44'` = `0x8000002c` (`DIP0005Purpose`), `3'` = `0x80000003` (`DogecoinCoinType`, SLIP-0044 Dogecoin), and each component is encoded as `0x80000000 | value`.
- **Representable range**: `account ∈ [0, 0x7fffffff]`, `change ∈ [0, 2]` (`0` external, `1` internal change, `2` emergency), `index ∈ [0, 0x7fffffff]`. Any `DIP-PQ-0005` `account` or `index` `>= 0x80000000` is **non-representable** and MUST be rejected (`ErrNonRepresentablePath`) by `OriginFromHDPath`; `KeyOrigin.ToHDPath(net)` validates the exact `[44', 3', ...]` prefix, strips `0x80000000`, and validates the resulting `hd.Path`.
- **4-byte public account fingerprint (`AccountFingerprint`)**:
  ```text
  fingerprint = SHA256(
      "dogecoin-pq:psbt-pq-fingerprint:v1" || 0x00 ||
      uint8(len(network)) || network ||
      uint8(algID) ||
      uint32_BE(account) ||
      pubkey(network, algID, account, ChangeExternal=0, Index=0)
  )[0:4]
  ```
  Because this fingerprint depends only on the public slot-0 receive key of the account, watch-only coordinators and air-gapped signers (including `pkg/recovery` single- and multi-account snapshots) compute the exact same 4-byte identifier without exposing any private key material.
  **Multi-account signer hygiene**: Treat the 4-byte `AccountFingerprint` strictly as a **lookup hint**, never an authentication boundary. When operating on a multi-account wallet (`pkg/recovery.MultiWallet`), the signer MUST pin the expected network, select the exact `(profile, algorithm, account)` tuple, require the internal branch (`hd.ChangeInternal`) for automatic self-change, and independently verify the output commitment via `VerifyOutputChange` / `InspectVerified`.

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
2. **Inspector / Hardware Display (`Inspect`, `InspectVerified`, `VerifyOutputChange`)**:
   - `Inspect()` displays `EnvelopeID`, `Network`, exact `TotalInputKoinu`, `TotalOutputKoinu`, `FeeKoinu` (of the supplied envelope), conservative `ExternalOutputKoinu == TotalOutputKoinu`, `UnverifiedDeclaredChangeKoinu`, per-output Bech32m addresses, explicit sighash-scope warnings (`HasRestrictedSigHash`, `EnvelopeFeeBoundByAllP2PQH`, per-input `CommitsAllInputs`, `CommitsAllOutputs`, `RestrictedSigHashScope`, `SigHashScopeLabel`), and explicit warnings for non-P2PQH outputs (`IsLegacyOrOther`) and outstanding legacy input verification (`LegacyVerificationOutstanding`).
   - `InspectVerified(derivedChangePubKeys)` runs constant-time `VerifyOutputChange` on every supplied change output; only cryptographically verified change outputs are counted in `VerifiedChangeKoinu` and subtracted from `ExternalOutputKoinu`.
   - `Inspect()` cannot verify that supplied prevouts exist unspent on-chain; callers must reconcile prevouts against a trusted chain view and warn users whenever `HasRestrictedSigHash` is true (`0x03`, `0x81`, `0x83`).
3. **Air-Gapped Signer (`SignInput`, `SignMatching`)**:
   - Verifies `KeyPair` algorithm and constant-time `PubKeyHash` match against the input's `prevout_spk`.
   - Computes `PQSigHash` via a single `txv3.PrecomputeHashes` pass and attaches the verified `PartialSig`.
   - Leaves the envelope unchanged on any error.
4. **Combiner (`Combine`)**:
   - Merges envelopes that share the exact same `Network`, `EnvelopeID`, and per-input `SigHashType`.
   - Verifies every partial signature cryptographically; rejects conflicting partial signatures or conflicting key origins on the same index.
5. **Finalizer (`Finalize`)**:
   - Scoped strictly to **native P2PQH inputs**: ensures every P2PQH input carries a valid `PartialSig` (`AllP2PQHInputsSigned == true`) and passes `txv3.VerifyAllP2PQHInputs`, while non-P2PQH inputs receive `WitnessEmpty (0x00)`.
   - Produces an **offline `DIP-PQ-0003` extended `*txv3.Tx` prototype artifact**. Legacy Script validation on mixed inputs remains outstanding (not performed by `txv3.VerifyAllP2PQHInputs`), and stock Dogecoin Core 1.14.9 does not decode this extended `Tx v3` wire format.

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
- `AllP2PQHInputsSigned` and `Finalize()` verify **native P2PQH witnesses only**. Mixed transactions preserve non-P2PQH `scriptSig` bytes and emit `WitnessEmpty (0x00)`, leaving legacy Script verification **outstanding** (`LegacyVerificationOutstanding == true`).
- Stock Dogecoin Core 1.14.9 does **not** decode this extended `Tx v3` wire format, and this package does **not** produce a broadcastable public-network transaction or activate any consensus rule on Dogecoin mainnet, testnet, or regtest.
- Hardware wallet firmware integration (NFC/QR transport framing, secure element storage, display UX) requires separate device-specific security audits.

## Constrained signer profile

`psbtpq.SignOnDevice` is an optional Go reference adapter over the existing
binary format. It consumes one request, ending at EOF. An APDU, QR or file
transport must reassemble in order, enforce its own timeouts, and delimit
one request. Device firmware and physical transports have not been tested.

| Limit | Reference value |
|---|---|
| Binary request / response | 49,152 bytes each |
| Input count | 1 to 8 |
| Output count | 1 to 16 |
| Modes | SIGHASH_ALL, final sequences, zero locktime |
| Keys | Restored local P2PQH accounts only |

The adapter reads at most the request cap plus one byte. Before display,
each unsigned input adds one algorithm byte, two CompactSize lengths, the
public key and the signature to the projected response. The presence flag
already exists. Eight SLH-DSA-128s inputs exceed the response limit. These
bounds cover transport bytes. The generic decoder, temporary copies,
display state, Go runtime and signature library require additional memory.
Measure peak RAM separately on the target before claiming support.

The device pins the expected network and obtains an independently trusted
UTXO table keyed by wire-order outpoint. Never derive that table from the
coordinator envelope. Reject unknown or duplicate outpoints, mismatched
amounts and scripts, partial signatures, non-native inputs or outputs and
restricted modes. Derive each key locally from its canonical path. Check
the account fingerprint and the complete commitment. Only an internal
slot of a spending account qualifies for automatic change. Undeclared
outputs stay external. A refused or retired signer returns no envelope.

The callback runs on a trusted display and receives detached rows and
paths. Show the network, accounts, each address, amount, change status
and fee. Require explicit user confirmation of the whole request. The
adapter signs one key at a time, clears returned private bytes, verifies
the assembled transaction, checks the exact response size and returns
the signed envelope only after all checks pass. It does not broadcast.

## Experimental device transport (DPQF v1, Regtest only)

One fresh, ordered, full-duplex byte stream carries exactly one unsigned
DPQP v1 request and one reply. Both endpoints set an absolute I/O deadline
and close the link after success or failure. Local UI code must implement
its own timeout and cancellation. An I/O deadline cannot interrupt a blocked
display callback. Approval arriving after the deadline is discarded.
Do not retry, resynchronize or reuse a link after a partial transfer.

Each report has 64 bytes, excluding any adapter-specific HID report ID.
All integers are little-endian.

| Offset | Bytes | Contents |
|---|---:|---|
| 0 | 4 | ASCII DPQF |
| 4 | 1 | Version 1 |
| 5 | 1 | 1 unsigned request, 2 signed reply, 3 declined, 4 invalid |
| 6 | 8 | Fresh random nonzero host session ID, echoed in the reply |
| 14 | 2 | Contiguous report index starting at zero in each direction |
| 16 | 2 | Total message bytes, 1 to 49152 |
| 18 | 42 | Next payload bytes, zero pad only the last report |
| 60 | 4 | CRC-32C (Castagnoli) over bytes 0 through 59 |

Send exactly ceil(total/42) reports per message. Kind, session and total
must remain constant. Status 3 and 4 carry a single zero byte. Invalid
framing terminates the exchange without a status reply. For session bytes
01 through 08, the framing-only example payload aabbcc yields this report
(the payload itself is not a DPQP envelope).

```text
445051460101010203040506070800000300aabbcc0000000000000000000000000000000000000000000000000000000000000000000000000000004cf3786c
```

The device calls SignOnDevice with its own Regtest accounts, trusted UTXO
table and local approval callback. The host verifies all required signatures
and byte-compares the reply after stripping signatures with its original
unsigned envelope, including all origins and sighash modes. An EnvelopeID
comparison alone would omit metadata. Accept only a complete reply.

CRC detects transmission errors. Session IDs associate reports within an
exchange. Neither provides authentication, confidentiality, nor persistent
replay protection. A replayed request still requires fresh device approval.
Use a trusted local connection. The link carries public transaction data
and sensitive wallet metadata. It cannot sign the legacy v2 migration or
talk directly to an existing vendor application.

Run `python3 tools/check_device_link.py` on Unix. This connects the host and
signer through a fresh raw pseudo-terminal using disposable Regtest accounts.
It also runs the in-memory approval, rejection and policy checks. Real HID
adapters, APDUs, device memory, physical displays and firmware remain untested.

## Paired Regtest simulator (experimental)

The optional authenticated profile carries the same DPQF records inside
one fresh TLS connection. It has separate entry points and never retries
a failed handshake using the raw transport. It does not change Tx v3,
wallet derivation or signature layouts.

1. Provision a trusted host with both fields of DevicePin over an independent
   pairing path. The simulator generates a disposable Ed25519 TLS certificate
   valid for 24 hours and a separate local ML-DSA-44 identity key. Neither
   key comes from the wallet. Pin the exact certificate DER and the 1,312-byte
   ML-DSA public key together. Never adopt keys offered by a live peer.
2. Require TLS 1.3, X25519MLKEM768, ALPN `dpqf-regtest/1`, no resumption
   and name `regtest-device.invalid`. The host checks the normal certificate
   validation result using only the paired certificate as a trust root,
   then checks exact leaf bytes. The name is local and requires no lookup.
3. Both ends export 32 bytes using label `EXPORTER-dogecoin-pq-device-v1`
   and context bytes `dpqf-regtest/1`. Let D be the ASCII string
   `dogecoin-pq:device-auth:regtest:v1`. The server signs D followed by
   one zero byte and the exporter bytes using pure ML-DSA-44 with context
   D. Its first application message is the fixed 2,420-byte signature.
   The client verifies this proof against its paired public key before
   sending any transaction data. A proof for another session is invalid.
4. Exchange exactly one request and response under the existing device
   policy. Both endpoints use one absolute deadline and close the underlying
   connection on every path. The device must still check its independent
   prevouts and require local approval. The host still verifies the signed
   envelope against the full original request.

Run the three disposable scenarios from the repository root.

```sh
go run ./cmd/device-sim approve
go run ./cmd/device-sim decline
go run ./cmd/device-sim wrong-pin
```

On Unix, `python3 tools/check_device_link.py` runs both raw and authenticated
signing on separate fresh pseudo-terminal pairs.

Each run of device-sim creates a new simulated host, a signer restored from an encrypted
test backup, an unrelated recipient and a synthetic Hybrid transaction.
The in-memory pairing step models prior enrollment. The scenario selects
the simulated button decision. It accepts no external transaction, seed,
PIN or wallet file and never broadcasts. Output includes synthetic
addresses and amounts for display verification.

This prototype authenticates the device to the host only. It provides no
manufacturer attestation, persistent enrollment, revocation service,
firmware integrity check, human presence proof or isolated screen.
The Go host and signer share a process. Board memory, USB drivers and
physical hardware remain outside this simulation.

## Local pairing, revocation and separate signer process

Use the following additional synthetic scenarios on Linux and macOS.

```sh
go run ./cmd/device-sim process approve
go run ./cmd/device-sim process decline
go run ./cmd/device-sim process revoke
```

The host starts the same executable as a child with an isolated environment,
an inherited one-way bootstrap pipe and a Unix socket pair. The child creates
the disposable wallet, trusted coins, signing keys and identity. It provides
the host with public pins, their fingerprint and one synthetic unsigned
envelope over the private bootstrap pipe. That pipe models trusted enrollment
and carries no private keys. The TLS session uses a separate socket.
Simulated review rows go to stderr and the host summary goes to stdout.
A scenario selects the simulated button. There is no network listener.

PairStore is a host registry on a trusted local Unix filesystem. Create a
dedicated mode-0700 directory. For real enrollment the operator would have
to compare the **entire** fingerprint over an independent trusted path.
Do not enroll a key discovered through an untrusted connection.

- PairFingerprint is SHA-256 over ASCII `dogecoin-pq:pair:regtest:v1`, a
  zero byte, the fixed-size 1,312-byte ML-DSA-44 public key and the exact
  TLS leaf certificate DER. Enroll requires a matching fingerprint and
  publishes a non-replacing mode-0600 file named by the hex fingerprint
  plus `.pair`. Its payload is the public key followed by the certificate.
- PairStore.Exchange reloads the record, verifies the fingerprint and
  checks for revocation before TLS, after authentication and before
  returning the signed envelope. The host must use this entry point to
  enforce registry policy. The older raw and direct-pin APIs do not
  consult this local store.
- Revoke writes a durable denial marker named by the hex SHA-256 digest
  of ASCII `dogecoin-pq:revoke:regtest:v1`, a zero byte and the ML-DSA
  public key, followed by `.revoked`. Any marker blocks the identity,
  including enrollment under a replacement TLS certificate. Keep both
  records. Provision a new independent key pair for replacement.
  `device-sim revoke <directory> <fingerprint>` applies this change to
  an existing local registry. Revocation cannot undo prior signing or
  recall a transaction already sent. A concurrent session can still
  reach the device before the host observes a revocation.

The revoke scenario first verifies a signed payment. A separate host
process reopens the registry and revokes the device. The same signer
checks that a fresh socket receives EOF before even a TLS handshake.
Re-enrollment is rejected. The demo removes its temporary registry at
exit. Applications using PairStore retain records across host restarts.
The process demo uses ephemeral keys. Protect the registry from deletion and
rollback. There is no remote revocation service, host authentication,
trusted physical display or hardware attestation. The child runs as the
same OS user and provides process separation only.

### Opt-in persistent simulator (Linux and macOS)

Use separate trusted, private (0700) device and host registry directories.
Feed a dedicated, independently stored, uniformly random 32-byte **binary**
wrapping key on stdin, never a password, a wallet seed or a journal key.
Keep all files out of version control. The host and signer still run as
the same user. The inherited stdin and simulated display provide no
isolation from an untrusted host.

1. Run `device-sim provision DEVICE` with the wrapping key on stdin.
   Save stdout privately as public pin JSON. The fingerprint goes to
   stderr. Provisioning never replaces an existing identity. Use
   `device-sim export-pin DEVICE` with the same key to recover the pin.
2. Independently check the full fingerprint against the intended signer.
   Run `device-sim pair REGISTRY FINGERPRINT` with pin JSON on stdin.
   Do not derive the expected fingerprint from the received JSON.
3. Run `device-sim paired approve DEVICE REGISTRY FINGERPRINT` or
   substitute `decline`, supplying the wrapping key on stdin. Each
   invocation starts a new signer. The host enforces its stored pin.
   Only the device identity persists. Each payment and spending wallet
   is generated anew for Regtest.
4. Run `device-sim revoke REGISTRY FINGERPRINT` to block later sessions.
   Keep the registry and its denial markers intact across restarts.

The mode-0600 file `identity.dpqi` uses AES-256-GCM with a prefixed random
nonce and authenticated context ASCII `dogecoin-pq:device-identity:regtest:v1`
plus a zero byte. Plaintext consists of independent 32-byte Ed25519 and
ML-DSA-44 seeds followed by the original TLS certificate in DER. The
certificate lasts 365 days. On expiry, key loss or replacement, revoke
the old pairing and provision a new identity in a new directory. There
is no automatic rotation, hardware binding or protection against cloning
both the file and key. This format does not change PSBT-PQ or consensus.

### Replacing an enrolled simulator

Provision a new identity in a **new** private directory using a fresh
independent wrapping key. Keep its full fingerprint from the trusted
provisioning step. Do not enroll the new pin separately. With exclusive
administrative control of the registry, run
`device-sim rotate NEW_DEVICE REGISTRY OLD_FINGERPRINT NEW_FINGERPRINT`.
Pass only the new 32-byte binary wrapping key on stdin. No old device,
spending wallet or transaction is needed. This is a host-authorized
replacement, not a transfer of wallet keys or manufacturer attestation.

The replacement child proves possession of both new keys over a fresh
authenticated session. A wrong fingerprint, failed proof or reuse of
either old public key cannot authorize the switch. The host publishes
the old ML-DSA denial marker **before** publishing the new pin. Its
contents are ASCII `dogecoin-pq:rotate:regtest:v1`, one zero byte and
the 32 decoded bytes of the new fingerprint. Existing readers already
treat any marker as a denial. Plain revocations remain final.

A crash may leave both devices unavailable. Retry with exactly the same
old and new fingerprints and replacement device. Never delete markers
or restore an older registry to regain access. A different successor
cannot resume that operation. Retain the registry independently of
the device. Review active sessions before rotating, since revocation
cannot recall a previously delivered signature.

### Lost-device workflow

1. With the independent host registry and recorded fingerprint, immediately
   run `device-sim report-lost REGISTRY OLD_FINGERPRINT`. No device,
   wrapping key or replacement is needed. The host denies this identity
   from now on. Do not wait for a replacement before reporting loss.
2. Provision a fresh identity separately. Independently check the new
   full fingerprint. Run `device-sim recover-lost NEW_DEVICE REGISTRY OLD_FINGERPRINT NEW_FINGERPRINT`
   with only the new wrapping key on stdin. The replacement proves both
   new keys. Retry only the same target after interruption.
3. Restore spending accounts separately from their own protected backup.
   Verify addresses, balances and change before signing. The simulator CLI
   only demonstrates identity replacement. The multi-account test also
   restores a synthetic wallet and verifies both signed inputs.

A loss report is a non-replacing denial marker with ASCII
`dogecoin-pq:lost:regtest:v1`, a zero byte and the original 32-byte
fingerprint. The separate marker appends `.replacement` to that filename
and binds one successor via ASCII `dogecoin-pq:loss-replacement:regtest:v1`,
a zero byte and the new 32-byte fingerprint. A plain revocation or
rotation cannot be converted to a loss report. Keep both records and
protect the registry from rollback. The trusted host authorizes recovery.
Host denial cannot erase the missing device or stop someone who has
copied spending keys. No funds or on-chain permissions move here.
