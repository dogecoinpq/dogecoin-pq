# DIP-PQ-0007 — Detached P2PQH message proofs

Experimental local format for synthetic keys. A verifier supplies the
expected P2PQH address, network and exact message independently. A valid
proof demonstrates a signature under the committed public key. It neither
spends coins nor establishes identity, historical ownership, chain state
or freshness. It cannot authorize migration of a legacy output.

**Privacy**. Sharing a proof publishes the full public key, including the
compressed secp256k1 key for Hybrid. Use dedicated test addresses. For
interactive authentication include a service identifier, purpose, unique
challenge and expiry in the exact message. The verifier must enforce these
fields and reject reused challenges. This library handles bytes only.

## Encoding

Use the local DIP-PQ-0001 algorithms and signature encodings. The signing
context is ASCII `dogecoin-pq:message:v1` with no NUL terminator. The signed
message is the following concatenation, without a prehash by this adapter.

| Field | Encoding |
|---|---|
| Domain | ASCII `dogecoin-pq:message:v1` followed by one 00 byte |
| Network | One-byte HRP length followed by lowercase ASCII dq, tdq or rdq |
| Address | One-byte version 00, one-byte local algorithm ID and 32-byte P2PQH commitment |
| Message | Big-endian uint32 byte length and 1 to 4,096 raw bytes |

The address is decoded using Bech32m. Uniform uppercase is accepted and
mixed case is rejected. No whitespace trimming, Unicode normalization or
newline conversion applies to message bytes.

The detached binary proof is ASCII `DPQM`, version 01, the one-byte
algorithm ID, the complete public key and the signature. Obtain both exact
lengths from the independently decoded address algorithm. Reject a tag,
version, algorithm, length or key commitment mismatch, including trailing
bytes. Verify under the specified context. Hybrid requires both components.
Maximum proof size is 8,192 bytes. No message, path or secret is embedded.
The CLI emits one line of standard padded Base64. Its verifier accepts a
single optional line terminator and requires canonical Base64.

## Reference commands

Use only disposable synthetic data. Read the exact challenge before signing.
The signing command restores a v1 account or a v2 account set. Select the
external receive branch by account and index (both default to zero). The
32-byte binary recovery key is supplied on standard input followed by EOF.
Use a private pipe from an offline test process and keep both artifacts out
of logs and shell arguments. The command receives private material and is
unsuitable for a watch-only host.

```sh
dogepq sign-message -net rdq -addr "$address" -message-file challenge.bin \
  -snapshot "$snapshot" -account 7 -index 0 < "$disposable_key_file" > proof.b64
dogepq verify-message -net rdq -addr "$address" -message-file challenge.bin < proof.b64
```

Verification requires no wallet. Legacy addresses continue to use Core's
existing signmessage and verifymessage RPCs. This proof is incompatible
with that format, transaction signing and the upstream CHECKSIGPQ draft.
There is no consensus change.

[Public test vector](../vectors/message_v1.json) uses a published synthetic
seed and ML-DSA-44. The independent Python checker reconstructs the
commitment, address and transcript. The Linux OpenSSL job verifies the
signature and rejects a one-byte change. The other three algorithms are
covered by Go tests.
