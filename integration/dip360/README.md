# DIP-360 transaction interoperability

The [public transaction](../../vectors/dip360_interop.json) lets two
implementations start with the same bytes, spent outputs and expected
results. The fixture has synthetic outpoints and no private material.
It cannot fund a payment. All checks run offline after fetching sources
and dependencies.

## What can be compared

| Check | DogeGo at [b254eba](https://github.com/DogeGo-org/dogego/tree/b254eba01df70de189f5686a8820f77e1150badf/core) | Dogecoin Core 1.14.9 with the [Regtest overlay](../regtest/core/pqdip360.h) |
| --- | --- | --- |
| Canonical transaction and stripped bytes, txid, wtxid | Native wire package, exact framing required by caller | Core streams and transaction hashes |
| Weight and virtual size | Native size helpers | Core weight and policy helpers |
| Legacy control | Both inputs via CalcSignatureHashLegacy on the stripped transaction | SignatureHash with SIGVERSION_BASE |
| Draft digests | A test adapter computes them from DogeGo fields | Regtest Summary::Digest |
| Witness authorization | CheckTransaction rejects the witness transaction | Regtest dip360::Check verifies both signatures against the supplied coins |

The pinned [DogeGo transaction check](https://github.com/DogeGo-org/dogego/blob/b254eba01df70de189f5686a8820f77e1150badf/core/consensus/tx_check.go)
returns `bad-txns-witness-not-supported`. The stripped control passes
that context-free check. Its legacy signing API refuses the witness
transaction. [DogeGo Phase 1](https://github.com/DogeGo-org/dogego/blob/b254eba01df70de189f5686a8820f77e1150badf/core/docs/PQ_CARRIER.md)
binds extra evidence to a legacy payment. No carrier tags or algorithm
IDs are translated. The adapter supplies no signing or admission path.
A future change in native support should prompt an explicit review of
the pin and expected results.

## Fixture contract

- Transaction version 2, locktime 42, two inputs, two outputs. Both
  spent programs use draft witness version 3. Input 0 uses ML-DSA-44,
  input 1 uses ML-DSA-87. Both use SIGHASH_ALL. Witness items are
  signature plus scope byte, public key, and one draft algorithm byte.
- `outpoint_wire` is a 32-byte wire hash followed by a little-endian
  uint32 output index. Prevouts are ordered by input. `txid` and
  `wtxid` are in display order. Sighashes use raw digest byte order.
- The two prevouts total 201 koinu and the outputs total 101 koinu.
  The 100 koinu difference comes from the synthetic values. Relay fee policy is separate.
  The stripped serialization is 112 bytes, the full one 11,085 bytes.
  Weight is 11,421 WU, virtual size 2,856 vB and draft cost 8 units.
- `legacy_control` is a separate P2PKH script used for two unsigned
  legacy digest comparisons. It never authorizes the witness spend.
  The [24 earlier cases](../../vectors/dip360_digest.json) use the
  same base transaction with different, repeated-byte spent programs.
  They cover versions 2 and 3, both inputs and six signing scopes.
  The two signed fixture digests instead use the actual public key
  commitments. The Go tests reproduce all of these expectations.
- Changing one signature leaves txid intact and changes wtxid. A parser
  can round-trip those bytes. Go and the Core overlay separately reject
  mutations of either signature. The Go tests also exercise amount,
  version, framing and budget errors.

This fixture checks individual draft inputs. Block eligibility,
mempool admission, activation and live network behavior are outside its
scope. No mainnet, upstream registry or local transaction rules change.

## Reproduce

From the repository root, use Go 1.25 or newer. The optional DogeGo
check imports the pinned wire and consensus packages in a temporary
module tree. It reads committed sources from the checkout and leaves
both repositories unchanged. The first run may download dependencies
from the pinned module's go.mod and go.sum.

```sh
go test -count=1 -run 'TestCPPDigests|TestInteropTransaction' -bench=InteropVerify -cpu=1 ./pkg/dip360
git clone --filter=blob:none --no-checkout https://github.com/DogeGo-org/dogego.git ../dogego
git -C ../dogego sparse-checkout set --no-cone '/core/*' '!/core/extensions/' '!/core/ui/' '!/core/assets/'
git -C ../dogego checkout --detach b254eba01df70de189f5686a8820f77e1150badf
bash integration/dip360/dogego/check.sh ../dogego -cpu=1 -bench=RoundTrip
```

The [Linux runner](../regtest/core/run-linux.sh) builds the offline
C++ check with the same flags and libraries as its disposable daemon.
With an existing matching overlay build, set CORE_SRC to the configured
Core src directory containing the daemon.

```sh
fixture="$PWD/integration/dip360/core"
make -C "$CORE_SRC" -f Makefile -f "$fixture/interop.mk" INTEROP_SRC="$fixture/interop.cpp" dip360-interop
"$CORE_SRC/dip360-interop" vectors/dip360_interop.json vectors/dip360_digest.json --bench
```

## Timing boundaries

- CoreRoundTrip and BenchmarkDogeGoRoundTrip decode, re-encode and
  compare full bytes. The Core path uses a mutable transaction.
- CoreDecodedCheck checks an already decoded transaction and a prepared
  coin view. BenchmarkInteropVerify starts at wire bytes and includes
  decoding, fee and budget checks. Both verify two signatures. There
  is no DogeGo native verification time for a rejected envelope.
- C++ reports nanoseconds per transaction over 1,000 iterations after
  warmup. Go uses the benchmark harness and reports allocations. Repeat
  on one host, record compiler settings and compare like operations.
  The CI Core build uses -O0. These samples do not set timing gates,
  production capacity or block limits.
