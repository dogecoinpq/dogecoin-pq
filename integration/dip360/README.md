# DIP-360 transaction interoperability

The [public transaction](../../vectors/dip360_interop.json) lets two
implementations start with the same bytes, spent outputs and expected
results. The fixture has synthetic outpoints and no private material.
It cannot fund a payment. The fixture checks run offline after fetching sources and dependencies.
The optional peer and chain tests use fresh Regtest funds on loopback.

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

## DogeGo Regtest prototype

The [experimental verifier](dogego/testdata/consensus/dip360_regtest.go)
is copied into the temporary DogeGo consensus package and compiled with
`dip360regtest`. It operates directly on DogeGo transaction and output
types using the pinned module's CIRCL dependency. It does not import this
repository's Go verifier or call the digest adapter. No stock admission
function is changed. The original witness rejection remains a test.

The supported subset is transaction version 2, native v3 programs,
SIGHASH_ALL, ML-DSA-44 and ML-DSA-87, at most eight inputs and 28 units.
It rejects other magic values, missing coins, mixed or stripped inputs,
wrong commitments, amounts outside the money range and invalid signatures.
A fresh base copy goes through the original duplicate, output and outpoint
checks. Verification assumes a caller-provided unspent view. A magic value
alone does not authenticate a chain. This is a transaction check, with no
maturity, finality, block budget or fork choice logic.

The [relay test](../regtest/dip360_dogego_test.go) starts the Core overlay
and a separate [DogeGo test peer](dogego/testdata/peer_test.go). It funds
two disposable outputs. The harness signs their spend and gives the peer
only the signed bytes, local port and block anchors. The peer requires the
matching witness and v3 service profile, downloads the funding block via
P2P, checks its bytes against the RPC checksum, header ID and Merkle root,
and builds its own coin view. After verification it advertises the txid
and waits for Core to request the witness transaction. Core must accept
the exact bytes in its mempool without RPC submission of the spend.

After mining, a fresh peer fetches both blocks, checks linkage and verifies
the included spend again. It independently recomputes the two-leaf witness
root and the coinbase commitment. Changing either the reserved value or
a signature must break that commitment. Core must show both new outputs
and remove the spend from its pool. This exercises witness transport and transaction
validation. The test peer has no persistent chain database, independent
proof-of-work validation or production mempool. It is not a syncing full
node. Neither a mainnet endpoint nor a pre-existing wallet is used.

## Independent Regtest chain

The second [integration test](../regtest/dip360_chainnode_test.go) builds
a [headless executable](dogego/testdata/full/main.go) against the pinned
DogeGo `node` package in the disposable checkout. Its [Regtest entry
point](dogego/testdata/node/dip360_link.go) uses the upstream message
reader and writer, wire codec, in-memory UTXO cache, pool, legacy script
engine and proof-of-work functions. The stock network selector only
supports public networks. This executable never calls the production
`node.Run`, starts a wallet, loads user configuration, accepts remote
addresses or starts discovery. The node package imports UI and catalog
resources at compile time. The runner omits extension distributions.

The node stays alive across peer changes. Its controller uses stdin for
commands, loopback ports, locally originated spends and pool IDs.
No RPC endpoint, expected tip, funding block, UTXO or work value is sent
to it. The harness compares observations with Core after each transition.

1. Start at the hard-coded Dogecoin Regtest genesis hash. Download
   headers and witness blocks over P2P. Independently validate the
   chain through height 62, including the legacy funding transaction.
   Compare chainwork, tip, output count and `gettxoutsetinfo` serialized
   UTXO hash with Core.
2. Accept an advertised Core spend into the DogeGo pool and relay a
   different DogeGo pool entry back to Core. Check exact witness bytes
   both ways. Confirm both in a block with three transactions, then
   verify the witness root, coinbase commitment and pool eviction.
3. Present a competing branch with a conflicting spend. Check that the
   node saw the other tip but retained its current branch at equal
   work. Extend the competitor by one block. Switch only after validating
   the whole candidate in a separate coin view. Recheck unconfirmed
   and detached transactions against that view. The conflict disappears
   and the surviving spend returns to the pool.
4. Relay the survivor to the winning Core node. Let the old Core node
   reorganize over P2P. Confirm again at height 66 and compare both
   Core UTXO hashes with DogeGo. Separate tests reject a heavier
   invalid branch without replacing live state and exercise even and
   odd witness trees, the last matching commitment and the unit cap.

### Restart and 128-block fork

The recovery test starts with the same funded height 62. It exercises
two payment chains of lengths two and three. A child offered before its
parent is rejected. The parent must already be in the local pool or
appear earlier in the block. Block checks never use the pool. A block
containing the five spends and coinbase clears the pool.

The [checkpoint](dogego/testdata/node/dip360_state.go) stores the active
blocks and ordered pool in a single private file in a fresh, locked
working directory. A successful mutation is acknowledged only after
writing and syncing a temporary file, renaming and syncing the directory.
On restart the node checks framing, network and checksum, replays blocks
from genesis to rebuild coins and undo records, checks the tip and UTXO
digest and revalidates every pool entry. An invalid checkpoint stops
startup. A missing checkpoint starts from genesis. The file contains
public transaction data in plaintext. Its checksum detects corruption.
It cannot detect deletion or replacement with an earlier valid file.
Use a disposable test directory on Linux or macOS only.

Online sync uses a sparse locator and skips the shared prefix. It copies
the current UTXO view, undoes only the detached suffix, then validates
the candidate suffix in order. A single validated equal-work suffix
stays in memory. Extending it by one block downloads one new body and
rechecks the candidate. The old branch is replaced only after validation.
Detached transactions are rechecked in block order before existing pool
entries so a child can follow a returning parent. Conflicts and their
descendants are dropped. Up to 32 eligible spends are retained.

The harness kills and restarts the DogeGo process at heights 62, 190,
191 and 192. It compares the recovered pool and chain state before
reconnecting and requires zero block downloads at an unchanged tip.
The competing Core branch replaces 128 blocks, invalidates one payment
chain and leaves the other three payments eligible for relay and mining.
Both Core nodes and DogeGo must agree again at height 192.

The [chain rules](dogego/testdata/node/dip360_chain.go) cover generated
chains of at most 256 blocks after genesis, 256 KiB and 32 transactions
per block, 28 native units per block and a 16 MiB checkpoint. The first
19 blocks use direct scrypt proofs. From height 20 the accepted AuxPoW
layout is Core Regtest's generated single-parent coinbase with empty
branches. The target is fixed at `0x207fffff`. The first subsidy halving
is at height 150. Funding uses P2PKH, 60-block maturity, final sequences
and zero locktime. Only the DIP-360 profile supports unconfirmed parents.

This bounded test does not implement general merge mining, arbitrary
deployments, production relay policy, orphan queues, autonomous peer
discovery or a production chain database. The original DogeGo admission
and network defaults are unchanged.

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

From the repository root, use Go 1.25 or newer. The DogeGo
check imports the pinned wire and consensus packages in a temporary
module tree. It reads committed sources from the checkout and leaves
both repositories unchanged. The first run may download dependencies
from the pinned module's go.mod and go.sum.

```sh
go test -count=1 -run 'TestCPPDigests|TestInteropTransaction' -bench=InteropVerify -cpu=1 ./pkg/dip360
git clone --filter=blob:none --no-checkout https://github.com/DogeGo-org/dogego.git ../dogego
git -C ../dogego sparse-checkout set --no-cone '/core/*' '!/core/extensions/catalog/*/dist/' '!/core/assets/'
git -C ../dogego checkout --detach b254eba01df70de189f5686a8820f77e1150badf
bash integration/dip360/dogego/check.sh ../dogego -cpu=1 -bench='RoundTrip|DecodedVerify' -benchtime=1000x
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

With the same Core build and DogeGo checkout, run the network tests and
five paired benchmark rounds. Omit `DIP360_CORE_BENCH` for relay alone.
The Linux runner accepts `DIP360_DOGEGO` pointing to the checkout to
include these checks in a new build.

```sh
DOGECOIND_PQ="$CORE_SRC/dogecoind" DIP360_CORE_BENCH="$CORE_SRC/dip360-interop" \
  bash integration/dip360/dogego/check.sh ../dogego --relay
```

## Timing boundaries

- CoreDecodedVerify and BenchmarkDogeGoDecodedVerify both start with
  decoded transactions and prepared coin views. Both run context-free
  checks, fee accounting, budget and commitment checks and two ML-DSA
  verifications on the public fixture. Each round uses 1,000 timed
  iterations on a single thread or Go logical processor, excluding P2P,
  transaction decoding and disk I/O. Report the median and spread of
  all five rounds. Go uses CGO disabled and normal compiler optimization.
  Core uses OpenSSL. Toolchain differences preclude a speed ranking.

- CoreRoundTrip and BenchmarkDogeGoRoundTrip decode, re-encode and
  compare full bytes. The Core path uses a mutable transaction.
- CoreDecodedCheck checks an already decoded transaction and a prepared
  coin view. BenchmarkInteropVerify starts at wire bytes and includes
  decoding, fee and budget checks. Both verify two signatures. Stock
  DogeGo rejects the envelope before signature verification.
- C++ reports nanoseconds per transaction over 1,000 iterations after
  warmup. Go uses the benchmark harness and reports allocations. Repeat
  on one host, record compiler settings and compare like operations.
  The CI Core build uses -O0. These samples do not set timing gates,
  production capacity or block limits.
