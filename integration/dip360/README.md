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
reader and writer, wire codec, native UTXO cache, pool, legacy script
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
   A third, isolated peer receives the confirmed history and alone
   mines two more blocks. Replace one original peer during live follow.
   Require both new bodies from the replacement while both original
   nodes stay at height 66. Disable networking on both temporary peers
   and verify the receipt stays unchanged. Restore just the replacement
   on its original port. Require automatic recovery to height 70 without
   changing registration, then restart and compare the recovered state.

### Restart and 128-block fork

The recovery test starts with the same funded height 62. It exercises
two payment chains of lengths two and three. Direct admission rejects a child before its
parent. The parent must already be in the local pool or
appear earlier in the block. Block checks never use the pool. A block
containing the five spends and coinbase clears the pool.

Online sync uses a sparse locator and skips the shared prefix on the wire.
For fewer than 16,384 new bodies it copies
the current UTXO view, undoes only the detached suffix, then validates
the candidate suffix in order. A single short, validated equal-work suffix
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

### Incremental storage and rollback detection

The [database](dogego/testdata/node/dip360_db.go) uses DogeGo's existing
Pebble dependency in a fresh locked directory. For short branches a single synced batch
updates the changed block suffix, ordered pool slots, live coins, spent
coin undo records and generation metadata. The [store overlay](dogego/testdata/store/dip360_coins.go)
uses the pinned native coin key and value codecs in the same database.
A staged branch reads unchanged coins from its parent view. Its private writes and spent outpoints are
published only after the entire winning branch validates.

The [paged index](dogego/testdata/node/dip360_index.go) starts at
height 256. An earlier database upgrades on its next commit at or above
that height. Until then the v2 format compares the full row set, loads
all bodies and checks the receipt. A v1 database always replays.

Version 3 stores a directory of 256-block pages and 256 transaction-ID
shards. Each page entry commits to a block ID, canonical block and undo
rows, cumulative size and undo count. Each shard counts active transaction
occurrences by ID. An incremental commit updates changed coin outpoints,
the replaced suffix, affected pages and transaction-ID shards. A partial
page preserves its verified prefix. The receipt covers the directory,
generation, network, tip, ordered pool and sorted native coins including
their creation heights and coinbase flags. The Core compatibility digest
alone omits those maturity fields.

With an independent matching receipt, v3 loads the live coins and
11 recent bodies for the time window and rechecks the pool. A sparse
locator reads verified pages. A reorg loads old bodies and undo rows on
demand. Damage to cold history may surface only at first access. Without
the receipt the node replays the full history and compares derived coins,
undo and parent counts. Neither mode serves state before the receipt and
local floor checks finish. The fast path avoids a full history scan.
Height-indexed slots remain in memory.

### Streamed branches and recovery

For 16,384 or more incoming blocks, the [streaming path](dogego/testdata/node/dip360_stream.go)
validates at most 256 downloaded bodies at a time and retains 11 recent
bodies for median time. It replays any shared prefix from local storage.
A fixed-target tie cannot win, so the streaming path skips its bodies
until the competing chain extends. On a disconnect, unfinished batches
move to another peer advertising the same suffix. A failed block check
backs off the supplying peer, including after reassignment. A local
readback or storage error stops the owner.
It writes history, undo, pages, parent counts and coins to the inactive
key space, draining batches at 4 MiB. Metadata selects the original v4
layout or the prefixed v5 layout. Its version is covered by the receipt.
The node reads the staged rows back before switching metadata, replacing
the pool and deleting the old ranges in one synced batch. A failed fetch,
invalid fork or tie leaves the active branch selected. Plan for temporary
disk space for both branches.

During a stream the [candidate coin buffer](dogego/testdata/node/dip360_spill.go)
flushes at block boundaries once 4,096 distinct outpoints have changed
or the last block arrives. A single block can cross this threshold.
Logical coin and undo limits include previously flushed entries.
The next window looks up older coins in the inactive slot and checks
them against per-outpoint digests computed in memory. The final scan
requires exactly the expected set and canonical values. Full coin values
leave the buffer after each flush. The [compact index](dogego/testdata/node/dip360_compact.go)
keeps full outpoints and 32-byte commitments in sorted shards. It removes
old rows before inserting replacements so a full shard can exchange rows
in a single flush. Large shards grow in 64-entry steps.
Once the directory matches the live coins, the node drops the individual
outpoint commitments. Later lookups verify the entire affected bucket.
The archive verification pass builds parent ID partitions from bodies
authenticated against the staged pages, including their undo commitments.
Sorting and counting one partition at a time produces the same K rows as
the incremental writer, including repeated IDs and spent parents. Memory
still grows with height, live outpoints and transaction occurrences.

For incremental publication, the controller can send `advance` with one
loopback `Port` and a positive block `Limit`. From genesis the maximum is
1,001,000. After the first commit it is 4,096. The node stops collecting
headers at the limit and validates the selected blocks before committing
the extension as the active chain. The next request starts from the
committed tip. Repeat until the peer returns no new bodies. Keep the
latest successful receipt independently for restart, as for `sync`.
Losing an unacknowledged reply can leave that receipt stale. Never
substitute a value read from the node database. A divergent suffix is
rejected. Use normal `sync` for an atomic branch replacement.

An initial stream grows its validated ID prefix in the received header
buffer after each window has been fetched and matched. Only the connected
prefix is visible to validation. Delta updates allocate room for their
suffix when copying the active prefix.

The controller can send `checkpoint` with a loopback `Port` and a
`Limit` of 256 to 65,536 new bodies in multiples of 256. For long
suffixes the node returns `Paused` after syncing a complete window at
the limit, leaving the active receipt unchanged. If the branch ends
first, normal publication applies. A later `sync` or `checkpoint`
fetches fresh headers. Within the same process, `Continued` counts
previously validated suffix bodies retained in one unpublished candidate.
Continuation requires an unchanged active receipt, inactive slot, fork,
target height and verified header prefix. A different prefix or height
starts a new validation pass. Publication still checks all staged rows.
After process exit, only the untrusted disk cache survives. `Reused`
counts bodies validated again from disk, and `Requests` counts body
batches fetched from peers. Valid cached bodies need no second write.
Only explicitly paused windows are guaranteed flushed before a reply.
An abrupt exit can also leave usable earlier windows.

The [window checksum](dogego/testdata/node/dip360_resume.go) binds the
active receipt, start, ordered block IDs and canonical body hashes.
A missing or mismatched window is downloaded again. This is an
untrusted download cache. All proofs, signatures, commitments, coin
changes and contextual rules run again, including for cached bodies.
A failed contextual check invalidates the marker and rejects that
attempt. Only the last published receipt can authorize fast startup.
Successful publication drops cache markers and stale suffix rows.

On startup, an explicit `DIP360_REPAIR_COINS=1` requires a matching
independently held `DIP360_RECEIPT`, a single matching local floor and a
readable v4 or v5 database. Only the derived live coin rows are replaced.
The node checks history, undo, parent counts and pending payments by
replay, recomputes the coin directory and requires an exact match before
a single synced replacement. It then reads back all coin ranges. Allow
memory for replay and the full coin batch. Missing receipts, ambiguous
generations and damaged source rows stop recovery. Preserve the original
directory for diagnosis if replay or storage checks fail.

### Disk-backed active coins and incremental receipts

At height 4,096 or on a later commit, [v4](dogego/testdata/node/dip360_disk.go)
adds 2,048 contiguous ranges of native coin keys. The high 11 bits of
the transaction ID select the range. Its digest covers the range number,
ordered outpoints, canonical values, heights and coinbase flags. Each
range is limited to 8,192 rows and 16 MiB of values. The receipt commits
to all counts and digests in addition to the history and pool. Migration
computes the first directory from the verified coin view.

With a matching external receipt, v4 reads the directory and 11 bodies,
then resolves only the inputs required to recheck pending payments.
Each lookup verifies the entire selected range, including for absence.
A commit verifies and folds touched ranges and skips unchanged rows or
transient outputs. The node releases the staging cache after the commit.
Without a receipt, opening still replays history, compares native rows
and recomputes the directory. A wrong receipt stops recovery.

Ordinary status returns the receipt and coin count. The explicit
`stats` command streams all ranges for Core's `hash_serialized`, whose
preimage begins with the current tip. This full comparison is separate
from the incremental local receipt. No consensus digest changes.

The `audit` command starts one [background check](dogego/testdata/node/dip360_audit.go)
against a Pebble snapshot. It verifies metadata, pool, active coins,
parent counts, history pages, bodies and undo records. Status identifies
the audited height and receipt even when the live tip has advanced.
A detected error stops the node. Shutdown cancels and joins the reader.
The check verifies stored bytes against the pinned directory. It does
not replay scripts or repair a damaged database. Untouched damage can
remain latent until a lookup or audit.

A valid [v1 checkpoint](dogego/testdata/node/dip360_state.go) can seed a
fresh database once. It is never used to repair a damaged database.

A separately synced file beside the database holds the last receipt.
While a batch is in flight it records both possible complete states.
Before acknowledgement the node seals the new receipt alone. A partial
bootstrap, inconsistent data or missing companion file stops startup.
The test controller also keeps the last observed receipt outside the
node directory and supplies it on restart through `DIP360_RECEIPT`.
An exact match is required when supplied, including after pool-only
changes. A newer, unobserved commit can consequently require manual
reconciliation. The local file alone cannot detect rollback of both
copies. Losing all copies and the controller receipt looks like a fresh
start. This is a consistency check within the test harness, with no
hardware monotonic counter or protection against a compromised controller.
Files contain plaintext test data. Use a disposable private directory
on Linux or macOS.

If only the local companion file is missing, a one-time launch with
`DIP360_RESTORE_FLOOR=1` and the last independently retained
`DIP360_RECEIPT` can recover a v4 or v5 database. The node verifies the
metadata, pool and all indexed history, undo, parent and coin records
before installing a synced file without overwriting any existing path.
The file system must support hard links. Remove the flag on the next
launch. Missing or stale anchors, conflicting local files, failed audits
and simultaneous coin repair are rejected. This operation cannot decide
which state won if the controller missed the acknowledgement.

### Automatic polling and 1,024-block fork

The [scheduler](dogego/testdata/node/dip360_sync.go) accepts two to
four distinct loopback ports and polls eligible peers concurrently.
A transport failure skips one, two, then at most four ticks before
probing again. A successful connection clears the penalty. The controller
can replace ports during a follow session, preserving counters, the
committed tip and retry state for retained ports. Each continuation
requests headers after the last linked ID. A full 2,000-header page
requires a further request, even at the tip. Fixed-target length orders
candidate attempts. At equal height a competing suffix is checked before
a peer with no new headers. A validated tie is cached without changing
the active tip. Only peers reporting the same fork and complete
suffix share body requests. Workers fetch up to 16 bodies per short request or 64 per
streamed request. Two workers check independent proofs in a streamed
window. The owner applies transactions sequentially. A failed range can be retried on a surviving peer. Only the
owner stages validation and commits the winning branch. It waits for
each round, so a slow link can delay progress until its deadline.
No worker performs network discovery.

An [orphan queue](dogego/testdata/node/dip360_orphan.go) holds up to 16
unverified spends in memory only. Unknown parents can enter this path
through a peer announcement or the test controller's offer command.
The queue checks shape and conflicts, deduplicates by transaction ID
and uses DogeGo's expiry policy. Active transaction counts distinguish
spent parents from unknown ones without scanning history. Reorgs
subtract detached IDs. After an initial queue check, promotion follows
DogeGo's parent-to-child index in deterministic waves. Each wave also
rechecks siblings sharing a spent parent. Only fully
validated transactions reach the pool, relay path and database.

The test queues two descendants in reverse order, a duplicate, a
multi-input sibling with another missing parent and an invalid signature
on a separate spend. It checks promotion of valid descendants
and exclusion of the invalid spend. It then follows 1,023 new blocks to
height 1,086 and validates an equal-work competing suffix of 1,024 blocks.
The switch downloads one additional body, detaches 1,024 blocks and
writes 1,025 replacement rows. After the three surviving payments are
confirmed, both Core nodes and DogeGo must agree at height 1,088.
Forced restarts check offline recovery at heights 62, 1,086, 1,087 and
1,088 with no block downloads on reconnect.

### Five full pages and peer loss

After reconfirmation, Core generates 10,000 more blocks. Once the two
Core tips agree, the test requires five nonempty pages, two concurrent
body sources, 10,000 accepted downloads and 10,000 new block rows.
It checks both Core UTXO digests, kills and restarts DogeGo at 11,088,
stops one of two live Core peers and requires a new block from the
survivor without a controller switch. The harness replaces the missing
peer with a third node during the same session and extends again.
Another restart at 11,090 checks the spent and detached parent index and
duplicate behavior at orphan capacity. A payment from a persisted coin
and its child share a block. Check pool recovery, three native row changes,
a one-block reorg, reconfirmation and a further restart. Separate stream tests
interrupt a body batch and repeat a page across a continuation boundary.

### 100,000 and 1,000,000 blocks

A separate wallet-free Core Regtest fixture generates a single chain.
Its clock starts 1,600 seconds plus one fifth of the target height in
seconds behind wall time and advances one
second per five generated blocks at batch boundaries. This allows
median time to advance without exceeding Core's two-hour future limit.
Core returns to wall time before sync. These large fixtures, including the fork pair below,
disable the repeated debug block-index walk during generation. Core
still validates blocks and runs a level-4 check of the last 288 blocks.
The 10,000-block test retains Core's default index checks.

The standard test downloads 50 nonempty header pages over loopback.
Set `DIP360_MILLION=1` when running `check.sh` with `--relay` to also
generate one million blocks and download 500 nonempty header pages.
Allow extra time, disk space and memory for the candidate state. The
larger case runs separately from routine CI.
The controller compares tip, chainwork, coin count and serialized digest
with Core. After a forced exit, startup must read 11 bodies and replay
none. Appending one more block must write one body, one native coin and
update one coin bucket without loading more historical bodies. A second
restart checks the receipt before a full background integrity pass.
Read counters measure logical block-body loads, not physical disk I/O.

The standard [fork test](../regtest/dip360_stream_test.go) uses two
wallet-free, loopback Core nodes with distinct reward addresses and
independent branches of 16,384 and 16,385 blocks. Set `DIP360_DEEP_MILLION=1`
with `--relay` to increase those heights to 1,000,000 and 1,000,001.
The test compares tip, work, output count and UTXO digest after each
sync and forced restart, logs peak RSS of each DogeGo child on Linux
and macOS and checks that the shorter fork cannot roll back the winner.
This measures a fixed-target, coinbase-only workload on an isolated host.

The [mixed fixture](../regtest/dip360_mixed_test.go) starts with a
disposable Regtest wallet funding two native outputs. A separate
wallet-free Core node confirms one ML-DSA-44 and one ML-DSA-87 spend
every 512 blocks. Each payment consumes the prior output of its scheme.
The default 16,384-block run adds two same-block children at height
4,608. It pauses twice at 4,096-block intervals, checks in-process
continuation, then kills the verification process, resumes from disk,
compares the entire UTXO set with Core and forces a second restart. `DIP360_MIXED_MILLION=1` uses 1,000,000 blocks, 1,953
pairs and two pauses of 32,768 new bodies each. This is a sparse
payment workload.

Set `DIP360_DENSE=1` with `--relay` to add the [dense test](../regtest/dip360_dense_test.go).
After height 4,096, Core must confirm three ML-DSA-44 and three ML-DSA-87
payments in each of 2,048 consecutive blocks. These six linked payment
chains use all six transaction slots, six of eight inputs and 24 of 28
verification units per block. The generating Core node enforces
the extra limits. Its service bit differs from the standard v3 profile.
A second Core node accepts the serialized blocks through local RPC,
checks every tip and must match the first node's work and UTXO digest
before extending the chain and serving it over v3 P2P. No peer advertises
unsupported limits. The test checks all 12,288 transaction IDs. It advances through five
checkpoints with two forced restarts before publication, checks the UTXO
digest against Core at 16,384, and restarts again without replay.
All limits and results apply only to these isolated experimental builds.

The [burst test](../regtest/dip360_bursts_test.go) uses standard v3
and four runs of 16 consecutive six-payment blocks in a 16,384-block
chain. With `DIP360_BURST_MILLION=1`, it generates one million blocks.
The last 1,024 blocks of each 125,000-block segment carry three ML-DSA-44
and three ML-DSA-87 spends each, for 49,152 payments in 8,192 dense blocks.
Core checks inclusion and runs level-four verification over each dense
window. The follower uses two Go workers and a 384 MiB Go runtime memory
target, which does not cap process RSS. It publishes through 999,488,
then adds 256 blocks twice. The small run uses two eight-block deltas.
Each commit is followed by a forced process exit and independent receipt
reopen. The test checks zero replay, exact download and write counts,
an idle retry, and agreement with Core on the tip, work and UTXO set.

The dense fork test builds two independent branches with the same
payment schedule and extends the second by one block. It pauses the
replacement after 4,096 bodies, kills the follower and removes the active
local floor from its directory. On recovery the original tip and UTXO
digest must still match. The node revalidates the cached replacement
bodies, switches branches and rejects the old shorter chain. By default
the test detaches 16,384 blocks. Set `DIP360_BURST_REORG_MILLION=1` to
detach 1,000,000 blocks with 49,152 payments on each branch. The follower
uses a 288 MiB Go runtime target. The standalone experimental peer sets
GOGC to 40 at runtime targets of 288 MiB or less, unless the caller has
set GOGC explicitly in the peer environment. The isolated test controller
starts the peer with a clean environment and does not forward shell GOGC.
This trades additional collections for less transient
heap. It leaves the memory limit and the imported node package unchanged.
Compare peak RSS and elapsed time on the same branch and host. Neither
the soft target nor this collection policy guarantees an RSS ceiling.
Allow disk space for both full branches and the follower's staging database.

Set `DIP360_SOAK=1` for an additional hour with three local Core peers.
They start from 4,096 shared blocks to exercise disk-backed state.
Each round rotates the only available source, checks one new block and
catches up the other two peers. Every tenth round interrupts all sources.
Every twentieth round forces a DogeGo restart. The test requires at least
60 rounds, six full outages, three restarts and final agreement with all
three peers. `DIP360_SOAK=2` runs for two hours, doubles the minimum
counts and requires a confirmed pair of native payments every round.
Starting with the first outage, it also kills and restarts the follower
every 40 rounds with all sources unavailable. The new process must see
the outage again without changing the receipt before service resumes.
With `DIP360_SOAK=3` the run lasts three hours, requires at least 180
rounds and restores a missing floor from a separately saved receipt
during each offline restart. The controller uses disposable files.
These tests cover process termination and file loss on isolated Regtest.
They do not simulate a power failure or loss of the controller anchor.

The [chain rules](dogego/testdata/node/dip360_chain.go) cover at most
1,001,000 blocks after genesis, 768 MiB of active canonical blocks, 256 KiB
and 32 transactions per block, 28 native units per block and 32 pool
entries. The database allows up to 2,097,152 combined coin and undo rows. The first 19
blocks use direct scrypt proofs. From height 20 the only AuxPoW layout
is Core Regtest's generated single-parent coinbase with empty branches.
The target is fixed at `0x207fffff`. Rewards halve at 150-block intervals
through height 750, then become 10,000 coins at height 900. Funding
uses P2PKH, 60-block maturity, final sequences and zero locktime. Only
the DIP-360 profile supports unconfirmed parents. General merge mining,
production relay policy and public-network operation remain out of scope.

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
