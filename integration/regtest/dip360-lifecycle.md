# Native wallet discovery, payment policy and recovery

These RPCs extend the [encrypted HD experiment](README.md#deterministic-native-witness-wallet-on-regtest).
Use only disposable coins, a synced, unpruned native Regtest node and a
single active copy of the wallet. No network activation or key conversion
is implied. Recreate any payment previews from earlier versions.

## Reconstruct an account

Add `-pqdip360dynamic=1` to the wallet flags to grow beyond 16 addresses.
This local wallet flag requires no peer changes. Without it, the original
16 paths per branch remain visible. Switching it off can hide higher paths.
Keep version, account numbers, issued counts, outstanding plans and wallet
backups private. Take a backup after initialization and refresh it after
issuing addresses or changing reservations.

* `getnewdip360hdrecipient account` returns an address, script, recipient
  ID and index after a synchronous database commit. It skips all 16 original
  explicit receive paths, including unpublished paths. Use
  `getdip360hdrecipient account branch index` to look up the original
  addresses or a higher path that has already been recorded.
* `getdip360hdbalance account` scans active history and the mempool, then
  derives until 16 consecutive unused paths or the limit of 128 per branch.
  Spent and pending outputs count towards discovery. Only confirmed
  non-coinbase outputs count towards balance. The reported scan depths
  and next indices are counts from zero. A bounded scan can miss funds
  after an unused gap. Index 128 means the branch is exhausted.
* `recoverdip360hd account receive_count change_count` takes trusted
  exclusive lower bounds for the next indices. For example, if the last
  issued receive index was 42 and change index was 19, supply 43 and 20.
  It searches from these floors and durably consumes the discovered
  prefixes. Lower counts cannot reopen a recorded path. Overestimates
  permanently consume slots. Check the account and counts before use.
  Resolve outstanding plans and compare active history before any send.

The node reads new blocks under the chain lock. The existing 4,096-block
and 64 MiB limits still apply. By default there is a 100,000 matching-version output
history cap and a 10,000 available coin cap. At send, the dynamic wallet
records the entire change prefix before broadcast. Reorgs, failed relay
and restart do not erase it. A stale backup cannot infer an unpublished,
orphaned or dropped address beyond its records. Supply trusted counts or
keep that copy offline. Restoring a prefix does not restore missing holds.

## Quote fees and manage inputs

The third argument of `plandip360payment`, `reservedip360payment` and
`senddip360hdpayment` accepts an explicit integer fee as before, or an
object such as `{"max_fee_koinu":100000000}` for an automatic quote.
Review the ordered recipients, independently verified recipient IDs,
selected inputs, change address, fee, virtual size and tip.

The quote uses the largest of Core's wallet minimum, relay minimum,
configured pay rate and rolling mempool minimum, in koinu per 1,000
virtual bytes. It is a local policy floor, not a confirmation forecast.
For n inputs and m outputs including change, stripped size is
`10 + 41*n + 43*m` bytes. Add `ceil((2 + 3742*n)/4)` virtual bytes
for the fixed native ML-DSA-44 witnesses and marker/flag. Round the fee
up to integer koinu. Recalculate for change, reject dust and never exceed
the caller cap or wallet maximum. Explicit fees report a zero quote rate.
Core checks both signed wire size and virtual size before submission.

By default `selection` in the preview is `exact_first`. To prioritize fewer
signatures, request an automatic quote with
`{"max_fee_koinu":100000000,"selection":"fewest_inputs"}`. The planner
checks every single coin and can stop before the subset search when a
single input works. Otherwise the existing eight-input and 4,096-visit
bounds apply. The best candidate found can still miss the global optimum.
For equal input counts it prefers no change, then smaller change. Consider
the privacy and future spending cost of a new change output. An exact
match remains usable when no new change path is available. The opt-in
mode is bound to the plan ID even for identical transaction bytes.

`signature_bytes` counts the 2,420-byte signatures. `witness_bytes`
counts all stacks and the two shared marker/flag bytes. No signature is
truncated or shared. In the [same-payment test](dip360_accounts_test.go),
two exact inputs cost 2,007 vB. One larger input with change costs 1,073
vB. The test signs and independently verifies both alternatives on separate
disposable chains. Actual savings depend on the available coins and fee rate.

1. Preview using `plandip360payment account recipients fee_koinu`.
   A preview alone holds nothing. The local v2 plan ID binds the exact
   transaction, input values and paths, account, tip, fee policy and
   per-input release markers.
2. Optionally call `reservedip360payment account recipients fee_koinu plan_id`
   with the same arguments. It synchronously claims all selected inputs
   together. Four arguments create an indefinite reservation. The wallet stores keyed identifiers
   instead of raw outpoints and plan IDs. Save the plan ID for cancellation.
   `reserved_koinu` reports held inputs that would otherwise be available.
   This does not lock the chain, another wallet copy or a future change path.
3. Send with `senddip360hdpayment account recipients fee_koinu plan_id`.
   The node replans under lock and refuses a changed tip, fee policy,
   input set or change path. A competing payment can stale a reservation.
   For indefinite reservations, admission releases the hold and hands input
   exclusion to the mempool. There is no automatic post-broadcast hold
   after eviction or a chain reorganization.
4. Use `releasedip360payment account plan_id` to cancel a stale or unused
   hold. After failure or interruption, check both chain and mempool
   before cancellation or retry. A failed relay can burn a change path
   while leaving the input hold intact. Release invalidates previews
   using these inputs. Another process with an earlier backup cannot
   reconstruct later cancellations.

The [lifecycle test](dip360_lifecycle_test.go) covers an older backup,
a gap beyond the initial scan, both kinds of restart, reserved balance,
cancellation, quote and cap checks, live relay and undoing a mined block.

## Optional encrypted address index

With dynamic discovery enabled, unlock the wallet and use
`indexdip360hd account` to build or replace a fixed page covering both
128-path branches. Its 256 programs and keyed root/account binding use
the existing authenticated wallet wrapper in a separate version-specific
slot. The database key is opaque. Page presence and update timing remain
observable. Account numbers, balances, txids and issuance counters are
absent from the page.

The balance RPC reports `indexed` and the number of uncached program
`derivations`. The 16-path gap rule is unchanged. Every query checks the active
chain, mempool and locks. Input and change scripts are independently
derived before signing. A damaged page blocks discovery and selection.
Use `cleardip360index account` to discard just the page, then check uncached
discovery and rebuild it. Issuance marks, reservations and keys are separate.
An index cannot repair a stale backup or replace trusted recovery counts.

## Block-based reservations

With dynamic discovery enabled, an optional fifth argument to
`reservedip360payment` sets a lifetime of 1–144 blocks from the reviewed
tip. Keep the plan ID. The record includes the public anchor hash, height
and lifetime. This leaks approximate timing. Use a single writer and
resolve timed records before downgrading the wallet.

* `reconciledip360payment account plan_id` checks an outstanding record.
  It reports `indefinite`, `active` or `reorg_review`. An orphaned anchor
  freezes automatic expiry and spending. Wait for that branch to return
  or independently check both branches and the mempool before cancellation.
* At or beyond the deadline on a descendant branch, reconciliation returns
  `expired` and atomically releases all inputs, rotating their plan markers.
  Later lookups return unknown. Scans, including balance and preview, also
  reap expired holds across native accounts. These operations can
  write wallet state. An observed release survives a chain rewind. There
  is no background timer or assumption about unobserved historical tips.
* Timed holds survive admission. If inputs return before expiry they stay
  protected even if the disconnected payment is absent from the mempool.
  A scan also retires expired records for spent or pending inputs.
  A hold never extends validity of the original tip-bound preview.
  Releasing it cannot cancel an already signed transaction.

The [node tests](dip360_index_test.go) cover restart, corrupt-page recovery,
expiry, anchor loss, a disconnected payment, 10,000 available outputs on
16 programs and rejection at 10,001 in default mode. They compare exact balances and plans
and report local timings without a machine-specific speed requirement.

## Incremental block index and larger inventories

The native wallet retains a process-local vector of active block hashes,
cumulative resource counts and public native script matches. Each scan
walks back to a common hash and reads only the missing suffix. The balance
RPC reports `blocks_read` and `disconnected` for that scan. By default, a restart
rebuilds this public index. The encrypted address page remains on disk.
No cached match establishes ownership, an unspent balance or a safe send.
The wallet always rebuilds its mempool view and checks the current UTXO
set and locks. A warm scan still processes the matches in memory.

Add `-pqdip360scale=1` alongside `-pqdip360dynamic=1` for the larger
Regtest experiment. This raises the native spendable limit to 100,000
and the matching-version history limit to 200,000 including pending
outputs. The 4,096-block, 64 MiB and eight-input payment limits stay in
force. An over-limit request fails without returning a partial balance.
The large fixture exercises 50 transactions of 2,000 outputs on 16 scripts,
cold and warm scans, restart, stable selection, rejection at 100,001 and
disconnect recovery. These are local wallet limits only.

## Reservation consistency and security review

Before selection, the wallet reads both the plan and input-lock namespaces
and verifies a one-to-one mapping of tokens to their expected owners. It
closes the cursors before retiring expired plans. A sweep commits groups of up to 64 plans,
including the corresponding input epoch updates, in synchronous transactions.
The field `expiry_commits` counts these transactions. A failure aborts the
current group. Earlier groups remain committed. Rescan before retrying. The balance field `expired_plans`
counts plans retired by that scan across the wallet. An unexpired,
indefinite or orphan-anchored reservation remains held. The bound is
4,096 native reservations per wallet. At the limit, cancel or reconcile
existing plans before reserving more. An older wallet beyond this bound
must first reduce its outstanding count by ID.

The [chain and integrity tests](dip360_chain_test.go) replace blocks at
equal height and extend the alternate branch beyond the deadline. They
also damage each direction of the reservation mapping in separate synthetic
backups. Inconsistent links stop discovery and planning. Restore a trusted
copy and reconcile independently before spending. This check cannot detect
a coordinated rewrite of both namespaces or rollback of the entire wallet.
It does not authenticate the public block database. Keep private backups,
receipt storage and RPC access protected. Large scans and synchronous
cleanup hold node locks and can delay other requests.

## Durable public matches and asynchronous scans

On a disposable dynamic wallet, add `-pqdip360persist=1` to opt in.
Each indexed height has a separate authenticated wallet record. The wallet
wrapper binds the native version and height through disjoint wrapping slots.
The encrypted record carries the block hash, resource counts and **all**
matching native programs and public outpoints for the selected version.
No account membership, private keys, unconfirmed outputs or spendability
decisions are stored in these records. Heights, ciphertext sizes and write
timing remain observable. Old off-chain entries can remain until replaced
or cleared. Account address pages and input locks use separate namespaces.

On restart the scanner authenticates records, compares each hash with the
active chain and reapplies cumulative resource limits. Missing records and
fork mismatches require a disk block read. Invalid ciphertext stops the
scan. `blocks_restored` counts accepted records and `blocks_read` counts
block reads. Index updates use the wallet database's normal write policy.
A power loss may lose recent cache writes. The node needs its full local
block files to rebuild missing data. Never use a cached result to authorize
a transfer.

* Unlock and call `startdip360scan account`. It returns an opaque handle.
  One worker per process refreshes the shared public index in slices of
  16 blocks, releasing node locks between slices. The final balance scan
  still takes chain, wallet and mempool locks and can retire expired holds.
* Alternatively pass an array of one to eight distinct unsigned account
  numbers, for example `startdip360scan [11,7,9]` over JSON-RPC. The worker
  shares one history, mempool view and reservation sweep at one tip. It
  processes accounts sequentially under the final locks. Larger batches
  can hold those locks longer. Only complete results include an ordered
  `balances_koinu` array. Keep the request order locally. A scalar request
  still returns `confirmed_koinu`. Failure or cancellation publishes no
  partial balances. A completed sweep is not undone.
* Poll `getdip360scan handle`. Only a completed job exposes a tip hash and
  confirmed balance snapshot. It can become stale immediately. Recheck the
  tip, spendability and payment preview before use. Startup, wallet lock,
  a new scan or clearing the cache invalidates old handles.
* `canceldip360scan handle` requests cooperative cancellation. An already
  completed result can win the race. A cancelled job never rolls back
  completed cache writes or reservation expiry. Wait for a terminal state
  before clearing the index. RPC shutdown cancels and joins the worker.
* After inspecting any database failure, `cleardip360blocks` discards the
  selected version's public block cache only. Each transaction covers at most
  64 heights. If clearing fails, earlier batches stay deleted. Retry the clear
  after resolving the error. The operation leaves issued addresses,
  key material, address pages and reservations intact.

The [persistence test](dip360_durable_test.go) covers clean and forced
restart, a different branch at the same height, lock invalidation, damaged
records, explicit rebuild and grouped expiry (including 129 timed holds and one
indefinite hold across restart). The [three-node test](dip360_soak_test.go)
rotates the sender, recipient and miner over loopback P2P links and checks
nine balances across three nodes and mempool convergence after every block.
It requotes the fee before each transfer, rotates accounts every three
payments, and clears one node's block cache every 40 rounds. Set
`DOGEPQ_DIP360_SOAK=extended` and `-timeout=32m` to run for at least 20 minutes.
The default runs three rounds. With DOGECOIND_NATIVE_WALLET set to the
wallet-enabled overlay, use the following for at least 15 minutes of
sustained exercise after funding. Each round has a four-second minimum.
This measures continuity and correctness, not peak throughput.

```sh
DOGEPQ_DIP360_SOAK=1 go test -race -count=1 -timeout=26m -v -run '^TestDIP360Soak$' ./integration/regtest
```
