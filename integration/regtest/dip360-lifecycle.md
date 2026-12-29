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

The scan reads each active block once under lock. The existing 4,096-block
and 64 MiB limits still apply. There is a 100,000 matching-version output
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
Core checks the signed virtual size and decides mempool admission.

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
`derivations`. The 16-path gap rule is unchanged. Every query still reads
active blocks, mempool and locks. Input and change scripts are independently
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
  reap expired holds on otherwise spendable inputs. These operations can
  write wallet state. An observed release survives a chain rewind. There
  is no background timer or assumption about unobserved historical tips.
* Timed holds survive admission. If inputs return before expiry they stay
  protected even if the disconnected payment is absent from the mempool.
  Reconcile by ID to retire a spent or mempool reservation at expiry.
  A hold never extends validity of the original tip-bound preview.
  Releasing it cannot cancel an already signed transaction.

The [node tests](dip360_index_test.go) cover restart, corrupt-page recovery,
expiry, anchor loss, a disconnected payment, 10,000 available outputs on
16 programs and rejection at 10,001. They compare exact balances and plans
and report local timings without a machine-specific speed requirement.
