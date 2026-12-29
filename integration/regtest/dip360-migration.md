# From a historical P2PKH wallet to a native Regtest account

This opt-in [planner](../../pkg/migration/dip360.go) handles a single confirmed
Regtest P2PKH output and always keeps a positive legacy change output. Only
use disposable test coins. It does not convert private keys, sweep accounts,
activate a network rule or implement the separate commit/reveal protocol.

1. Back up both encrypted wallets, taking the destination backup after native
   initialization. Restore a copy and compare the selected native address,
   script and independently confirmed recipient ID before moving funds.
2. Build a NativeMigration from a trusted Regtest node's tip, listunspent
   row and selected witness version. Verify the fresh change address belongs
   to the legacy wallet. The library checks its format and separation from
   the selected source. It cannot establish ownership or historical freshness.
3. Review PreviewDIP360Regtest, including both amounts and the explicit fee.
   This fixture caps the fee at one DOGE and requires at least 0.01 DOGE
   per output. Read the tip and unspent row again. Pass the approved plan
   ID to UnsignedDIP360Regtest. A different tip or changed payment requires
   fresh review. Keep snapshots, signatures and backups private.
4. Sign in the existing wallet. Call VerifyDIP360Regtest with a current
   snapshot before submitting through a native node. This checks the
   legacy SIGHASH_ALL signature, output bytes and txid. The planner never
   broadcasts and cannot prevent a competing spend. Check chain and
   mempool state before any retry.
5. Confirm both outputs after mining. A stripped block can show the
   original wallet its change. It cannot prove native witness validation.
   On rollback recheck the original input, destination and retained output.

[TestDIP360LegacyMigration](dip360_migration_test.go) uses Core 1.14.6
when DOGECOIND_HISTORICAL is supplied, otherwise the stock wallet binary.
The Linux runner supplies the pinned historical binary. The legacy wallet
signs a second transaction spending its retained output without broadcasting
it. A restored native wallet spends the migrated output and Go independently
verifies that witness. Stock Core receives only stripped blocks via RPC.

## Sequential batches and private recovery

For an explicitly selected inventory, PlanDIP360Regtest sorts outpoints
and partitions up to 256 inputs into at most 32 groups of 1–8. Each needs a
distinct verified recipient and fresh wallet-owned legacy change address.
Review the original tip, all recipients, change and per-group fees together.
Unlike a single transfer, the initial tip identifies the reviewed inventory.
Check that it remains on the active branch as the chain advances.

Use StartDIP360Regtest to initialize observations. Append the unsigned
checkpoint with JournalDIP360Regtest, a separate random 32-byte key, and
two private 0700 directories for records and independent receipts. Keep
the plan ID, key and receipts outside the journal's rollback domain. Use
Head "empty" once and "anchored" thereafter. The AES-GCM records have a
distinct domain and bind the plan, sequence and previous digest. Use
ResumeDIP360Regtest in memory. Never log checkpoints or signed bytes.

Refresh all observations from a trusted node before each action. Pass the
exact remaining selected rows to NextDIP360Regtest. Sign only the returned
group in the legacy wallet. Append and authenticate its signed bytes and
txid before relay. Recheck node state and record confirmation before
advancing. Never replace a recorded signature. Stop for missing inputs,
a disconnected payment, conflicting views or incomplete receipts. Reconcile
independently after an interrupted append or relay. There is no automatic
rebroadcast. A copied or rolled-back pair of stores, a dishonest node or a
concurrent spend cannot be detected by the journal alone. Back up both
wallets separately. The [node test](dip360_batches_test.go) exercises a
two-group cycle, reopening the encrypted log at every step.

## Opt-in execution and restart

Use [ExecuteDIP360Regtest](../../pkg/migration/dip360_execute.go) only with
a separately approved plan, the initial anchored record and a single writer.
Provide three local callbacks. Observe must read one consistent Regtest view,
including the active hash at the original inventory height, the current tip,
the exact selected unspent rows after mempool exclusions, and depth and
pool membership for every requested transaction in order. Check the backup
and ownership of every change address independently. Sign must only sign
the provided bytes in the existing wallet. Submit may send once to the
native node. Disable retries and do not log callback arguments.

The driver verifies the signature and publishes the signed checkpoint
against its expected parent. It rereads the journal and receipts, checks
the tip and inputs again and only then submits. Call again on a tip change
or restart. A confirmed prefix allows the next group to progress. Waiting
normally indicates an observed mempool transaction. Complete is relative
to the current chain. A lost confirmation stops automatic advancement.

### Reconcile a missing reply

When Submit returns an empty ID or a transport error without a contradictory
ID, a live executor makes at most one extra observation. It reopens the
exact signed checkpoint and independent receipts under the same locks.
It accepts only the expected transaction in the pool or confirmed on the
active chain, with consistent input states across all groups. A wrong
nonempty acknowledgement stops without an automatic lookup. Cancellation,
an unknown signature, missing inputs, reorg or unavailable evidence cannot
authorize another submission. Errors after submission return
`ErrSubmissionUnknown`. Inspect both stores and node state.

No new group is signed during this recovery pass. If the transaction was
already mined and more groups remain, Waiting requests a fresh pass on
the next poll or explicit notification. Notify a zero-poll job even if
the tip has not advanced. A fully confirmed plan returns Complete.

For observation without signing or submission use
`ReconcileDIP360Regtest(ctx, request, key, observe)`. This operation
takes both writer locks and may append authenticated changes, including
loss of confirmation. It has no signing or broadcast callback. Repeating
identical evidence does not grow the journal. Recheck the approved
inventory and change ownership before starting or resuming execution.

After a timeout, lost reply, cancellation or process exit, check the journal
and node before doing anything else. A known transaction is reconciled
without replay. An unseen signed transaction requires independent review.
There is no atomic commit spanning the node and the filesystem. A crash
before durable publication can require signing again, so the signer must
never broadcast. A journal or receipt failure requires separate inspection.
Stop at the existing 256-record or 128 MiB journal limits. Keep the approved
plan and receipts independently protected against rollback.

The [executor test](dip360_execute_test.go) exercises three groups, lost
acknowledgement after admission, an incorrect acknowledgement, a disconnect,
idempotent observation and cancellation after signing.

## Background execution

[StartDIP360Job](../../pkg/migration/dip360_job.go) starts the same approved
execution loop in a goroutine. Use a cancellable context, one trusted driver
per plan and one writer across all machines. The process guard rejects a
second job or direct executor for the same plan, including while waiting
for confirmations. Callbacks must have deadlines and honor
cancellation. Never call a blocking wait on the job from its own callbacks.

The first pass starts immediately. Notify after both nodes have caught up.
Notifications coalesce. A zero interval disables polling. Otherwise the
minimum is one second, measured from the end of each pass. Status exposes
only the last successful progress, counters, running/finished flags and sanitized
errors. A snapshot can go stale. Any error, including an uncertain relay,
ends the job without a retry. Wait for Done and inspect Status before
taking further action.

Stop requests cancellation. Wait for Done before locking the signer or
closing connections. In-flight callbacks must return first. A signed
checkpoint may still be committed after cancellation. The worker clears
its own journal key copy on exit. Protect the caller's copy separately.
After restart explicitly start a new job with the approved ID, key and
anchored stores. No restarted job may infer permission to resubmit an
unseen signed transaction.

### Recover after a worker exits

Use stable, dedicated private directories (0700) on local filesystems with
working advisory directory locks. The executor, background job, manual
append and pinned receipt enrollment take nonblocking exclusive locks on
both directories. The job keeps both while waiting. A competing writer
returns `ErrNativeBusy` before observing or signing. Exiting the process
releases its locks without deleting or trusting any files. An ordinary
anchored read does not claim ownership and may fail during a publication.

The lock implementation targets Linux, macOS and BSD systems with flock.
On unsupported systems writer claims fail closed. Never move or replace
the directories while in use. Advisory locks cannot coordinate unmodified
older clients, independent copies of both stores, remote signers, or
different plans spending the same inputs.

1. Stop the previous writer. Independently reconcile the approved plan,
   signer, wallet backups, receipts and chain before restarting. Keep the
   key outside both stores. Do not copy, truncate or repair files merely
   to make a job start.
2. Reopen with `ResumeDIP360Regtest` and the original approved ID and
   key. Stop on missing or divergent records. Resolve any unknown signed
   transaction before proceeding.
3. Explicitly start a fresh job with the same anchored stores and a live
   driver. It revalidates the checkpoint under both locks and observes
   the current node. An admitted transaction waits for confirmation.
   Only the remaining unsigned groups may be signed.

The [process test](dip360_process_test.go) terminates a child after real
Core admission but before acknowledgement. The [parent](dip360_job_test.go)
reopens the signed checkpoint and finishes the two groups with exactly two
signatures and two submissions. No wallet passphrase or RPC access goes to
the child.

### Persist and resume observation without a signer

Use `StartDIP360Reconciler` with the same anchored request, key, trusted
live observer and optional poll interval. It accepts no signing or submission
callback. It owns both writer locks, observes immediately and waits only
while an admitted payment needs confirmation. Notify it after the nodes
synchronize or allow it to poll. An unsigned suffix, completion or any
error ends the monitor. Check the error before interpreting progress.
Only a separate decision to start an executor can advance unsigned groups.

The authenticated checkpoint and independent receipts are the persistent
state. Changes to admission, input availability and confirmation evidence
are recorded before a successful pass is reported. Repeated identical
observations consume no records. Pass counters, errors, notifications and
timers are process-local. A supervisor must explicitly reopen the stores
and restart observation after exit. There is no on-disk job queue or saved
signing authority.

`SavedDIP360Progress` replays the anchored stores offline. It returns
aggregate counts and flags without identifiers or transaction bytes. Treat
them as historical evidence only. An interrupted publication can require
independent receipt reconciliation. An unseen signature, missing input or
lost confirmation requires review. Never infer permission to sign or relay
from saved progress. A live observation is still necessary after restart.

The process test also terminates a second child after it persists admission.
The next monitor polls across confirmation, stops before the unsigned
suffix and leaves the original two-signature, two-submission total intact.

### Compressed historical archives

`ArchiveDIP360Regtest(request, key, directory)` takes the same two writer
locks as execution. Use an anchored read request and an empty, private
0700 directory outside both live stores. Export validates the complete
journal, transitions and independent receipts before publishing one
non-replacing 0600 file, `history.dpqz`. Check the returned head against
the expected source head and keep that pin independently of the file.
Do not archive with an untrusted writer or expose archive lengths to
untrusted input providers. Compressed size can reveal similarities.

`InspectDIP360Archive(directory, planID, head, key)` authenticates the
entire file before decompression, then validates each original snapshot
and transition in sequence. It reports historical progress and review
barriers without returning addresses or signed bytes. The head is an
external binding to the source at export time. Inspection cannot prove
that the live stores have not advanced since export. An older archive
requires its own matching pin.

The local v1 payload starts with a big-endian uint32 record count, then
one zlib stream of big-endian uint32 lengths and exact snapshot bytes.
Counts, individual sizes and expanded totals retain the journal limits.
Reject a missing checksum, trailing data or additional streams. The
sealed file is limited to 129 MiB. Derive a separate 32-byte key with
HKDF-SHA256 using the journal key, decoded plan ID as salt and
`dogecoin-pq:dip360-archive-key:v1` followed by a zero byte as info.
AES-256-GCM with a random nonce authenticates the payload with
`dogecoin-pq:dip360-archive:v1`, a zero byte, decoded plan ID and
decoded source head as associated data. The file holds the nonce,
ciphertext and tag. No live journal format changes.

Keep both original stores and the key. This historical audit copy does
not include live receipts, restore signing authority, free live storage
or reset the journal limits. Never delete or prune the originals on
the strength of an archive. A publication error can leave a complete
file after linking. Inspect it before any retry in a fresh directory.
