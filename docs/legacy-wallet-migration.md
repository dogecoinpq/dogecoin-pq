# Keeping legacy wallets usable during migration

A holder should be able to restore an old backup, keep spending ordinary
outputs and move selected coins when ready. This experiment uses synthetic
Regtest coins. It proposes no expiry, freeze, automatic sweep or reassignment
of legacy balances.

## User path and acceptance criteria

1. **Recover before moving funds.** Verify the legacy backup can recover
   ownership and sign a spend. Identify reused keys and classify watch-only,
   multisig and hardware-backed outputs separately. Never ask users to paste
   an old private key into a migration service.
2. **Prepare the destination independently.** A new wallet needs its own
   recoverable signing material. Verify a restore and a test spend to a fresh
   destination before migrating a balance. A legacy backup cannot regenerate
   an independently generated ML-DSA key.
3. **Offer an explicit partial transfer.** Display the selected outpoints,
   destination commitments, fee, change amount and change owner. Retain a
   fresh legacy change output only when the user chooses it. Label that
   remainder as still subject to legacy rules. Stop if the signer cannot
   display and verify the destination or if network policy rejects it.
4. **Reconcile confirmations.** Track the old outpoint, new outpoint and
   change together. On a reorg, return to pending and reconcile chain and
   mempool before retrying. Keep both backups. Confirmed migration is a
   spend, with no automatic reversal or legacy-only recovery of the new output.

## What the Regtest harness checks

[Run the Core tests](../integration/regtest/README.md#legacy-wallet-and-fork-controls).
The stock 1.14.9 wallet receives a P2PKH coinbase. After maturity the harness
uses Core's backup RPC, restores the copy in another empty data directory and
replays the chain. The restored wallet signs a two-output transaction built
by the harness. It spends 500,000 synthetic DOGE into a 499,989 DOGE dual
output and 10 DOGE of fresh P2PKH change with a 1 DOGE test fee. The fee is
a fixture value. The original wallet never signs for the restored one.

Both nodes check the resulting outputs. The upgraded node disconnects the
migration block, checks that the original coin returned and both outputs
disappeared from the confirmed UTXO set, then reconsiders the block. The
restored wallet spends its change. The new signer spends the migrated coin
under both signatures to a fresh dual output. Both transactions must confirm
on both nodes. The separate peer test checks a rule disagreement over P2P
and convergence on a longer valid branch.

## Encrypted historical backup

The Linux harness also uses the checksum-pinned [Core 1.14.6 release](https://github.com/dogecoin/dogecoin/releases/tag/v1.14.6).
It creates two disposable addresses, encrypts the wallet with a fresh random
passphrase and waits for Core to exit before copying the closed database.
Only then does a separate 1.14.9 node mine to the saved receive address.
A fresh 1.14.9 wallet restores the copy and replays the blocks. Signing
while locked must fail. The harness checks rejection of an incorrect
passphrase and confirms that a legacy message signature verifies only for
the original message. It signs the migration, locks the wallet again and
later unlocks it to spend ordinary change. The harness never accepts a
user wallet or exports a private key. The old binary runs on loopback with
peer discovery and outbound peer connections disabled.

## Limits

An external builder supplies the experimental script. Raw signing proves
neither safe display by the old wallet UI nor a production migration workflow.
The harness restores the new destination from a separate [encrypted account snapshot](DIP-PQ-0005-wallet-derivation-and-recovery.md). It exercises unencrypted 1.14.9 and encrypted 1.14.6 fixtures with one legacy
script type under permissive Regtest policy. Hardware devices, other wallet
formats, multi-party policies, fee selection and
standard network relay require separate tests.

The first spend remains authorized by ordinary ECDSA. It reveals the legacy
public key and provides no new protection while awaiting confirmation.
[DPQ1](DIP-PQ-0002-commit-reveal-migration.md) remains an offline intent
experiment. The test grants no priority to commitments. Any deployment also
needs activation coordination, independent review and a recovery plan for
owners who cannot upgrade promptly.

## Offline batch planner for disposable Regtest wallets

Run `dogepq plan-regtest -fee-koinu 100000000 -batch-size 1 < inventory.local.json`
on a trusted machine. This example fee is per transaction, for the fixture
only. The command reads at most 4 MiB from stdin. It never contacts Core,
unlocks a wallet, signs, broadcasts or changes a backup. Keep both input and
output private. They link addresses, amounts and outpoints. Do not send
wallet files, passwords, seeds or labels to a service.

Build the inventory locally with three fields.

- Set `chain` to `regtest` only after checking the local chain. This label is
  a declaration. An offline tool cannot authenticate the chain.
- Put a selected subset of Core 1.14.9 `listunspent` rows in `unspent`
  (1 to 4096). Use Core's exact decimal amounts, without floating point
  conversion. Each eligible row must be confirmed, spendable and solvable,
  with a Regtest P2PKH address matching the locking script. Unavailable,
  unsafe, pending and unsupported rows are counted separately. Duplicate
  outpoints invalidate the inventory. Do not combine unrelated owners.
- Supply one entry in `targets` per batch in sorted txid and numeric vout
  order. Each entry needs a fresh 68-byte [dual script](regtest-dual-spend.md)
  as hex in `dual_script`. Verify both commitments from an independently
  restored wallet. For partial migration set positive `keep_koinu` and a
  fresh wallet-owned `change_address`. To omit change explicitly set
  `full_batch` to true. A script or address passing structural validation
  does not establish ownership, freshness outside this inventory or backup
  recoverability.

The planner groups up to 1–8 inputs per batch (default 1). It reports the
selected inputs, exact transfer, legacy change, fee and unsigned v2 hex.
Review every row and keep the plan ID independently. Before signing, repeat
with a fresh snapshot and `-expect <plan-id>`. The ID uses SHA-256 over
`dogecoin-pq:regtest-plan:v1`, a zero byte and the compact Go JSON encoding
of the ordered batches. It detects changes in the proposed transactions
and their input values. Confirmation depth and skipped rows are excluded.
It is neither an authorization nor evidence of a live UTXO. Reconcile
transactions against Core after any interruption or reorg, remove already
used destinations and review a new plan before continuing. Never blindly
retry. Check maturity, fee policy and every prevout with the signer.
The historical integration test compares the generated bytes with an
independent builder before the restored Core wallet signs them.

## Restart and reorg reconciliation

Keep the original inventory and the reviewed plan ID independently. After
each signature save the signed bytes and txid locally **before** submitting.
Protect this checkpoint like a signed payment. Never publish it. Keep it
even if the broadcast result is unknown. Recreate an observation from a
trusted local Regtest node after restart. Run the following offline command.

```sh
dogepq reconcile-regtest -expect "$reviewed_plan_id" < checkpoint.local.json
```

The checkpoint is one JSON object up to 16 MiB. Include the original
`inventory`, `batch_size`, `fee_koinu` and an `observations` array in plan
order. Each observation includes the following fields.

- `inputs` carries each original `txid`, numeric `vout` and boolean
  `available` in batch order. Check availability via gettxout with mempool
  inclusion enabled. A missing response or RPC failure is not evidence
  of a spend. Stop and refresh the entire snapshot if the tip changes.
- Include both `signed_hex` and `txid` when known. The tool recomputes the
  legacy txid, checks the exact template including outputs and sequences,
  and verifies low-S P2PKH SIGHASH_ALL signatures against the saved inputs.
  Use the original values and scripts verified with Core before signing.
- `in_mempool` is a boolean for this txid. `confirmations` is the current
  active-chain depth for this transaction, zero if unseen or disconnected,
  negative only for a known conflict. `was_confirmed` records whether the
  batch previously had a confirmation. Supply all three fields, including
  false and zero for an untracked batch.

The output contains only batch indices, states, lost-confirmation flags
and an aggregate confirmation flag. No signing, retransmission, automatic
retry or fee bump occurs. The tool cannot authenticate observations, detect
a rolled-back local journal or determine finality. Even a confirmed batch
must be rechecked after a chain change.

| State | Operator action |
| --- | --- |
| confirmed | Track current depth and retain both backups |
| mempool | Wait, including after a reorg that readmitted the transaction |
| reorg_review | Check both nodes for the disconnected transaction |
| signed_unseen | Reconcile the existing signed txid before any further action |
| conflict_or_missing | Investigate the competing spend or missing inputs |
| untracked_review | Recover missing records and independently verify the inputs |

Any inconsistent batch invalidates the whole report. An unseen transaction
may already have reached another peer. No state authorizes a replacement.

## Encrypted Regtest migration journal

The CLI can keep a sequence of complete checkpoints across restarts. Use
a dedicated empty directory with mode 0700 on a trusted local Unix filesystem
supporting hard links and directory sync. Use a separate private directory
for plaintext checkpoints and restore files. Keep all artifacts outside
the repository. Supply a fresh independent random 32-byte journal key on
stdin, never a password, wallet key, command argument or environment value.
Back up this key separately. Losing it makes the records unreadable.

```sh
dogepq journal-regtest -dir "$store" -expect "$plan" -head empty -append "$first" < "$journal_key_file"
dogepq journal-regtest -dir "$store" -expect "$plan" -head "$saved_head" -append "$next" < "$journal_key_file"
dogepq journal-regtest -dir "$store" -expect "$plan" -head "$saved_head" < "$journal_key_file"
dogepq journal-regtest -dir "$store" -expect "$plan" -head "$saved_head" -restore "$new_file" < "$journal_key_file"
```

Save the returned head independently after **each** successful append.
Replace saved_head before the next operation. Append a signed checkpoint
before submission and record fresh observations as the transaction moves.
Keep the original inventory, order, batch policy and signed transaction
unchanged. After the first confirmation keep was_confirmed true even during
a reorg. Only an explicitly requested restore creates a plaintext copy,
at a new path with mode 0600. Append input must also be mode 0600. Treat
the restored file and any interrupted export in that directory as sensitive
signed payments. Status output contains no transaction or addresses.

Each numbered .dpqj file contains an AES-256-GCM random nonce, ciphertext
and tag. Authenticated data binds the v1 journal domain, original plan ID,
sequence number and previous encrypted record digest. The head is a
domain-separated SHA-256 digest of authenticated data and sealed bytes.
Reads verify every record. Limits are 16 MiB per checkpoint, 128 MiB sealed
and 256 records per directory. Plan capacity before signing.

Files are synced before publication by a non-replacing hard link, followed
by directory sync. Writers racing for the same number cannot both succeed.
An interrupted write may leave an ignored .pending- file. A crash or output
failure after publication may leave a committed record without a receipt.
Use `-head inspect` for read-only discovery, compare with independently saved
history and reconcile with Core before accepting a new head. Inspection
cannot establish freshness. Neither encryption nor a hash chain detects
complete rollback without an independent head. Never automatically retry
a payment or replace an existing signature. This local prototype assumes
trusted directories and does not protect against compromise of the host.

## External rollback checks

Keep a second, dedicated 0700 directory on independently protected storage
outside the journal and export directories. The tool checks directory
separation. It cannot tell whether two paths share a snapshot or backup
policy. Keep an independent copy of each acknowledged head as well.

```sh
dogepq journal-regtest -dir "$store" -anchor "$receipts" -expect "$plan" -head empty -append "$first" < "$journal_key_file"
dogepq journal-regtest -dir "$store" -anchor "$receipts" -expect "$plan" -head anchored -append "$next" < "$journal_key_file"
dogepq journal-regtest -dir "$store" -anchor "$receipts" -expect "$plan" -head anchored < "$journal_key_file"
```

Each successful append publishes a separate non-replacing, synced 32-byte
receipt in sequence order. HKDF-SHA256 derives a per-plan MAC key from
the journal key using the decoded plan ID as salt and the NUL-terminated
ASCII info string `dogecoin-pq:journal-anchor-key:v1`. Each receipt is
HMAC-SHA256 over `dogecoin-pq:journal-anchor:v1`, a zero byte, the big-endian
uint32 sequence and the 32-byte journal head at that sequence. No wallet
data is copied into the receipt directory.

With `-head anchored`, reads, exports and appends require a nonempty journal
and exact agreement for every receipt. A missing or extra tail, a divergent
history of the same length and a corrupted receipt stop the operation.
The legacy unanchored mode remains available and does not consult receipts.
Do not switch to it to bypass a mismatch.

There is no atomic commit across storage devices. A failure after journal
publication can leave an unacknowledged suffix. Reconcile with trusted Core
observations and independent records before proceeding. For an existing
journal or interrupted receipt publication only, supply both directories
and `-head "$independently_verified_latest_head"` without append or restore.
The complete journal and all existing receipts must verify before the tool
can add missing suffix receipts. Never trust a digest obtained solely by
inspecting a suspect copy. Keep a single writer during enrollment and
recovery. Rolling back both directories together still requires an independent
head or a trusted monotonic service to detect.

## Reviewing the next batch after interruption

Keep the original reviewed plan ID and both independent backups. First
verify the latest journal and receipts, restore the private checkpoint
and reconcile observations against a synced Regtest node. Check the
signer's own history for any unpublished signatures. A checkpoint cannot
prove that no other signature exists.

For an explicit, zero-based batch index, use
`dogepq batch-regtest -expect PLAN_ID -index INDEX`. Feed a private JSON
object on stdin with exactly two fields. Set `checkpoint` to the complete
updated checkpoint and `unspent` to a new Core listunspent array containing
only the original remaining inputs. Exclude legacy change and unrelated
coins. The command prints a single **private unsigned** batch for manual
review. Do not import this output into the redacted status viewer.

All earlier batches must be confirmed. The selected and later batches
must have available inputs and no tracked signatures. The tool rebuilds
the remaining batches and checks the full original plan digest, including
input amounts and ordering. It stops on a conflict, reorg, missing coin,
unexpected coin or changed plan. It neither contacts Core nor signs,
reserves inputs or broadcasts. Recheck state before any separate signing
decision. Never treat this preview as permission to repeat a payment.
