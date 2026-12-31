# One approval for a DIP-360 Regtest sweep

The wallet can offer **Upgrade this address** for one owned P2PKH source.
Show the exact source, inputs, new address, transfer and absolute fee before
asking for approval. Keep both wallet backups. The original address can still
receive payments under its original spending rules.

The [set-key example in EIP-8141](https://eips.ethereum.org/EIPS/eip-8141)
motivates checking the new key before the old wallet acts. Dogecoin uses
UTXOs. This experiment spends them in a normal v2 transaction with a single
native v3 output. It changes no existing script, consensus rule or wallet
format. The old key signs the transaction. The new key proves possession
off chain. There is no account reassignment or new on-chain proof. This
flow does not provide the separate commit/reveal protection of DIP-PQ-0002.

## Wallet prerequisites

Use disposable, isolated Regtest processes with fresh private data directories
and no public peers. Use an encrypted, unlocked stock wallet and two separate
encrypted Core overlay wallets with custody, HD, dynamic discovery and
DIP-360 v3 enabled. Create the active HD root once with `initdip360hd`,
back it up with Core, and start the recovery process from that backup.
Do not initialize a second root there. The backup can predate address issuance.
Keep the recovery process offline from peers during the drill. The wallet host
owns the short unlock windows and must relock all wallets on every exit.

The host must authenticate each trusted local process and control access to the
RPC endpoints and receipt directory. An instance ID catches accidental reuse
of the same running daemon. The proof shows access to the selected private
key in two processes. It cannot establish the origin of a backup, its future
availability or the honesty of a compromised host.

## One approval

Use `migration.UpgradeWallets.UpgradeOnce` or launch
`dogepq upgrade-regtest -dir <private-directory>` from a wallet. Use a stable
0700 directory dedicated to the source and attempt. Keep the entire exchange
private. Never write session data to logs, command arguments or a shell history.

1. Send a single JSON line over a private stdin pipe. Supply `Source`,
   `Account`, `FeeKoinu` and three endpoint objects named `Legacy`, `Active`
   and `Restored`. Each endpoint contains a distinct TCP `Port`, RPC `User`
   and RPC `Password`. These are ephemeral local RPC settings. The command
   accepts no wallet passphrases, seeds or private keys. HTTP is restricted to
   IPv4 loopback with proxies and redirects disabled. Only use hosts where
   other local processes cannot impersonate these endpoints.
2. Read a private JSON review on stdout. The legacy and active tips must agree.
   The wallet selects between one and eight confirmed, spendable P2PKH outputs
   reported by `listunspent` for this source, verifies them against the active
   UTXO view including mempool spends, and issues a fresh HD receive index.
   More than eight inputs stops the operation. Fees are explicit, positive
   and at most one test DOGE. Preflight requires a positive relay rate, checks
   the fee against a conservative size estimate and compares the first receive
   address in both HD wallets. Relay policies may still change. At least
   0.01 test DOGE must remain after fees.
   The transfer links selected inputs. Locked, immature, pending and other
   addresses' funds fall outside the reviewed selection.
3. Only after user approval, send the displayed `PlanID` as the next plain
   line. Close the pipe to decline. An issued receive index stays used even
   on cancellation. Do not preapprove, cache or automatically echo plan IDs.
4. The active and recovered keys answer separate random challenges. The
   recovery wallet restores its scan range through the approved receive
   index and reads the address back. The source is checked again before
   signing and before submission. The client checks every legacy signature,
   every output byte, the fee and the txid. It submits at most once.
5. Read the submission receipt. The synced 0600 `upgrade-attempt.json` file
   contains only the plan and transaction IDs. A preexisting file blocks
   another attempt. Even on interruption or a lost response, inspect the file,
   mempool, chain and original outputs before any new approval. A receipt
   alone does not establish relay or confirmation. Never retry automatically.

### Private proof framing

`provedip360upgrade account index role plan_id nonce` is available only on
the experimental wallet. It uses receive branch zero. Hash the ASCII tag
`dogecoin-pq:regtest:dip360-upgrade-proof:v1`, one zero byte, one role byte
(1 active, 2 restored), the 32-byte plan ID, 32-byte random nonce and
32-byte process instance ID in that order with SHA-256. Hex fields use raw
byte order. The plan ID commits to the domain-separated review with its ID
empty, including chain tip, ordered inputs, account, index, recipient and fee.
The signature is a pure ML-DSA-44 signature over this digest. The public key
must match the exact external v3 program. Do not export proof responses.
No new algorithm numbers or witness encodings are assigned.

## Later payments

Run `dogepq watch-legacy-regtest` with a private pipe containing only
`Legacy` and `Source`. The old wallet may stay locked. Replace the displayed
snapshot at startup and whenever a five-second poll sees a changed tip or
confirmed inventory. A reorg can remove or restore rows. This is a current
view, not a durable event history. More than 256 rows, an inconsistent tip,
ineligible rows or RPC failure stop monitoring with an error. Reconnect for
a fresh snapshot. No monitor code signs or broadcasts. A later sweep requires
a new review. Stop the process with an interrupt.

## Reproduce

The Core overlay suite runs `TestDIP360Upgrade` when both wallet daemons
are available. It covers a three-input sweep, wrong and locked backups,
same-process reuse, refusal, tip change, a failed receipt write, lost relay
response, chain rollback, a deposit to the old address, actual CLI commands
and a spend by the wallet restored before a gap of 17 receive indices.
Use [the isolated Core build](README.md) and disposable wallets only.

## Wallet-wide review

Use the same three isolated Regtest processes described above. The host must
serialize all migration attempts for this wallet, including the single-address
command, and prevent other spending during review. Never use a live wallet.
Use a fresh, dedicated 0700 directory on a trusted local filesystem with
advisory locks, hard links, atomic rename and directory sync. Keep the path
stable. The writer and monitor take an exclusive directory lock on supported
Unix systems. Other platforms fail closed.

1. Generate an independent random 32-byte storage key for this attempt and
   retain it securely outside the directory. Keep both wallet backups.
2. Start `dogepq upgrade-wallet-regtest -dir <private-directory> -wizard`.
   Send one private JSON line with `Legacy`, `Active`, `Restored`, `Account`,
   `MaxFeeKoinu` (the aggregate fee ceiling) and `StoreKey` (64 hex digits).
   Read the private stdout pipe concurrently with a line buffer of at
   least 256 KiB. Durably store the top-level `PlanID` and key together
   in the trusted host. Close the pipe on storage failure. With `-wizard`,
   send `STORED <PlanID>` on a second line to acknowledge storage.
   The terminal review cannot start until the host acknowledges the plan.
   This acknowledgement alone cannot authorize submission.
   Never display or log the session, key, review or receipts publicly.
3. The terminal wizard uses the controlling terminal separately from the
   session pipe. Review the totals, then each input, output and fee with
   **n** for next or **b** for back. Type the displayed confirmation on
   the last page to approve the complete plan. Quit with **q**. Previews
   can consume receive indices, including on cancellation or failure.
4. For an embedded wallet UI, omit `-wizard`. Show the complete first
   response (`WalletReview`), persist its top-level `PlanID`, and send
   only that full ID on a second line after explicit approval. Close
   the pipe to decline. Use integer-safe JSON decoding for koinu.
   Never echo the ID automatically in this mode. The host is responsible
   for obtaining consent.
5. On success the second response contains the plan ID and ordered
   transaction IDs. Verify confirmation and restored balances in Core.
   Monitor the old addresses even after their balance reaches zero.

### Coverage and fees

The wallet queries the legacy node without an address filter, including
change. It covers the confirmed, spendable, mature P2PKH rows returned by
Core. Locked, immature, unconfirmed, previously spent and undiscovered
coins may be absent. An unsupported or unsafe returned row, a duplicate,
a mismatched chain tip or any unavailable prevout stops the entire plan.
Funds are never reassigned in place.

Each transaction spends up to eight inputs from one address to a fresh
DIP-360 v3 recipient, with no legacy change. The limits are 256 inputs,
32 transactions and the remaining receive paths in the 128-index account.
One approval may therefore produce several transactions. Timing and later
spends can still link them. A group below 1,000,000 koinu after fees fails
the plan. The tool never silently excludes that group.

The active node supplies the six-block smart estimate and the relay and
rolling mempool floors. The largest rate wins. Only Core's unavailable
estimate (-1) enables floors-only mode. The UI flags this fallback.
Malformed quotes or RPC failures stop the plan. Each fee rounds up to the
next koinu using a conservative upper bound of 53 fixed bytes plus 181 bytes
per input. Limits are 1 DOGE per
transaction and the host's aggregate ceiling, at most 32 DOGE. A higher
quote after review stops execution. A lower quote leaves the approved
fee unchanged. Estimates cannot guarantee admission or confirmation.

### Interruption and late deposits

Both HD processes prove control of every new key against the same wallet
plan before legacy signing. The tool validates every signed transaction
and durably publishes and reads back all candidate IDs before submission.
Transactions are submitted sequentially. An interruption can leave any
prefix submitted. Do not start a new sweep or automatically rebroadcast.

- To reconcile, launch `dogepq inspect-wallet-regtest -dir <private-directory>`
  with a private line containing only `StoreKey` and `PlanID`. This works
  offline. Check **every** returned ID against the active node and chain.
  The list includes candidates that may never have reached the node.
- For ongoing monitoring, launch `dogepq watch-wallet-regtest -dir <private-directory>`
  with only `StoreKey`, `PlanID` and `Legacy`. Keep the old wallet locked.
  The process checks ownership of all approved source addresses, polls
  every five seconds and never signs, submits or automatically moves new
  deposits. It reports previous and current confirmed unspent snapshots
  at startup and on tip or inventory changes. The initial baseline is
  the approved inventory. A reorg can remove or restore outputs. Polling
  can miss payments spent between observations. Monitoring stops with an
  error above 1,024 visible outputs. Restart the command with
  the same directory and session fields after interruption.
- The immutable `wallet-attempt.dpq` and replaceable `wallet-watch.dpq`
  use 0600 files and AES-256-GCM with distinct authenticated file roles
  and the plan ID. They contain no signing keys or signed transaction
  bytes. The monitor checkpoints after writing a notification. Consumers
  must tolerate duplicates and persist their own readback. Authentication
  detects corruption, not deletion or replay of an older valid checkpoint.
  Protect the directory and keep an independent record of attempt IDs.

The Core suite exercises the shipped commands in `TestDIP360WalletSweep`,
including separate recovery, delayed deposits, reorgs and a lost response
during a multi-transaction submission.

## Graphical review and reconciliation

The optional browser wizard runs inside the local CLI. It requires the same
three trusted disposable Regtest processes, backups, host serialization,
unlock policy and private directory as the terminal flow. Do not serve it
from a public website or use real funds. The host must use private pipes
in both directions and drain stdout concurrently. Use a trusted local
browser with a fresh profile, no extensions, no session sync and no
recording. Protect the browser and its history like the wallet display.

### Host protocol

1. Launch `dogepq upgrade-wallet-pages-regtest -dir <private-directory>`.
   Send the same one-line sweep session as for the terminal wizard.
   This process listens only on a random IPv4 loopback port and only
   after the storage acknowledgement. No RPC credentials, signing bytes
   or storage keys are sent to the browser.
2. Read the first JSON line containing `PlanID`. Retain this ID securely
   with the independent storage key before replying `STORED <PlanID>`.
   This only acknowledges storage. Close stdin to decline before setup.
3. Read the second line containing `WizardURL`. Open it privately on the
   same machine. The fragment grants control of the review. Never log,
   share or pass this link on a command line. The page removes the
   fragment from the current history entry on load. Reloading loses
   access. The host, local browser and local machine must be trusted.
4. Check every page, expand input details as needed, then acknowledge
   the backups and approve the exact plan on the final page. The review
   expires after ten minutes. Cancel before approval to stop signing.
   Closing the browser after approval does not cancel the migration.
5. Follow key proofs, signing, durable storage, submission and output checks.
   The host receives a third JSON line with `Result`, `Attempt` and the
   first `Status` snapshot when there is a saved submission attempt.
   An error or interruption may prevent delivery. Keep the plan ID and
   check the directory even if no final line arrived. The browser refreshes
   output observations every five seconds for up to 90 seconds. End the
   session when done. Relock all wallets on every exit. A successful
   exit requires both the delivered observation and the last completed
   scan to have found every output and all submissions to be acknowledged.
   If either snapshot is uncertain, reconcile independently even if the
   other snapshot looked complete.

The browser shell uses local assets only. Actions require the exact origin,
host and private session token. Navigation follows the server's page order.
A request must name the final reviewed plan and can be accepted only once.
Keep browser and host output private. Each can contain addresses and amounts.

### Capacity and policy

The paged command reads one bounded Core inventory, sorts it by address and
outpoint and rejects duplicates across the entire plan. Core's inventory RPC
has no snapshot cursor here. Pagination is local and the complete bounded
inventory and verified transactions are held in memory. The host rejects
RPC replies over 1 MiB, so unusually long labels can reduce capacity. Each review and
relay page holds up to eight transactions. All pages share one tip, approval,
32 DOGE aggregate ceiling and authenticated attempt. Before each relay page
the active node must still report its inputs. Each submission also rechecks
the source wallet, prevouts, chain tip and fee policy. Earlier pages can
succeed even if a later page stops.

The parser accepts at most 1,024 inputs and 128 groups. The actual plan must
fit the remaining receive paths of one account. The reference dynamic Core
starts at receive index 16 of 128, leaving up to 112 transactions (14 pages
or 896 inputs when every group is full). The wallet checks available paths
before issuance. It never silently rolls over to another account. Cancelled
previews may still consume receive indices. The original terminal command
retains its 32-transaction and 256-input limits.

The paged command additionally floors its quote at the reference Core 1.14.9
default block minimum of 0.01 DOGE per kB. A relay-only fee can leave later
transactions in the mempool once the priority area fills. The approved
ceiling still applies. Custom miner policy and confirmation time can differ.

### Read-only recovery

After a lost reply the wizard stops submitting and automatically checks
all saved candidate IDs, including the unsent suffix. If the host process
itself stopped, launch `dogepq reconcile-wallet-regtest -dir <private-directory>`
with a private JSON line containing only `StoreKey`, `PlanID` and the `Active`
endpoint. No legacy or recovery wallet is needed. Repeat after a reorg or
on a new tip. Use `inspect-wallet-regtest` when the node is offline.

- `confirmed` and `mempool` require the expected unspent output at index
  zero, matching amount, v3 program, active tip and positive or zero depth
  respectively.
- `inputs-visible` means the output was absent and all original inputs
  were still visible. This does not authorize another attempt.
- `unresolved` includes spent destination outputs and unknown observations.
  A failed scan discards partial results. The graphical session keeps all
  candidate IDs visible and records uncertainty.

These checks inspect current UTXOs, without a historical transaction index
or an atomic mempool snapshot. They never sign or resubmit. A previously
confirmed observation may change. Reconcile every ID before acting again.
