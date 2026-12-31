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
