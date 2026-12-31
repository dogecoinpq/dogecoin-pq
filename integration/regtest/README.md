# Dogecoin Core Regtest boundary

Supply an absolute path to an unmodified [Dogecoin Core 1.14.9 daemon](https://github.com/dogecoin/dogecoin/releases/tag/v1.14.9).
Verify the chosen release archive against its published checksum first.

```sh
DOGECOIND=/absolute/path/to/dogecoind go test -count=1 -v -timeout=5m ./integration/regtest
```

The stock baseline skips when `DOGECOIND` is unset. The separate CI job verifies a pinned
Linux archive and runs the test with the race detector. The baseline creates a
private data directory and fresh RPC settings, disables the wallet and peer
connections, checks the daemon version and chain, and stops its own process.
It does not use an existing node. Only the harness may mine or invalidate blocks.
The audit client keeps its three read-only methods.

1. Compare audit totals with `gettxoutsetinfo` at genesis, after three blocks,
   after invalidating the tip, and after mining two blocks on a different branch.
   Each comparison rescans a stable chain from genesis.
2. Sign a synthetic ML-DSA-44 input in Go and verify its serialized round trip.
   Compare the stripped txid with Core's `decoderawtransaction` result. Require
   RPC error `-22` for the extended marker and flag on this fixture.

The decoder test never broadcasts a transaction. It does not demonstrate mempool
admission, relay, upgraded consensus validation, or a soft-fork activation path.

## One approval for a Regtest wallet upgrade

See [the wallet integration guide](dip360-upgrade.md) for a single-output
sweep, independent backup challenge and read-only legacy deposit monitor.
Only the local v3 experiment supports this flow.

## C++ signature experiment

On Linux x86_64 with Go 1.25+, OpenSSL 3.5+, and the Core build dependencies
listed in the `core-pq-interop` job, run the following from the repository root.

```sh
bash integration/regtest/core/run-linux.sh
```

The script checks SHA-256 for the official Core 1.14.9 source and Linux release,
builds a wallet-disabled daemon under a new temporary directory, and prints that
directory for inspection. No global installation is needed. The build directory
remains after the run. To use existing builds, set `DOGECOIND` (stock) and
`DOGECOIND_PQ` (patched) to absolute paths and run the Go test above.

The signature experiment adds two RPCs only when the selected chain is Regtest and
`-pqregtest=1` is set. Use disposable nodes only. The experiment does not
protect funds and must never receive real coins.

- `generatepqfixture` mines a height-one coinbase containing a local P2PQH
  public commitment. The ordinary block is transferred to a stock node.
- `checkpqinput` reads a confirmed UTXO at the reported chain tip. C++ computes
  the local DIP-PQ-0003 commitment, transaction ID and SIGHASH_ALL digest.
  OpenSSL verifies the CIRCL signature under the Regtest context. The only
  profile is one input, one output, ML-DSA-44 (local ID 0x01). Signature validity
  and next-block coinbase maturity are reported independently. The RPC never
  submits a spend. It ignores mempool conflicts and does not check finality.

The test transfers blocks by RPC in both directions, including AuxPoW at height
20. It checks maturity at heights 59 and 60, disconnects the funding block,
then reconsiders it. Negative cases cover wire framing, key commitment, signature
and network context. Both ordinary decoders still reject the extended bytes.
A shared funding block and matching digest do not establish P2P relay, validity
of a PQ spend under stock rules, or any consensus activation mechanism.

## Opt-in native DIP-360 witness experiment

The [overlay](core/dip360.patch) applies after the two existing Core patches.
Use a **fresh disposable Regtest data directory per profile**. Passing
`-pqregtest=1 -pqdip360=1` selects only native OP_3 programs with 32-byte
commitments. Adding `-pqdip360v2=1` selects OP_2 instead. Neither setting
uses local Tx v3, the dual-spend wallet or the checksigpq registry.
See [draft assumptions and digest vectors](../../docs/upstream-interop.md#raw-native-spend-experiment).
The test uses ordinary transaction version 2 and nonstandard Regtest policy.

* Every non-coinbase transaction carrying witness data must spend only the
  selected native programs. The verifier checks actual prevouts, rejects
  missing witnesses for either reserved program, and requires all signatures.
  Witness commitments and ordinary Core chain and value checks remain in force.
* The fixture charges 3, 5 and 20 units per ML-DSA-44, ML-DSA-87 and
  SLH-DSA-SHA2-128s input respectively. **28 units per block** fits exactly
  one of each for a boundary test. This deliberately small fixture has no
  hardware calibration or proposed deployment value. It only meters this
  profile. Core's existing size, weight and legacy limits remain separate.
* The mempool checks each transaction. Mining checks packages and priority
  entries against remaining space. Block connection independently preflights
  all witness stacks and sums costs before invoking a PQ provider.
  The [test](dip360_test.go) submits independent AuxPoW blocks, checks
  witness commitment and signature failures, reconnects a valid block and
  verifies that nine pending spends requiring 29 units span two blocks.

Run `integration/regtest/core/run-linux.sh` with the documented build dependencies,
or set `DOGECOIND_PQ` to the patched executable and run
`go test -race -count=1 -v ./integration/regtest -run '^TestDIP360'`.

### Native peer isolation and proposal measurements

For [the loopback tests](dip360_relay_test.go), set both `DOGECOIND` (stock)
and `DOGECOIND_PQ` (patched). Stock 1.14.9 Regtest advertises NODE_WITNESS
even though full native witness validation is disabled. On the experimental
network only, the version message also advertises bit 24 for OP_2 or bit
25 for OP_3. An opted-in node requires NODE_WITNESS and exactly its own
profile bit before verack. These temporary bits prevent accidental mixing.
They are unauthenticated and confer no validation privileges.

The middle node serves stripped **RPC** bytes to a separate control while
relaying full witnesses over P2P. The third node must receive the exact
signed transaction, mine it and return an identical block over two hops.
The control must reject the witness proposal and accept the stripped block
at the same hash. A common tip does not establish native verification.
This exercises permissive Regtest policy only. Standard relay, public
activation and mixed witness types are outside this experiment.

Proposal mode cycles through seven loads with one warmup and eleven samples
each. RPC time includes serialization, transfer and decoding. Core's bench
Verify interval covers the transaction loop through the script queue wait,
including UTXO work and verification. It excludes RPC and initial block
checks. The over-budget proposal must exit before this interval. Compare
medians and maxima on each runner, retain bytes and input counts alongside
units, and never use elapsed time as a pass criterion or a consensus rule.

### Optional multidimensional block limits

On a **fresh** native Regtest network add `-pqdip360limits=1` at every
node. Version messages then also require temporary bit 26. Do not switch
profiles on an existing data directory. With this option off the original
28-unit rule remains unchanged.

| Resource for non-coinbase native spends | Inclusive fixture ceiling |
|---|---:|
| Algorithm verification units | 28 |
| Transactions | 6 |
| Inputs | 8 |
| Serialized witness stacks | 34,000 bytes |

Count the CompactSize item count, each length and each payload per input.
For example, ML-DSA-44 costs 3,742 stack bytes and ML-DSA-87 costs 7,229.
The transaction marker, flag and coinbase nonce stay in Core's regular
weight accounting. Charge all dimensions together before updating counters.
Mempool checks apply to each candidate individually. Mining checks each
package or priority entry against current block usage. Block connection
preflights the full block independently of the miner.

The [boundary tests](dip360_limits_test.go) isolate each resource. Nine
ML-DSA-44 inputs fit the unit and byte ceilings. Five ML-DSA-87 inputs
fit the unit and input ceilings. Seven small transactions fit the other
three ceilings. Each must still fail. These small values exercise independent
paths observed in the proposal measurements. They do not specify a public
activation or a time bound for any machine.

## Native dual-signature spend

The same Linux runner executes `TestDualAdmissionAndRelay`. This test enables
`-pqdual=1` alongside `-pqregtest=1` on disposable upgraded Regtest nodes.
`generatedualfixture` mines a coinbase locked to two public commitments.
The spend goes through ordinary `sendrawtransaction`, P2P relay, mining and
block validation. This test and the peer fork control use explicit loopback peers.
Automatic discovery and seeding stay disabled.

See [the rule and test matrix](../../docs/regtest-dual-spend.md) for the
legacy v2 encoding, policy control, negative block and disconnect checks.
Use fresh data directories. No public network activation is defined.

## Legacy wallet and fork controls

The Linux runner sets `DOGECOIND_WALLET` to the checksum-verified stock
binary, alongside `DOGECOIND` and `DOGECOIND_PQ`. The optional
`TestRestoredLegacyMigration` creates disposable stock wallet directories,
backs up and restores only the synthetic test wallet, and uses an upgraded
wallet-disabled node for validation. It accepts no wallet path or private key.
Before funding, the harness saves a P2PQH address and two dual scripts,
packs both accounts into one encrypted v2 snapshot and retires both signers.
After funding it restores both profiles with a separate random key, matches
the address and scripts, then spends the dual output to its change script.
The stock address check requires Core to accept a legacy Regtest address and
reject the draft P2PQH forms. See [the migration checklist](../../docs/legacy-wallet-migration.md).

`TestDualPeerFork` checks that the stock and RPC-only nodes accept a branch
the enforcing node marks invalid over P2P, then checks convergence when the
enforcing node produces a longer valid branch. All peers use loopback.

### Wallet recovery across processes

Both wallet-enabled scenarios build the local `dogepq` binary. Each
operation runs in a new process with a minimal environment. The harness
compares a second Core inventory with the reviewed plan and an independent
transaction template before passing unsigned bytes to the temporary stock
wallet. It tests rejection of an incorrect plan ID, journal key and reuse of
an export path. Each restored checkpoint must match the original bytes and
produce the same redacted batch status across append, restore and reconcile.

A fresh stock node then loads a backup taken before signing. It replays
the funding and migration blocks and spends the recovered legacy change.
An independent restored dual signer spends the other output. No CLI
process receives a wallet passphrase, node credentials or wallet path.
The test harness alone drives signing and broadcast on isolated Regtest.
Without Core, `TestWalletCLIRecovery` still runs a two-entry unsigned
recovery exercise using the same subprocess path.

### Native wallet preview on Regtest

The disposable Linux overlay is built with wallet support (Berkeley DB
5.3, Debian package `libdb5.3++-dev`). Nodes without a test wallet still
start with `-disablewallet`. The experimental wallet method requires a
wallet-enabled Regtest node with `-pqregtest=1 -pqdual=1 -pqwalletpreview=1`.
It has no registration on stock Core or on public networks.

`previewdualmigration txid vout dual_script change_address keep_koinu fee_koinu`
takes one selected confirmed spendable P2PKH coin, a local dual script
and a wallet-owned P2PKH change address. Amounts are positive integer
koinu. The result contains unsigned transaction bytes, transfer amount,
change and fee. The preview checks available coins, wallet fee and discard limits,
and relevant outputs in local wallet history. It cannot establish global
address freshness. Independently check destination ownership,
freshness and the new wallet backup before use. No input reservation,
key allocation, signing, unlocking or broadcast occurs during preview.

`TestNativeWalletMigration` compares bytes with the Go planner and an
independent template. The test then explicitly invokes stock signing
and broadcast RPCs and verifies a spend by the restored dual signer.
Dual keys remain outside CWallet. Only temporary test wallets are used.

### Encrypted native witness wallet on Regtest

This separate [wallet experiment](core/pqnative.h) requires a disposable
encrypted wallet and `-regtest -pqregtest -pqdip360 -pqwalletcustody`.
Keep `-pqdual` off. Each witness version uses a different range of 256
random ML-DSA-44 slots, starting at 0x01000000 for OP_2 and 0x01000100
for OP_3. Each 32-byte seed uses the existing authenticated wallet wrapper
with that internal slot number. Wallet backup must follow key creation.
A backup made earlier cannot derive these keys.

* `createdip360key slot` makes a new key without overwriting an existing
  record. `getdip360recipient slot` returns the native script and recipient
  ID. The ID hashes the ASCII tag `dogecoin-pq:regtest:dip360-recipient:v1`,
  a zero byte and the script with SHA-256. Confirm the ID independently.
  It binds the script but cannot authenticate a payee on its own.
* `getdip360balance slot` scans the confirmed non-coinbase UTXO set at
  one tip. Like the dual wallet scan it caps entries, serialized bytes and
  matches. Local locks and pending spends reduce available funds. Pending
  receipts do not count. This experimental RPC does not modify getbalance.
* `senddip360payment txid vout slot script recipient_id input_koinu fee_koinu`
  spends one exact confirmed input to one native program of the selected
  version. The recipient gets the input less the explicit fee. There is
  no change. Core signs SIGHASH_ALL and submits through its normal
  sendrawtransaction path under the chain lock. It returns a txid.
  Check the current chain and mempool before retrying. There is no
  persistent payment intent or rebroadcast queue in this prototype.

The [round-trip test](dip360_wallet_test.go) uses two isolated encrypted
wallets, a restored backup, new receiving keys and live loopback relay.
It verifies both signed transactions independently with the Go draft
verifier. It also tests version isolation, locked inputs, wrong recipient
IDs, reorgs and corrupted records. Run with `DOGECOIND_NATIVE_WALLET`
pointing to the patched binary. Only synthetic Regtest coins are used.

### Deterministic native witness wallet on Regtest

The [HD experiment](core/pqnativehd.h) adds `-pqhdwallet` to the native
wallet flags above. This is an isolated research profile. It does not
change P2PQH, existing random slots, the dual wallet or stock Core RPCs.

1. Unlock a disposable encrypted wallet, call `initdip360hd` once and
   back up the wallet **after** initialization. Each selected version gets
   a fresh 32-byte root at its native slot base plus 512. There is no seed
   export, import or conversion from previous wallets. Keep the version,
   account numbers and issued paths with the backup.
2. Use `getdip360hdrecipient account branch index` for the address, script
   and independently confirmable recipient ID. Account is a uint32.
   Use branch 0 for receipts and reserve branch 1 for automatic change.
   Each branch supports indices 0 through 15. A caller must track issuance.
3. Run `getdip360hdbalance account` after syncing the active chain. Discovery
   scans both branches, including spent change history. It excludes
   coinbase and unconfirmed receipts. Locked and pending inputs are
   unavailable. This synchronous scan holds the chain lock and fails
   closed beyond 4,096 blocks, 64 MiB of blocks plus mempool transactions
   or 10,000 available coins. Use only on small disposable networks.
4. Call `plandip360payment account recipients fee_koinu` with one to eight
   ordered `[address, recipient_id, integer_koinu]` rows and an explicit
   positive fee within the wallet ceiling. Verify the payee IDs separately.
   Review the selected inputs, amounts, fee, change and tip. The planner
   checks all singles and up to 4,096 descending subset candidates, with
   at most eight inputs. It prefers exact matches, then fewer inputs,
   then smaller change. The search can miss a feasible subset. Dust is
   never silently donated. Core still decides fee and relay policy.
5. Pass the same arguments plus the returned `plan_id` to
   `senddip360hdpayment`. The plan binds the tip, account, input amounts,
   scripts and paths, fee and ordered unsigned transaction. Send replans
   under lock, signs every input with SIGHASH_ALL and submits to Core.
   Preview does not reserve inputs. A synchronous, non-overwriting keyed
   change marker commits before submission. A failed broadcast can
   consume an index. Payments needing change fail if all 16 are used.
   A backup predating a marker cannot recover it if that payment is
   absent from both the active chain and mempool. Avoid concurrent
   senders or reusing old backups as independent wallets.

The [derivation](core/pqhdderive.h) uses HKDF-SHA256 with no explicit salt
and 32 output bytes. Info is ASCII `dogecoin-pq:regtest:dip360-hd:v1`,
a zero byte, the version byte (2 or 3), the external ML-DSA-44 selector
(1), then account, branch and index as big-endian uint32 values.
The [Go and OpenSSL test](../../pkg/address/dip360_oracle_test.go) compares
the public keys for both versions using ephemeral test roots.

For this experiment we select `rdpq` from the
[discussion's Regtest options](https://github.com/dogecoin/dogecoin/discussions/4139).
The [Bech32m vectors](../../vectors/dip360_regtest.json) are local fixtures,
not published upstream vectors. Encode one version word and the 32-byte
external program converted to 52 words with zero padding. Reject other
HRPs, mixed case, zero programs and the inactive version. The
[round trip](dip360_hd_test.go) covers real relay, Go verification,
restoring a pre-funding backup, spending recovered change and restoring
a newer backup on an earlier tip.

### Encrypted native dual custody on Regtest

The optional custody experiment uses only disposable, encrypted Core
wallets. Enable `-pqregtest=1 -pqdual=1 -pqwalletcustody=1` on a wallet-enabled
Regtest overlay. The preview flag is independent. All three methods require
an unlocked wallet. They never take or return a private key or passphrase.

* `createdualkey slot` creates one independent secp256k1 key and ML-DSA-44
  seed. Slots are integers 0 through 255. Creation never replaces an entry.
  It returns the dual locking script only after reading the record back.
  If the call is interrupted, check the slot before retrying.
* `getdualkeyscript slot` authenticates the record and reconstructs its script.
  Check the expected script against a restored backup before funding.
* `signdualtransfer txid vout slot destination_slot destination_script input_koinu fee_koinu`
  signs a single confirmed non-coinbase dual output to a different local
  slot. Supply the exact lowercase destination script, input value and fee.
  The result is signed transaction hex. Independently inspect it before
  explicit broadcast. No reservation, automatic relay or fee estimation
  occurs. Check freshness separately and use a new destination each time.

The Berkeley DB key is the serialized pair (`pqdual1`, uint32 slot). The
value is the exact marker `DPQ-SLOT-v1` plus NUL, 12-byte random nonce,
64-byte ciphertext and 16-byte AES-256-GCM tag. The plaintext is a 32-byte
EC scalar followed by a 32-byte ML-DSA seed. The wrapping key is
HMAC-SHA256 under the unlocked wallet master key over
`dogecoin-pq:regtest:wallet-slot:v1`, NUL and the big-endian uint32 slot.
No new consensus format, address family or network activation is involved.

**Back up wallet.dat after each creation.** Use Core's full `backupwallet`
and keep a separate list of issued slots and expected public scripts.
These random slots are outside the HD keypool, legacy text exports and
Go recovery snapshots. An older snapshot omits later slots. A restored
wallet can allocate such an index again with different keys. Compare
issued scripts before resuming. There is no rollback detection, automatic
dual balance discovery, external-recipient signing or stock-wallet support
for these records. Never use a live wallet or public network.

`TestNativeCustody` restores a pre-funding backup after a passphrase change,
replays blocks, checks legacy change, independently verifies both native
signatures with Go and confirms the explicit spend on two nodes. Negative
cases include disabled custody, plaintext wallets, corrupt record tags,
occupied and absent slots, wallet locks, unlock expiry, locked coins,
incorrect destinations and inputs already spent in the mempool or chain.

### Deterministic recovery and dual payments

Only the isolated Regtest overlay supports these methods. Add
`-pqhdwallet=1` to the three custody flags above. An encrypted unlocked test
wallet is required. Enabling this option permits signing payments to other
wallets. The existing `signdualtransfer` method remains self-transfer only.
All tests use disposable wallets.

1. Call `initdualhd` once. This creates an independent random 32-byte root
   in reserved DB slot 256 using the existing slot key derivation and marker,
   a 12-byte nonce, 32-byte ciphertext and 16-byte tag. The public result is
   the first recipient at [0,0,0]. No path can select slot 256. Creation
   cannot replace an existing or damaged record.
2. Make a full encrypted `backupwallet` **after initialization**. Restore
   a copy in a fresh isolated node and compare the first recipient before
   funding. If a root is absent or corrupt, stop and check the backup.
   Creating a new root cannot recover a missing one. Earlier random slots
   still require backups taken after their individual creation.
3. Call `getdualrecipient path` to reproduce a script and recipient ID. A
   path is [account,branch,index] for HD or [slot] for existing random
   slots. Account is uint32, branch is receive (0) or change (1), and
   index is 0..2047. Record issued paths and public scripts independently.
   No automatic issue counter, rollback protection or address reuse check
   is provided. A root backup reproduces later keys, not later metadata.
4. Replay the chain and call `getdualbalance start_path count`. Scan one
   branch in windows of 1..64 sequential indices, or a single old slot
   with count 1. Each result is specific to the returned path range and
   best block. Never add overlapping ranges or results from different tips.
   The RPC uses the Core UTXO cursor after a chainstate flush. It excludes
   coinbase and incoming unconfirmed payments. Confirmed totals include
   locked and mempool-spent coins. Available totals exclude both.
   This scan fails on a stale cursor or over 100,000 entries, 32 MiB of
   serialized coin values or 10,000 matched outputs. It holds the chain
   lock during the scan and is for small local chains. It leaves legacy
   `getbalance`, automatic coin selection and transaction history unchanged.
5. Independently confirm the recipient ID with the payee. The ID is the
   hex of SHA256 over ASCII `dogecoin-pq:regtest:dual-recipient:v1`, NUL
   and the 68 script bytes, in digest byte order. It detects a mismatched
   script but cannot authenticate the payee if both values are substituted.
   Use `signdualpayment txid vout path script recipient_id input_koinu fee_koinu`.
   The caller selects one available input and the lowercase destination
   script. **The entire input minus the fee goes to that destination.**
   There is no change or additional output. Review the signed bytes before
   separate broadcast. Signing does not reserve the input.

The root follows the [profile 2 derivation](../../docs/DIP-PQ-0005-wallet-derivation-and-recovery.md).
It does not reuse the Core BIP-32 seed or export a Go snapshot. The new
methods issue existing Regtest v2 dual scripts, not mainnet addresses.

### Automatic HD discovery and multi-output payments

For synthetic Regtest wallets only. Use the HD wallet gates above and
enable the [separate validation rule](../../docs/regtest-dual-spend.md#separate-multi-input-regtest-rule)
with `-pqmultidual=1` on a fresh chain. This changes which transactions
the experimental node accepts. The original dual experiment stays
one-in/one-out by default.

* `discoverdualhd account` checks all 2,048 receive and 2,048 change paths
  for the selected account without a starting index or gap heuristic.
  Seen paths include spent, coinbase and pending outputs. Confirmed and
  available totals cover only non-coinbase chain outputs. Locked, reserved
  and mempool-spent outputs are excluded from selection. A reserved row
  includes its local `reservation_id`. Keep this information private.
  The earlier random
  slots remain available through their explicit RPCs.
* `plandualpayment account recipients max_fee_koinu` takes one to eight
  distinct payees. Each object contains exactly `script`, `recipient_id`
  and integer `amount_koinu`. Check each ID with the recipient through an
  independent channel. The current account's scripts are excluded.
  Review input paths, unsigned bytes, ordered amounts, change position,
  maximum bytes, fee and best block. This preview signs and reserves nothing.
* `signdualplan account recipients max_fee_koinu plan_id` repeats discovery
  and selection and requires the reviewed ID. The ID binds the tip,
  account, fee rate, cap, change position, unsigned transaction, previous
  outputs, input paths and the last signed plan in this wallet. Rebuild
  old previews after upgrading to plan format v2 or signing another plan.
  A successful call returns signed bytes for inspection and separate
  broadcast. It reserves every input even for exact payments.
* `releasedualinputs plan_id true` explicitly abandons a local reservation.
  Only use it after accounting for all copies of the signed transaction.
  **Release cannot invalidate a signature.** The original transaction
  can still be broadcast and conflict with a replacement. All inputs must
  remain confirmed and unspent with no pending spend. Release affects the
  entire plan and never frees its change path.
* `getdualreservation plan_id` checks all input owners under the wallet
  lock and returns the current tip, state, depth and retirement eligibility.
  Keep the plan ID when signing. It may be needed after the inputs disappear
  from the discovery results. A new plan also records its signed transaction
  ID in wallet metadata. This metadata and held outpoints are sensitive even
  in an encrypted wallet.
* `retiredualinputs plan_id bestblock true` marks a plan retired after
  six confirmations of the exact spend. Use a fresh tip from the status
  RPC. This wallet policy keeps the reviewed block height and hash, plan
  metadata and input guards. On a branch missing that block, status again
  follows the actual spend. Reappearing coins stay reserved even before
  discovery, including for the older single-input signer. Returning to
  the reviewed chain restores retirement unless explicitly released.
  New retirements atomically pack the ordered input list, signed txid and
  reviewed anchor into one versioned plan value. A bit mask omits repeated
  adjacent parent hashes. The two-input same-parent fixture uses 112 value
  bytes instead of 141 across three values. This excludes database keys,
  forward guards and storage overhead. `archive_bytes` reports the packed
  value size even when returning to a branch where the inputs are held.
  Existing split records remain readable. Earlier binaries reject the zero
  count prefix on a packed plan and cannot manage it. Keep a matching
  binary with the backup. Guards remain sensitive and grow without bound.
  No automatic expiry runs. A new backup cannot recover records already
  deleted by a previous binary.

| State | Observation |
|---|---|
| `held` | All inputs are available on chain with no pending spend. Explicit release is possible. |
| `pending` | The recorded transaction spends the reserved inputs in the local mempool. |
| `blocked` | A pending spend exists without a matching recorded transaction. |
| `confirmed` | An active block contains the recorded transaction with the reserved inputs in order. |
| `retired` | The reviewed tip is still on the active chain and the recorded spend remains confirmed. |
| `conflicted` | A different confirmed transaction spends a reserved input. |
| `unavailable` | At least one input is missing without an identified spend, or a spent legacy hold lacks a recorded transaction ID. |

Status follows the active chain on every call. A missing UTXO alone never
proves confirmation. The bounded block lookup also works after all outputs
of the spending transaction are spent. Older holds lacking a transaction ID
remain protected, support ordinary release in the held state and cannot be
retired by depth. An explicitly released plan returns an unknown-reservation error.

The wallet ranks candidates by actual fee, input count, then change amount.
It considers every single coin and both fee breakpoints for pairs. For
three to eight inputs it searches subsets of the 16 largest coins, pruning
by a fee lower bound. Outpoints break equal-value ordering ties. This can
miss a better combination outside the bounded search. Fees
use the highest wallet minimum, configured payment rate, relay floor
and current mempool minimum, in koinu per 1,000 bytes. This is a local
policy estimate without a confirmation-time prediction. The conservative
byte bound is 10 + 3,907 per input + 77 per output. Round up to integral
koinu. Change must be positive even at zero dust limits. If a separate
change output would fall below the dust or discard
threshold after its marginal fee, the remainder becomes part of the
displayed fee, subject to the explicit cap and wallet policy.

Change uses the first internal index absent from active history, mempool
and local reservations. A wallet-keyed HMAC of the account, change index
and unsigned payment places change among the ordered recipients. Check
`change_vout` (zero-based output position) separately from `change_index`
(HD path). Repeated previews agree. Amounts and payment patterns can still
identify change. Keep branch 1 private to the planner. Manually issued but
unused scripts cannot be inferred from chain history.

Signing commits input holds, the plan and transaction IDs and any change
reservation in one synchronous wallet transaction before returning bytes.
The older single-input signer respects holds but does not create its own.
Both balance RPCs exclude held coins from available funds. Back up after
signing, releasing or retiring. A stale backup, another wallet copy or an
older binary may lack current holds. These are local wallet policies.

#### Address index and privacy

The wallet indexes up to eight accounts, each in 16 authenticated pages
with 256 ordered recipient commitments per page. Synchronous discovery
and preview fill banks in order. The first account stays pinned. On
overflow, replace banks 1 through 7 in rotation. Commit the replacement
and the next bank number atomically. Reads do not advance the cursor.
Database keys and the cursor reveal occupancy and replacement activity,
but omit account numbers and address lookup tokens. Only one synchronous
account history stays in memory. Background jobs never populate banks.

Slots 258–289 keep the first two banks compatible with previous wallets.
The six extra banks use 294–389. Slots 290–293 and 390–391 are reserved for progress.
The old single record at slot 257 is authenticated before replacement.
Incomplete banks, gaps and mixed legacy and sharded records fail closed.
A cold full load authenticates up to 128 pages. A scoped load decrypts
at most one page per bank. A new backup may contain records an older
binary does not understand. Use a matching version for recovery.

`index_source` reports `derived`, `wallet` or `memory`. Manual lock and
timer lock drop the shared in-memory index and its matching transactions.
In-flight references can live until their calls finish. The address map uses
cleansing storage. This does not guarantee erasure of all transaction copies,
database logs or older backups. After unlock or restart, the wallet checks
the index against the HD root and scans the active chain again. Warm queries
discard disconnected blocks by hash and read only new blocks. `blocks_read`
counts these reads. UTXOs, holds, coin locks and pending spends are always
refreshed. A damaged index fails closed. On an unlocked test wallet,
`cleardualindex` atomically discards all banks, the cursor and all saved scans
without releasing funds, changing the HD root or clearing reservations. The next discovery
derives a fresh index.

#### Asynchronous discovery

* `startdualscan account` returns one opaque ID for a full scan.
* `startdualbatch accounts blocks_per_slice shard_or_null` returns an ID
  per account in request order. Supply one to four distinct accounts and
  1–4,096 blocks per slice. JSON null selects all paths. A shard number
  from 0 through 15 selects only 256 paths, ordered by branch then index.
  For example, `[[7,8],32,1]` scans receive indices 256–511 in each account.
  Scoped totals cover **only that shard**. The result includes `account`,
  optional `shard`, `index_source` and the number of shard values decrypted
  (`shards_read`). A scoped lookup checks key presence and authenticates
  only the requested page in each bank up to the first account match.
  It derives the selected paths on a miss. It cannot certify the contents of unrequested pages.
  Workers never overwrite the persisted index or the planner's cache.
* `resumedualscan scan_id` advances one paused job. The checkpoint lives in
  RAM for this unlocked session. On resume the worker removes disconnected
  entries by hash and reads from the common ancestor. The 4,096 setting
  runs to completion. Each job permits at most 8,192 block reads including
  retries. A new batch or single scan replaces all previous handles only
  after workers are idle.
* `getdualscan scan_id offset` uses a zero-based output offset. Poll at
  offset zero for `running`, `paused` (with `checkpoint_height`), `complete`
  or `failed`. Only complete results
  expose totals, best block, count and up to 256 outputs per page.
  Advance by the number returned until reaching count. The result is
  an immutable snapshot. Later spends, locks, reservations or reorgs
  can make it stale. Payment planning and signing always check live state.
* `canceldualscan scan_id` discards the handle immediately and requests
  cooperative cancellation. The worker may still be winding down.
  Lock, index clearing and shutdown discard active handles and results.
  Shutdown wakes and joins paused workers before Core releases the wallet.

#### Manual encrypted checkpoints

1. At `paused`, call `savedualscan scan_id slot` on the unlocked wallet.
   Slot 0 or 1 is explicitly overwritten in a synchronous transaction.
   Save each account separately. Back up the wallet after saving. Ordinary
   pauses, cancellation and shutdown do not write or refresh a disk slot.
2. After unlock, `restoredualscan slot` starts one new job with a fresh
   handle. The previous workers must be idle. Use `getdualscan` and
   `resumedualscan` as above. This operation is repeatable. The completed
   result reports the accepted prefix as `restored_height`. A shorter chain
   or different anchor restarts at zero. A later reorg can rewind further.
3. `discarddualcheckpoint slot` removes one saved record. Lock, cancellation
   and completion leave saved records intact. Index clearing removes them.

#### Opt-in automatic checkpoints

* `startdualautoscan accounts blocks_per_slice shard_or_null` runs continuously
  without waiting for resume calls. Supply one to four distinct accounts
  and a slice of 16–4,096 blocks. The minimum bounds synchronous writes.
  A successful nonempty slice replaces the automatic slot matching the
  account's position (0–3). The final verified snapshot is saved even
  for a short suffix. An empty chain has no progress to save. Use
  `getdualscan` to retrieve the completed snapshot, `auto_slot` and
  `checkpoint_writes`. Treat a failed job as incomplete.
* `restoredualautoscan slot` starts a fresh automatic job after unlock.
  It reuses that same automatic slot. Check the returned account, shard
  and tip before using results. Jobs save independently. An interrupted
  batch can leave slots at different heights or from different runs.
  After process failure, restart Core with the same data directory including
  its database logs. Wait for chain recovery, unlock and restore individually
  or with the batch command below. Handles from the old process are invalid. Only committed
  records are recoverable. A missing slot requires a new scan. A shorter or
  divergent chain discards the cached prefix. This does not test power loss.
  Automatic slots 0–1 retain their original mapping. Slots 2–3 use 390–391.
  Older binaries cannot read or clear the extra records.
* `discarddualautoscan slot` removes the automatic record. Cancel any
  active writer first. Cancellation and lock leave the last committed
  prefix available. A later save can overwrite it. Manual and automatic
  slots have independent encryption keys. Neither ordinary batch scans nor
  manual saves write automatic records.

#### Restore several accounts together

Pass one array to `restoredualbatch`. For example,
`[["auto",3,4,1],["manual",0,21,null]]` requests automatic slot 3 for
account 4, shard 1 and manual slot 0 for all paths of account 21.
Supply one to four records. Identify each expected account and scope
independently of the wallet file. Slots are numbered within each mode.
Repeated accounts or repeated slots within a mode are rejected.

The unlocked wallet authenticates every requested record, checks account,
shard and HD binding, then launches the jobs in request order. Missing,
damaged or mismatched records leave existing handles intact. A successful
launch replaces old handles. Poll each new ID independently. Automatic
jobs retain their original save slots. Manual jobs may pause again.
A failure after launch does not undo a sibling's completed saves. Check
each result against the live tip. Do not treat a scan as permission to
migrate funds.

Deletion cannot erase old backups or database logs.
Each fixed-size encrypted record in internal slots 290–293 and 390–391 uses the
wallet's existing slot-bound AES-GCM wrapper. It stores account, scope,
slice length, completed height, first derived recipient commitment, block
hash at that height, and one 32-bit word per possible block containing
serialized size and a match flag. Matching transactions are reread from
disk. No balance, availability, mempool state or private key is cached in
the record. Authentication errors fail closed. The anchor commits to the
prefix, and the final active-chain scan checks for reorgs and queries live
UTXOs and input holds. A saved checkpoint is a rebuildable optimization.
It provides no rollback protection against restoring an old wallet file
and cannot recover missing reservations. A backup still needs protection.

Account workers read block files and match scripts concurrently using
copied disk locations and expected hashes. Key derivation and the final
live balance check still use Core locks. Independent snapshots may have
different tips. Compare `bestblock` before combining them.
The [batch test](batch_scan_test.go) disconnects a checkpointed funding
block, restores a backup in another process, rejects damaged ciphertext
and tests cancellation, relock and live coin locks.

The [scale test](scale_test.go)
cycles through 2,048 receive paths to fund 10,000 distinct outpoints,
checks 40 pages and tests failure at 10,001 plus recovery on disconnect.
It reports three-sample warm scan and eight-input preview means. Compare
timings on the same machine. The planner skips building detailed RPC rows.

The history scan requires readable blocks and an unlocked wallet. Limits
are height 4,096, 4,096 mempool transactions, 64 MiB combined serialized
blocks and mempool, and 10,000 matched unspent outputs. Incomplete scans
fail. The scan holds chain locks and is intended for small disposable
nodes. No mainnet address, fee policy or transaction version is changed.

### Block verification measurements

Run `go test -count=1 -v -run '^TestDualBlockVerificationBudget$' ./integration/regtest`
with both `DOGECOIND` and `DOGECOIND_NATIVE_WALLET`. A stock miner builds
blocks with 0, 1, 8, 32 and 64 independent dual spends. Two other nodes
receive identical blocks without first admitting the spends. The test checks
exact transaction membership and both tips. The stock node applies only
legacy rules. The overlay additionally checks the dual signatures.

Reported bytes include block framing. Each elapsed time is one loopback
`submitblock` sample including RPC, decoding and chain processing. These
are v2 Regtest observations, with no timing threshold or activation change.
Run `go test -count=1 -run '^TestBlockV3' ./pkg/txv3` separately for the
DIP-PQ-0003 candidate limits. The aggregate fixture repeats one signed input
for size accounting only. Weight binds before verification units there, so
the independent counter tests also cover exactly 4,000 and 4,001 units.
