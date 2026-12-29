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
