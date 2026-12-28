# Dogecoin Core Regtest boundary

Supply an absolute path to an unmodified [Dogecoin Core 1.14.9 daemon](https://github.com/dogecoin/dogecoin/releases/tag/v1.14.9).
Verify the chosen release archive against its published checksum first.

```sh
DOGECOIND=/absolute/path/to/dogecoind go test -count=1 -v -timeout=3m ./integration/regtest
```

The test skips when `DOGECOIND` is unset. The separate CI job verifies a pinned
Linux archive and runs the test with the race detector. The harness creates a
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
