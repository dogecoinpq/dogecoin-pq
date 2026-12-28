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

## Limits

An external builder supplies the experimental script. Raw signing proves
neither safe display by the old wallet UI nor a production migration workflow.
The harness restores the new destination from a separate [encrypted account snapshot](DIP-PQ-0005-wallet-derivation-and-recovery.md). It exercises one unencrypted Core wallet and
one script type under permissive Regtest policy. Hardware devices, encrypted
and historical wallet backups, multi-party policies, fee selection and
standard network relay require separate tests.

The first spend remains authorized by ordinary ECDSA. It reveals the legacy
public key and provides no new protection while awaiting confirmation.
[DPQ1](DIP-PQ-0002-commit-reveal-migration.md) remains an offline intent
experiment. The test grants no priority to commitments. Any deployment also
needs activation coordination, independent review and a recovery plan for
owners who cannot upgrade promptly.
