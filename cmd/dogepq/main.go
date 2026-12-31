// Command dogepq is the reference CLI for Dogecoin Post-Quantum Cryptography
// key generation, P2PQH Bech32m addresses, Commit-Reveal migration commitments
// and reveals, and Dogecoin block capacity benchmarks.
package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"os"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/bench"
	"github.com/dogecoinpq/dogecoin-pq/pkg/migration"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "keygen":
		cmdKeyGen(os.Args[2:])
	case "decode-addr":
		cmdDecodeAddr(os.Args[2:])
	case "upgrade-wallet-pages-regtest", "reconcile-wallet-regtest", "upgrade-wallet-regtest", "watch-wallet-regtest", "inspect-wallet-regtest":
		must(walletCommand(os.Args[1], os.Args[2:], os.Stdin, os.Stdout))
	case "upgrade-regtest", "watch-legacy-regtest":
		must(upgradeCommand(os.Args[1], os.Args[2:], os.Stdin, os.Stdout))
	case "journal-regtest":
		must(journalRegtest(os.Args[2:], os.Stdin, os.Stdout))
	case "batch-regtest":
		must(batchRegtest(os.Args[2:], os.Stdin, os.Stdout))
	case "reconcile-regtest":
		must(reconcileRegtest(os.Args[2:], os.Stdin, os.Stdout))
	case "plan-regtest":
		must(planRegtest(os.Args[2:], os.Stdin, os.Stdout))
	case "migrate-commit":
		cmdMigrateCommit(os.Args[2:])
	case "migrate-verify":
		cmdMigrateVerify(os.Args[2:])
	case "bench":
		cmdBench(os.Args[2:])
	case "sign-message", "verify-message":
		must(messageCommand(os.Args[1] == "sign-message", os.Args[2:], os.Stdin, os.Stdout))
	case "verify-draft":
		if len(os.Args) != 2 {
			usage()
			os.Exit(2)
		}
		must(verifyDraft(os.Stdin, os.Stdout))
	case "audit-exposure":
		cmdAuditExposure(os.Args[2:])
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Println(`dogepq — Dogecoin Post-Quantum Reference CLI

Usage:
  dogepq keygen         [-alg hybrid-mldsa44|mldsa44|mldsa65|slhdsa128s] [-net dq|tdq|rdq] [-show-private]
  dogepq decode-addr    -addr <dq1...|tdq1...|rdq1...>
  dogepq upgrade-wallet-pages-regtest -dir <private-dir> (private pipe, local graphical review)
  dogepq reconcile-wallet-regtest -dir <private-dir> (private pipe, read-only active node)
  dogepq upgrade-wallet-regtest -dir <private-dir> [-wizard] (private pipe, optional terminal review)
  dogepq watch-wallet-regtest -dir <private-dir> (private pipe, persistent legacy monitor)
  dogepq inspect-wallet-regtest -dir <private-dir> (offline attempt IDs, private pipe)
  dogepq upgrade-regtest -dir <private-receipt-dir>   (private wallet pipe, one plan confirmation)
  dogepq watch-legacy-regtest                          (private wallet pipe, read only)
  dogepq journal-regtest -dir <private-dir> -expect <plan-id> -head empty|inspect|anchored|<digest> [-anchor <receipt-dir>] [-append <checkpoint>|-restore <new-file>] < binary-journal-key
  dogepq batch-regtest -expect <plan-id> -index <zero-based> < batch-review.json
  dogepq reconcile-regtest -expect <plan-id> < checkpoint.json
  dogepq plan-regtest   -fee-koinu <per-batch> [-batch-size 1] [-expect <plan-id>] < inventory.json
  dogepq migrate-commit -legacy <D...> -dest <dq1...> -txid <64hex> [-vout 0]
  dogepq migrate-verify -commit-hash <64hex> -proof-file <reveal.json>
  dogepq sign-message   -net rdq -addr <P2PQH> -message-file <file> -snapshot <backup> [-account 0] [-index 0] < binary-recovery-key
  dogepq verify-message -net rdq -addr <P2PQH> -message-file <file> < proof.b64
  dogepq verify-draft   < public-proof.json  (draft signature only, no transaction checks)
  dogepq audit-exposure (-snapshot <file.json> | -rpc-url <url>) [-format json|markdown]
  dogepq bench          [-n 5]`)
}

func cmdKeyGen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	algName := fs.String("alg", "hybrid-mldsa44", "PQC algorithm: hybrid-mldsa44, mldsa44, mldsa65, slhdsa128s")
	netStr := fs.String("net", "dq", "Network HRP: dq (mainnet), tdq (testnet), rdq (regtest)")
	showPriv := fs.Bool("show-private", false, "Print raw hex private key (unsafe on shared terminals)")
	_ = fs.Parse(args)

	alg, err := pqc.ParseAlgorithm(*algName)
	must(err)
	spec, err := pqc.SpecOf(alg)
	must(err)
	kp, err := pqc.GenerateKey(alg)
	must(err)
	addr, err := address.EncodeP2PQH(address.Network(*netStr), alg, kp.PublicKey)
	must(err)

	out := map[string]any{
		"algorithm":    spec.Name,
		"alg_id":       fmt.Sprintf("0x%02x", byte(alg)),
		"standard":     spec.Standard,
		"nist_level":   spec.NISTLevel,
		"p2pqh_addr":   addr,
		"pubkey_bytes": len(kp.PublicKey),
		"sig_bytes":    spec.SigBytes,
		"pubkey_hex":   hex.EncodeToString(kp.PublicKey),
	}
	if *showPriv {
		out["privkey_hex"] = hex.EncodeToString(kp.PrivateKey)
	}
	writeJSON(out)
}

func cmdDecodeAddr(args []string) {
	fs := flag.NewFlagSet("decode-addr", flag.ExitOnError)
	addr := fs.String("addr", "", "Bech32m P2PQH address (dq1.../tdq1.../rdq1...)")
	_ = fs.Parse(args)
	if *addr == "" {
		fs.Usage()
		os.Exit(2)
	}
	dec, err := address.DecodeP2PQH(*addr)
	must(err)
	spec, err := pqc.SpecOf(dec.Algorithm)
	must(err)
	writeJSON(map[string]any{
		"network":         dec.Network,
		"version":         dec.Version,
		"alg_id":          fmt.Sprintf("0x%02x", byte(dec.Algorithm)),
		"algorithm":       spec.Name,
		"pubkey_hash_hex": hex.EncodeToString(dec.PubKeyHash[:]),
	})
}

func cmdMigrateCommit(args []string) {
	fs := flag.NewFlagSet("migrate-commit", flag.ExitOnError)
	legacy := fs.String("legacy", "", "Legacy Dogecoin Base58Check address (D...)")
	dest := fs.String("dest", "", "Destination P2PQH address (dq1...)")
	txid := fs.String("txid", "", "Legacy UTXO txid (64 hex chars)")
	vout := fs.Uint64("vout", 0, "Legacy UTXO vout index (0..4294967295)")
	_ = fs.Parse(args)

	if *legacy == "" || *dest == "" || *txid == "" {
		fs.Usage()
		os.Exit(2)
	}
	vout32, err := parseVoutUint32(*vout)
	must(err)
	salt, err := migration.NewSalt()
	must(err)
	intent := migration.Intent{
		LegacyAddress: *legacy,
		DestPQAddress: *dest,
		UTXO:          migration.UTXORef{TxID: *txid, Vout: vout32},
		SaltHex:       hex.EncodeToString(salt),
	}
	commit, err := migration.BuildCommitment(intent)
	must(err)

	writeJSON(map[string]any{
		"phase":               "1_commit_before_revealing_legacy_pubkey",
		"offline_only":        true,
		"chain_state_checked": false,
		"min_confirmations":   migration.MinCommitConfirmations,
		"commit_hash_hex":     commit.HashHex,
		"op_return_hex":       commit.OpReturnHex,
		"keep_secret_intent":  intent,
	})
}

func parseVoutUint32(v uint64) (uint32, error) {
	if v > math.MaxUint32 {
		return 0, fmt.Errorf("vout %d exceeds uint32 maximum (%d)", v, uint64(math.MaxUint32))
	}
	return uint32(v), nil
}

func cmdMigrateVerify(args []string) {
	fs := flag.NewFlagSet("migrate-verify", flag.ExitOnError)
	commitHash := fs.String("commit-hash", "", "Confirmed Phase-1 commit_hash_hex (64 hex chars)")
	proofFile := fs.String("proof-file", "", "Path to JSON-encoded RevealProof file")
	_ = fs.Parse(args)
	if *commitHash == "" || *proofFile == "" {
		fs.Usage()
		os.Exit(2)
	}
	out, err := runMigrateVerify(*commitHash, *proofFile)
	must(err)
	writeJSON(out)
}

func runMigrateVerify(commitHash, proofFile string) (map[string]any, error) {
	raw, err := os.ReadFile(proofFile)
	if err != nil {
		return nil, err
	}
	var proof migration.RevealProof
	if err := json.Unmarshal(raw, &proof); err != nil {
		return nil, err
	}
	if err := migration.VerifyReveal(commitHash, &proof); err != nil {
		return nil, err
	}
	if proof.Intent.LegacyAddress == "" {
		return nil, errors.New("empty legacy address")
	}
	return map[string]any{
		"offline_proof_valid":  true,
		"chain_state_checked":  false,
		"legacy_spend_checked": false,
		"legacy_addr":          proof.Intent.LegacyAddress,
		"dest_pq_addr":         proof.Intent.DestPQAddress,
		"commit_height":        proof.CommitHeight,
		"reveal_height":        proof.RevealHeight,
	}, nil
}

func cmdBench(args []string) {
	fs := flag.NewFlagSet("bench", flag.ExitOnError)
	n := fs.Int("n", 5, "Benchmark iterations per algorithm")
	_ = fs.Parse(args)

	rows, err := bench.Run(*n)
	must(err)
	fmt.Printf("%-26s %-18s %6s %6s %7s %8s %7s %8s %7s %7s %7s %7s\n",
		"Algorithm", "Standard", "Pub(B)", "Sig(B)", "Tx(B)", "Tx/1MB", "1MB-TPS", "Tx/8MB*", "8MB-TPS", "KG(ms)", "Sgn(ms)", "Ver(ms)")
	fmt.Println("----------------------------------------------------------------------------------------------------------------------------------")
	for _, r := range rows {
		fmt.Printf("%-26s %-18s %6d %6d %7d %8d %7.2f %8d %7.2f %7.2f %7.2f %7.2f\n",
			r.Name, r.Standard, r.PubKeyBytes, r.SigBytes, r.EstTxBytes,
			r.Legacy1MBTxBlock, r.Legacy1MBTPS, r.PQWeight8MBTxBlock, r.PQWeight8MBTPS,
			r.KeyGenMs, r.SignMs, r.VerifyMs)
	}
	fmt.Println("\n* 8MB PQ-Weight = DIP-PQ-0003 budget (8,000,000 WU & 4,000 PQ SigOps/block, 60s block interval)")
}

func writeJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	must(enc.Encode(v))
}

func must(err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}
