// Command dogepq is the reference CLI for Dogecoin Post-Quantum Cryptography
// key generation, P2PQH Bech32m addresses, Commit-Reveal migration commitments,
// and Dogecoin block capacity benchmarks.
package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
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
	case "migrate-commit":
		cmdMigrateCommit(os.Args[2:])
	case "bench":
		cmdBench(os.Args[2:])
	case "verify-draft":
		if len(os.Args) != 2 {
			usage()
			os.Exit(2)
		}
		must(verifyDraft(os.Stdin, os.Stdout))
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
  dogepq keygen         [-alg mldsa44|mldsa65|slhdsa128s] [-net dq|tdq|rdq]
  dogepq migrate-commit -legacy <D...> -dest <dq1...> -txid <64hex> [-vout 0]
  dogepq bench          [-n 5]`)
	fmt.Println("  dogepq verify-draft   < public-proof.json  (draft signature only, no transaction checks)")
}

func cmdKeyGen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	algName := fs.String("alg", "mldsa44", "PQC algorithm: mldsa44, mldsa65, slhdsa128s")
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
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	must(enc.Encode(out))
}

func cmdMigrateCommit(args []string) {
	fs := flag.NewFlagSet("migrate-commit", flag.ExitOnError)
	legacy := fs.String("legacy", "", "Legacy Dogecoin P2PKH address (D...)")
	dest := fs.String("dest", "", "Destination P2PQH address (dq1...)")
	txid := fs.String("txid", "", "Legacy UTXO txid (64 hex chars)")
	vout := fs.Uint("vout", 0, "Legacy UTXO vout index")
	_ = fs.Parse(args)

	if *legacy == "" || *dest == "" || *txid == "" {
		fs.Usage()
		os.Exit(2)
	}
	salt, err := migration.NewSalt()
	must(err)
	intent := migration.Intent{
		LegacyAddress: *legacy,
		DestPQAddress: *dest,
		UTXO:          migration.UTXORef{TxID: *txid, Vout: uint32(*vout)},
		SaltHex:       hex.EncodeToString(salt),
	}
	commit, err := migration.BuildCommitment(intent)
	must(err)

	out := map[string]any{
		"phase":              "1_commit_before_revealing_legacy_pubkey",
		"min_confirmations":  migration.MinCommitConfirmations,
		"commit_hash_hex":    commit.HashHex,
		"op_return_hex":      commit.OpReturnHex,
		"keep_secret_intent": intent,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	must(enc.Encode(out))
}

func cmdBench(args []string) {
	fs := flag.NewFlagSet("bench", flag.ExitOnError)
	n := fs.Int("n", 5, "Benchmark iterations per algorithm")
	_ = fs.Parse(args)

	rows, err := bench.Run(*n)
	must(err)
	fmt.Printf("%-20s %-18s %7s %7s %8s %9s %7s %8s %8s %8s\n",
		"Algorithm", "Standard", "Pub(B)", "Sig(B)", "Tx(B)", "Tx/1MB", "TPS", "KG(ms)", "Sign(ms)", "Ver(ms)")
	fmt.Println("-----------------------------------------------------------------------------------------------------------------")
	for _, r := range rows {
		fmt.Printf("%-20s %-18s %7d %7d %8d %9d %7.2f %8.2f %8.2f %8.2f\n",
			r.Name, r.Standard, r.PubKeyBytes, r.SigBytes, r.EstTxBytes,
			r.Legacy1MBTxBlock, r.Legacy1MBTPS, r.KeyGenMs, r.SignMs, r.VerifyMs)
	}
}

func must(err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}
