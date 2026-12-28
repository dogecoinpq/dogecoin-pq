package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/dogecoinpq/dogecoin-pq/pkg/audit"
)

const maxAuditSnapshotBytes = 64 * 1024 * 1024 // 64 MiB safety cap

func cmdAuditExposure(args []string) {
	if err := runAuditExposure(args, os.Stdout); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func runAuditExposure(args []string, out io.Writer) error {
	return auditExposure(args, out, os.Stderr)
}

func auditExposure(args []string, out, diag io.Writer) error {
	fs := flag.NewFlagSet("audit-exposure", flag.ContinueOnError)
	fs.SetOutput(diag)
	fs.Usage = func() {
		fmt.Fprintln(diag, "Usage: dogepq audit-exposure (-snapshot FILE | -rpc-url URL)")
		fmt.Fprintln(diag, "For loopback RPC, set DOGECOIN_RPC_USER and DOGECOIN_RPC_PASS in the environment only.")
		fs.PrintDefaults()
	}
	snapshotPath := fs.String("snapshot", "", "Path to offline public UTXO/block JSON snapshot (read-only)")
	rpcURL := fs.String("rpc-url", "", "Local Dogecoin Core read-only JSON-RPC URL (e.g. http://127.0.0.1:22555)")
	network := fs.String("net", "mainnet", "Network label for report metadata (mainnet, testnet, regtest)")
	startHeight := fs.Int64("start-height", 0, "RPC scan start block height (>= 0)")
	endHeight := fs.Int64("end-height", -1, "RPC scan end block height (-1 = current tip)")
	format := fs.String("format", "json", "Output format: json or markdown")
	timeoutSec := fs.Int("timeout", 30, "RPC HTTP timeout in seconds")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if fs.NArg() != 0 {
		return errors.New("unexpected positional argument")
	}
	switch *network {
	case "mainnet", "testnet", "regtest":
	default:
		return errors.New("invalid network label")
	}
	hasSnapshot := strings.TrimSpace(*snapshotPath) != ""
	hasRPC := strings.TrimSpace(*rpcURL) != ""
	if hasSnapshot == hasRPC {
		return errors.New("specify exactly one of -snapshot or -rpc-url")
	}

	var (
		report *audit.Report
		err    error
	)
	if hasSnapshot {
		report, err = runAuditFromSnapshot(*snapshotPath, *network)
	} else {
		if *timeoutSec <= 0 || *timeoutSec > 86400 {
			return errors.New("-timeout must be 1..86400 seconds")
		}
		if *startHeight < 0 {
			return errors.New("-start-height must be >= 0")
		}
		if *endHeight < -1 {
			return errors.New("-end-height must be -1 (tip) or >= 0")
		}
		// Never register authentication values as flag defaults or accept them in argv.
		client, cerr := audit.NewRPCClient(*rpcURL, os.Getenv("DOGECOIN_RPC_USER"), os.Getenv("DOGECOIN_RPC_PASS"), time.Duration(*timeoutSec)*time.Second)
		if cerr != nil {
			return cerr
		}
		report, err = audit.ScanBlockRange(context.Background(), client, *network, *startHeight, *endHeight)
	}
	if err != nil {
		return err
	}

	switch strings.ToLower(strings.TrimSpace(*format)) {
	case "json":
		raw, err := report.RenderJSON()
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, string(raw))
		return err
	case "markdown", "md":
		_, err := fmt.Fprint(out, report.RenderMarkdown())
		return err
	default:
		return fmt.Errorf("unsupported -format %q (use json or markdown)", *format)
	}
}

func runAuditFromSnapshot(path, network string) (*audit.Report, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxAuditSnapshotBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxAuditSnapshotBytes {
		return nil, fmt.Errorf("snapshot exceeds %d bytes", maxAuditSnapshotBytes)
	}
	var snap audit.Snapshot
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&snap); err != nil {
		return nil, errors.New("invalid snapshot JSON or unknown field")
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, errors.New("parse snapshot JSON: unexpected trailing data")
	}
	switch snap.Network {
	case "", "mainnet", "testnet", "regtest":
	default:
		return nil, errors.New("invalid snapshot network label")
	}
	aud := audit.NewAuditor("snapshot", network)
	if err := aud.ApplySnapshot(snap); err != nil {
		return nil, err
	}
	return aud.Report()
}
