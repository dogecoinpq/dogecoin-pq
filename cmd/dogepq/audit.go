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
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func runAuditExposure(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("audit-exposure", flag.ContinueOnError)
	snapshotPath := fs.String("snapshot", "", "Path to offline public UTXO/block JSON snapshot (read-only)")
	rpcURL := fs.String("rpc-url", "", "Local Dogecoin Core read-only JSON-RPC URL (e.g. http://127.0.0.1:22555)")
	rpcUser := fs.String("rpc-user", os.Getenv("DOGECOIN_RPC_USER"), "RPC username (defaults to $DOGECOIN_RPC_USER)")
	rpcPass := fs.String("rpc-pass", os.Getenv("DOGECOIN_RPC_PASS"), "RPC password (defaults to $DOGECOIN_RPC_PASS)")
	network := fs.String("net", "mainnet", "Network label for report metadata (mainnet, testnet, regtest)")
	startHeight := fs.Int64("start-height", 0, "RPC scan start block height (>= 0)")
	endHeight := fs.Int64("end-height", -1, "RPC scan end block height (-1 = current tip)")
	format := fs.String("format", "json", "Output format: json or markdown")
	timeoutSec := fs.Int("timeout", 30, "RPC HTTP timeout in seconds")
	if err := fs.Parse(args); err != nil {
		return err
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
		if *timeoutSec <= 0 {
			return errors.New("-timeout must be positive")
		}
		if *startHeight < 0 {
			return errors.New("-start-height must be >= 0")
		}
		if *endHeight < -1 {
			return errors.New("-end-height must be -1 (tip) or >= 0")
		}
		client, cerr := audit.NewRPCClient(*rpcURL, *rpcUser, *rpcPass, time.Duration(*timeoutSec)*time.Second)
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
		return nil, fmt.Errorf("parse snapshot JSON: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, errors.New("parse snapshot JSON: unexpected trailing data")
	}
	aud := audit.NewAuditor("snapshot", network)
	if err := aud.ApplySnapshot(snap); err != nil {
		return nil, err
	}
	return aud.Report()
}
