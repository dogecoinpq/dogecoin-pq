package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/dogecoinpq/dogecoin-pq/pkg/compare"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

func cmdCompareL1(args []string) {
	if err := runCompareL1(args, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func runCompareL1(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("compare-l1", flag.ContinueOnError)
	algName := fs.String("alg", "mldsa44", "PQC algorithm: hybrid-mldsa44, mldsa44, mldsa65, slhdsa128s")
	iters := fs.Int("n", 3, "Verification benchmark iterations")
	auxBytes := fs.Int("auxpow-bytes", compare.DefaultAuxPoWBytes, "Assumed AuxPoW overhead bytes per block")
	format := fs.String("format", "markdown", "Output format: markdown or json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *iters <= 0 {
		return fmt.Errorf("-n must be positive")
	}
	alg, err := pqc.ParseAlgorithm(*algName)
	if err != nil {
		return err
	}
	rep, err := compare.Run(compare.Config{
		Algorithm:        alg,
		AuxPoWBytes:      *auxBytes,
		VerifyIterations: *iters,
	})
	if err != nil {
		return err
	}
	switch strings.ToLower(strings.TrimSpace(*format)) {
	case "json":
		raw, err := rep.RenderJSON()
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, string(raw))
		return err
	case "markdown", "md":
		_, err := fmt.Fprint(out, rep.RenderMarkdown())
		return err
	default:
		return fmt.Errorf("unsupported -format %q (use markdown or json)", *format)
	}
}
