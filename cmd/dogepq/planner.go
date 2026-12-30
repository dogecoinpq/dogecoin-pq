package main

import (
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"strconv"

	"github.com/dogecoinpq/dogecoin-pq/pkg/migration"
)

func planRegtest(args []string, src io.Reader, dst io.Writer) error {
	fs := flag.NewFlagSet("plan-regtest", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fee := fs.Int64("fee-koinu", 0, "explicit fee per transaction")
	size := fs.Int("batch-size", 1, "maximum inputs per transaction")
	var expected string
	check := false
	fs.Func("expect", "reviewed plan ID", func(s string) error { expected = s; check = true; return nil })
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return errors.New("plan-regtest: invalid command options")
	}
	inv, err := migration.ReadInventory(src)
	if err != nil {
		return err
	}
	p, err := migration.PlanRegtest(inv, *size, *fee)
	if err != nil {
		return err
	}
	if check {
		id, err := hex.DecodeString(expected)
		actual, _ := hex.DecodeString(p.Digest)
		if err != nil || len(id) != 32 || subtle.ConstantTimeCompare(id, actual) != 1 {
			return errors.New("plan changed or invalid plan ID, review a fresh snapshot")
		}
	}
	return json.NewEncoder(dst).Encode(p)
}

func reconcileRegtest(args []string, src io.Reader, dst io.Writer) error {
	if len(args) != 2 || args[0] != "-expect" {
		return errors.New("reconcile-regtest requires one independently saved plan ID")
	}
	report, err := migration.ReconcileRegtest(src, args[1])
	if err != nil {
		return err
	}
	return json.NewEncoder(dst).Encode(report)
}

func batchRegtest(args []string, src io.Reader, dst io.Writer) error {
	if len(args) != 4 || args[0] != "-expect" || args[2] != "-index" {
		return migration.ErrBatchReview
	}
	index, err := strconv.Atoi(args[3])
	if err != nil || strconv.Itoa(index) != args[3] {
		return migration.ErrBatchReview
	}
	batch, err := migration.ReviewBatchRegtest(src, args[1], index)
	if err != nil {
		return err
	}
	return json.NewEncoder(dst).Encode(batch)
}
