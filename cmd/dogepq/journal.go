package main

import (
	"encoding/json"
	"flag"
	"io"
	"os"

	"github.com/dogecoinpq/dogecoin-pq/pkg/migration"
)

func journalRegtest(args []string, src io.Reader, dst io.Writer) error {
	fs := flag.NewFlagSet("journal-regtest", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var req migration.JournalRequest
	var appendFile string
	fs.StringVar(&req.Directory, "dir", "", "private journal directory")
	fs.StringVar(&req.Anchor, "anchor", "", "independent private receipt directory")
	fs.StringVar(&req.PlanID, "expect", "", "reviewed plan ID")
	fs.StringVar(&req.Head, "head", "", "previous journal digest")
	fs.StringVar(&appendFile, "append", "", "checkpoint file")
	fs.StringVar(&req.Restore, "restore", "", "new private checkpoint file")
	for i := 0; i < len(args); i += 2 {
		if i+1 == len(args) || len(args[i]) < 2 || args[i][0] != '-' || fs.Lookup(args[i][1:]) == nil || args[i+1] == "" {
			return migration.ErrJournal
		}
	}
	if fs.Parse(args) != nil || fs.NArg() != 0 || (appendFile != "" && req.Restore != "") {
		return migration.ErrJournal
	}
	var flags int
	fs.Visit(func(*flag.Flag) { flags++ })
	if flags != len(args)/2 || len(args)%2 != 0 {
		return migration.ErrJournal
	}
	key, err := io.ReadAll(io.LimitReader(src, 33))
	defer clear(key)
	if err != nil || len(key) != 32 {
		return migration.ErrJournal
	}
	if appendFile != "" {
		st, err := os.Lstat(appendFile)
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
			return migration.ErrJournal
		}
		f, err := os.Open(appendFile)
		if err != nil {
			return migration.ErrJournal
		}
		defer f.Close()
		actual, err := f.Stat()
		if err != nil || actual.Mode().Perm() != 0600 || !os.SameFile(st, actual) {
			return migration.ErrJournal
		}
		req.Append = f
	}
	status, err := migration.JournalRegtest(req, key)
	if err != nil {
		return err
	}
	return json.NewEncoder(dst).Encode(status)
}
