package main

import (
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestJournalCLI(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	rand.Read(key)
	defer clear(key)
	args := []string{"-dir", dir, "-head", "empty", "-expect", strings.Repeat("ab", 32)}
	var out bytes.Buffer
	if err := journalRegtest(args, bytes.NewReader(key), &out); err != nil || !strings.Contains(out.String(), `"count":0`) {
		t.Fatal("empty journal", err)
	}
	reject := func(k []byte, more ...string) {
		t.Helper()
		out.Reset()
		if err := journalRegtest(append(args, more...), bytes.NewReader(k), &out); err == nil || out.Len() != 0 {
			t.Fatal("invalid command")
		}
	}
	reject(key[:31])
	reject(append(bytes.Clone(key), 0))
	reject(key, "-head", "inspect")
	reject(key, "-append", "")
	reject(key, "-append", "test", "-restore", "other")
}

func testJournalCLIWrite(t *testing.T, plan, checkpoint string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	rand.Read(key)
	defer clear(key)
	args := []string{"-dir", dir, "-head", "empty", "-expect", plan, "-append"}
	var out bytes.Buffer
	reject := func(path string) {
		t.Helper()
		out.Reset()
		if err := journalRegtest(append(args, path), bytes.NewReader(key), &out); err == nil || out.Len() != 0 {
			t.Fatal("unsafe checkpoint path")
		}
	}
	// Source is deliberately outside the journal, so it cannot affect its listing.
	src := filepath.Join(t.TempDir(), "checkpoint.local.json")
	if err := os.WriteFile(src, []byte(checkpoint), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(src, 0644); err != nil {
		t.Fatal(err)
	}
	reject(src)
	if err := os.Chmod(src, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(src, src+".link"); err != nil {
		t.Fatal(err)
	}
	reject(src + ".link")
	if err := journalRegtest(append(args, src), bytes.NewReader(key), &out); err != nil || !strings.Contains(out.String(), `"count":1`) || strings.Contains(out.String(), "PRIVATE_LABEL") {
		t.Fatal("private source", err)
	}
}
