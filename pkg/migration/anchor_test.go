package migration

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExternalReceipts(t *testing.T) {
	req, key, data := journalFixture(t)
	defer clear(key)
	req.Anchor = journalDir(t)
	run := func(q JournalRequest, ok bool) *JournalStatus {
		t.Helper()
		status, err := JournalRegtest(q, key)
		if (err == nil) != ok || (status != nil) != ok || ok && !status.Anchored {
			t.Fatalf("expected success=%v, got %v", ok, err)
		}
		return status
	}
	appendRecord := func(q JournalRequest, ok bool) *JournalStatus {
		t.Helper()
		q.Append = bytes.NewReader(data)
		return run(q, ok)
	}
	first := appendRecord(req, true)
	req.Head = "anchored"
	if run(req, true).Head != first.Head {
		t.Fatal("reopen")
	}
	second := appendRecord(req, true)
	path := func(n int) string { return filepath.Join(req.Anchor, receiptName(n)) }
	if b, err := os.ReadFile(path(2)); err != nil || len(b) != 32 {
		t.Fatal("receipt size")
	}
	other := journalDir(t)
	move := func(src, dst string) {
		t.Helper()
		if err := os.Rename(src, dst); err != nil {
			t.Fatal(err)
		}
	}
	tail := filepath.Join(req.Directory, "000002.dpqj")
	moved := filepath.Join(other, "tail")
	move(tail, moved)
	run(req, false)
	appendRecord(req, false)
	stale := req
	stale.Head = first.Head
	run(stale, false)
	stale.Restore = filepath.Join(other, "restored")
	stale.Head = "anchored"
	run(stale, false)
	if _, err := os.Stat(stale.Restore); !os.IsNotExist(err) {
		t.Fatal("stale export")
	}
	move(moved, tail)
	// Simulate interruption after publishing the journal but before its receipt.
	move(path(2), moved)
	run(req, false)
	appendRecord(req, false)
	stale.Restore = ""
	stale.Head = first.Head
	run(stale, false)
	if _, err := os.Stat(path(2)); !os.IsNotExist(err) {
		t.Fatal("adopted untrusted suffix")
	}
	stale.Head = second.Head
	run(stale, true)
	run(req, true)
	// A valid earlier encrypted branch with the same length cannot replace this one.
	fork := req
	fork.Directory = journalDir(t)
	fork.Anchor = journalDir(t)
	fork.Head = "empty"
	appendRecord(fork, true)
	fork.Head = "anchored"
	appendRecord(fork, true)
	fork.Anchor = req.Anchor
	run(fork, false)
	move(path(1), filepath.Join(other, "gap"))
	run(req, false)
	run(stale, false)
	if err := os.WriteFile(path(1), make([]byte, 32), 0600); err != nil {
		t.Fatal(err)
	}
	run(req, false)
	run(stale, false)
}

func TestReceiptEnrollment(t *testing.T) {
	req, key, data := journalFixture(t)
	defer clear(key)
	req.Append = bytes.NewReader(data)
	old, err := JournalRegtest(req, key)
	if err != nil {
		t.Fatal(err)
	}
	req.Append = nil
	req.Head = old.Head
	req.Anchor = journalDir(t)
	fail := func(q JournalRequest) {
		t.Helper()
		if r, err := JournalRegtest(q, key); err == nil || r != nil {
			t.Fatal("unsafe receipt enrollment")
		}
	}
	for _, head := range []string{"anchored", "empty", "inspect", strings.Repeat("a", 64)} {
		bad := req
		bad.Head = head
		fail(bad)
	}
	nested := filepath.Join(req.Directory, "anchor")
	if err := os.Mkdir(nested, 0700); err != nil {
		t.Fatal(err)
	}
	if separateDirs(nested, req.Directory) || separateDirs(req.Directory, nested) || separateDirs(req.Directory, req.Directory) {
		t.Fatal("overlapping directories")
	}
	if err := os.Remove(nested); err != nil {
		t.Fatal(err)
	}
	if status, err := JournalRegtest(req, key); err != nil || !status.Anchored {
		t.Fatal("pinned adoption", err)
	}
	req.Head = "anchored"
	req.Restore = filepath.Join(req.Anchor, "export")
	fail(req)
	req.Restore = ""
	if err := os.Chmod(filepath.Join(req.Anchor, receiptName(1)), 0644); err != nil {
		t.Fatal(err)
	}
	fail(req)
	req.Anchor = ""
	fail(req)
}
