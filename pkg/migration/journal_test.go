package migration

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func journalDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func journalFixture(t *testing.T) (JournalRequest, []byte, []byte) {
	t.Helper()
	inv := sample()
	inv.Unspent[0].Account = "private-label"
	p, err := PlanRegtest(inv, 2, 1000)
	if err != nil {
		t.Fatal(err)
	}
	c := Checkpoint{Inventory: inv, BatchSize: 2, Fee: 1000}
	for _, b := range p.Batches {
		depth, pool, was := int64(0), false, false
		o := Observation{Confirmations: &depth, InPool: &pool, WasConfirmed: &was}
		for _, in := range b.Inputs {
			available := true
			o.Inputs = append(o.Inputs, InputCheck{in.TxID, &in.Vout, &available})
		}
		c.Observations = append(c.Observations, o)
	}
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	rand.Read(key)
	return JournalRequest{Directory: journalDir(t), PlanID: p.Digest, Head: "empty"}, key, data
}

func TestJournalRestart(t *testing.T) {
	req, key, data := journalFixture(t)
	defer clear(key)
	run := func(q JournalRequest, k []byte, ok bool) *JournalStatus {
		t.Helper()
		status, err := JournalRegtest(q, k)
		if ok != (err == nil) || ok != (status != nil) {
			t.Fatalf("journal success=%v, got %v", ok, err)
		}
		return status
	}
	write := func(q JournalRequest, raw []byte, ok bool) *JournalStatus {
		t.Helper()
		q.Append = bytes.NewReader(raw)
		return run(q, key, ok)
	}
	first := write(req, data, true)
	if first.Count != 1 || len(first.Head) != 64 {
		t.Fatal("missing first record")
	}
	write(req, data, false)
	req.Head = first.Head
	run(req, bytes.Repeat([]byte{1}, 32), false)
	bad := req
	bad.PlanID = strings.Repeat("af", 32)
	run(bad, key, false)
	write(req, bytes.Replace(data, []byte("private-label"), []byte("changed"), 1), false)
	write(req, data[:len(data)/2], false)
	path := func(name string) string { return filepath.Join(req.Directory, name) }
	if err := os.WriteFile(path(".pending-crash"), []byte("interrupted"), 0600); err != nil {
		t.Fatal(err)
	}
	run(req, key, true)
	second := write(req, data, true)
	if second.Count != 2 || first.Head == second.Head {
		t.Fatal("unexpected head")
	}
	run(req, key, false)
	req.Head = "inspect"
	if status := run(req, key, true); !status.InspectedOnly || status.Head != second.Head {
		t.Fatal("crash discovery")
	}
	write(req, data, false)
	req.Restore = filepath.Join(journalDir(t), "restored.local.json")
	run(req, key, false)
	req.Head = second.Head
	run(req, key, true)
	run(req, key, false)
	restored, err := os.ReadFile(req.Restore)
	if err != nil || !bytes.Equal(restored, data) {
		t.Fatal("restore mismatch")
	}
	st, err := os.Stat(req.Restore)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("restore mode")
	}
	req.Restore = ""
	a, err := os.ReadFile(path("000001.dpqj"))
	if err != nil || bytes.Contains(a, []byte("private-label")) {
		t.Fatal("plaintext record")
	}
	b, err := os.ReadFile(path("000002.dpqj"))
	if err != nil || bytes.Equal(a, b) {
		t.Fatal("reused ciphertext")
	}
	if err := os.Rename(path("000002.dpqj"), path(".pending-old")); err != nil {
		t.Fatal(err)
	}
	run(req, key, false)
	if err := os.WriteFile(path("000002.dpqj"), a, 0600); err != nil {
		t.Fatal(err)
	}
	req.Head = "inspect"
	run(req, key, false)
	b[len(b)-1] ^= 1
	if err := os.WriteFile(path("000002.dpqj"), b, 0600); err != nil {
		t.Fatal(err)
	}
	run(req, key, false)
}

func TestJournalRaceAndModes(t *testing.T) {
	req, key, data := journalFixture(t)
	defer clear(key)
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func(q JournalRequest) {
			q.Append = bytes.NewReader(data)
			_, err := JournalRegtest(q, key)
			results <- err
		}(req)
	}
	if a, b := <-results, <-results; (a == nil) == (b == nil) {
		t.Fatalf("expected exactly one writer, got %v %v", a, b)
	}
	req.Head = "inspect"
	status, err := JournalRegtest(req, key)
	if err != nil || status.Count != 1 {
		t.Fatal("unreadable winner")
	}
	if err := os.Chmod(filepath.Join(req.Directory, "000001.dpqj"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := JournalRegtest(req, key); err == nil {
		t.Fatal("unsafe file mode")
	}
	req.Directory = journalDir(t)
	if err := os.Chmod(req.Directory, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := JournalRegtest(req, key); err == nil {
		t.Fatal("unsafe directory")
	}
}

func TestJournalPaths(t *testing.T) {
	req, key, data := journalFixture(t)
	defer clear(key)
	fail := func(q JournalRequest) {
		t.Helper()
		if result, err := JournalRegtest(q, key); err == nil || result != nil {
			t.Fatal("accepted unsafe journal operation")
		}
	}
	dir := journalDir(t)
	req.Restore = filepath.Join(dir, "missing")
	fail(req)
	req.Restore = ""
	req.Append = bytes.NewReader(data)
	first, err := JournalRegtest(req, key)
	if err != nil {
		t.Fatal(err)
	}
	req.Head = first.Head
	req.Append = nil
	unsafe := journalDir(t)
	if err := os.Chmod(unsafe, 0755); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(req.Directory, "copy"), dir + "/", filepath.Join(dir, ".pending-copy"), filepath.Join(unsafe, "copy")} {
		req.Restore = path
		fail(req)
	}
	req.Restore = ""
	link := filepath.Join(dir, "link")
	if err := os.Symlink(req.Directory, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{link, link + "/", link + "/."} {
		q := req
		q.Directory = path
		fail(q)
	}
	record := filepath.Join(req.Directory, "000001.dpqj")
	moved := filepath.Join(req.Directory, "000002.dpqj")
	if err := os.Rename(record, moved); err != nil {
		t.Fatal(err)
	}
	fail(req)
	if err := os.Symlink("000002.dpqj", record); err != nil {
		t.Fatal(err)
	}
	fail(req)
	req.Directory = journalDir(t)
	req.Head = "inspect"
	for i := 1; i <= maxRecords+1; i++ {
		if err := os.WriteFile(filepath.Join(req.Directory, fmt.Sprintf("%06d.dpqj", i)), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	fail(req)
}
