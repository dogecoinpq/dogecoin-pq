//go:build dip360regtest

package node

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/cockroachdb/pebble"
)

// Exercise real synced Pebble batches, including both outcomes of a
// power-loss window. All files below belong to one disposable test.
func TestDIP360Database(t *testing.T) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	cwd, err := os.Getwd()
	check(err)
	tmp := t.TempDir()
	check(os.Chmod(tmp, 0700))
	check(os.Chdir(tmp))
	defer func() { check(os.Chdir(cwd)) }()
	dir, err := os.Open(".")
	check(err)
	defer dir.Close()
	c := newRegChain()
	check(c.connect(regTestBlock(t, c.ids[0], 1, 1)))
	legacy, err := c.snapshot()
	check(err)
	check(os.WriteFile(regStateFile, legacy, 0600))
	d, c, err := regOpen(dir, "")
	check(err)
	if len(c.blocks) != 1 || d.written != 1 || d.epoch != 1 {
		t.Fatal("v1 import")
	}
	old := d.seal
	check(d.db.Checkpoint("older"))
	check(os.Chmod("older", 0700))
	check(c.connect(regTestBlock(t, c.ids[1], 2, 2)))
	check(d.commit(c))
	if d.epoch != 2 || d.written != 1 {
		t.Fatal("rewrote common prefix")
	}
	current := d.seal
	receipt := strings.ToUpper(hex.EncodeToString(current[:]))
	check(d.db.Close())

	// Restore an actual older whole database. A local floor detects a DB-only
	// rollback. A separate controller receipt detects a paired rollback.
	reject := func(expected string, want error) {
		t.Helper()
		other, _, err := regOpen(dir, expected)
		if other != nil {
			other.db.Close()
		}
		if !errors.Is(err, want) {
			t.Fatalf("got %v want %v", err, want)
		}
	}
	check(os.Rename(regDBPath, "latest"))
	reject("", errRollback)
	check(os.Rename("older", regDBPath))
	reject("", errRollback)
	check(writeFloor(dir, old[:]))
	reject(receipt, errRollback)
	check(os.Rename(regDBPath, "older"))
	check(os.Rename("latest", regDBPath))
	reject("", errRollback)
	check(os.Rename(regFloor, "missing"))
	reject("", errRollback)
	check(os.Rename("missing", regFloor))
	check(writeFloor(dir, current[:]))
	reject(receipt[:62], errRollback)
	reject(receipt+"00", errRollback)
	reject(strings.Repeat("z", 64), errRollback)

	// The durable prepare record must resolve to an entire old or new state.
	for _, pair := range [][]byte{append(old[:], current[:]...), append(current[:], old[:]...)} {
		check(writeFloor(dir, pair))
		d, c, err = regOpen(dir, receipt)
		check(err)
		floor, err := readFloor()
		check(err)
		if !bytes.Equal(floor, current[:]) || len(c.blocks) != 2 || c.coins.Count() != 2 {
			t.Fatal("interrupted batch recovery")
		}
		check(d.db.Close())
	}
	check(writeFloor(dir, make([]byte, 64)))
	reject("", errRollback)
	check(writeFloor(dir, current[:]))
	d, _, err = regOpen(dir, receipt)
	check(err)
	check(d.db.Delete(regKey('B', 0), pebble.Sync))
	check(d.db.Close())
	reject(receipt, errState)
	unchanged, err := os.ReadFile(regStateFile)
	check(err)
	if !bytes.Equal(unchanged, legacy) {
		t.Fatal("modified v1 file")
	}
	t.Log("v1 import, suffix-only write, stale database, paired rollback, missing floor, interrupted batches and missing row checked")
}
