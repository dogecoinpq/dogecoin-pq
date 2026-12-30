//go:build dip360regtest

package node

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"testing"

	"github.com/cockroachdb/pebble"
)

func TestDIP360Disk(t *testing.T) {
	badCount := make([]byte, bucketCount*36)
	binary.LittleEndian.PutUint32(badCount, 0xffffffff)
	if _, err := decodeDirectory(badCount); err == nil {
		t.Fatal("oversized bucket count")
	}
	s := regSession{peers: []uint16{1, 2}, retry: make(map[uint16]regRetry)}
	s.mark(1, true)
	s.updateOutage()
	if s.outages != 0 {
		t.Fatal("one failed peer")
	}
	s.round++
	s.mark(2, true)
	s.updateOutage()
	s.updateOutage()
	if !s.offline || s.outages != 1 {
		t.Fatal("staggered outage")
	}
	s.mark(1, false)
	s.updateOutage()
	if s.offline || s.recoveries != 1 {
		t.Fatal("staggered recovery")
	}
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
	d, c, err := regOpen(dir, "")
	check(err)
	for len(c.blocks) < diskHeight-1 {
		check(c.connect(indexBlock(t, c)))
	}
	id := c.blocks[1].Txs[0].TxHash()
	check(d.commit(c))
	if c.disk || d.index.live != nil {
		t.Fatal("premature directory")
	}
	check(c.connect(indexBlock(t, c)))
	tip := c.ids[diskHeight]
	digest := c.coins.SerializedHashLE(tip)
	check(d.commit(c))
	if !c.disk || c.coins.Count() != 0 || d.written != 1 || d.coinWrites != 1 || d.index.live.count != diskHeight {
		t.Fatal("v3 migration")
	}
	got, err := d.coreStats(tip)
	check(err)
	if !sameRegDigest(got, digest) {
		t.Fatal("streamed comparison")
	}
	old := hex.EncodeToString(d.seal[:])
	check(d.db.Close())
	d, c, err = regOpen(dir, old)
	check(err)
	if !d.fast || d.opened != hotDepth || c.coins.Count() != 0 {
		t.Fatal("eager startup")
	}
	coin, ok := c.lookup(id, 0)
	if !ok || coin.Height != 2 || !coin.Coinbase || c.coins.Count() != 0 {
		t.Fatal("disk lookup")
	}
	if _, ok := c.lookup(id, 1); ok || d.fault != nil {
		t.Fatal("false presence")
	}

	// Advance the active tip while a reader is still pinned to the old one.
	audit := d.startAudit(context.Background())
	check(c.connect(indexBlock(t, c)))
	check(d.commit(c))
	result := <-audit
	check(result.err)
	if result.height != diskHeight || !sameRegDigest(result.receipt, old) || d.buckets != 1 || d.coinWrites != 1 || c.coins.Count() != 0 {
		t.Fatal("snapshot or write isolation")
	}
	current := hex.EncodeToString(d.seal[:])
	check(d.db.Close())
	if other, _, err := regOpen(dir, old); !errors.Is(err, errRollback) {
		if other != nil {
			other.db.Close()
		}
		t.Fatal("stale receipt")
	}
	d, c, err = regOpen(dir, "")
	check(err)
	if d.fast || d.replayed != diskHeight+1 || !c.disk || !sameRegDigest(hex.EncodeToString(d.seal[:]), current) {
		t.Fatal("v4 replay")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if report := <-d.startAudit(ctx); !errors.Is(report.err, context.Canceled) {
		t.Fatal("audit ignored cancellation")
	}

	key := append(append([]byte{'c'}, id[:]...), 0, 0, 0, 0)
	value, err := d.get(key, 10013)
	check(err)
	altered := bytes.Clone(value)
	altered[12] ^= 1
	check(d.db.Set(key, altered, pebble.Sync))
	if report := <-d.startAudit(context.Background()); report.err == nil {
		t.Fatal("maturity corruption went unnoticed")
	}
	check(d.db.Delete(key, pebble.Sync))
	if _, ok := c.lookup(id, 0); ok || d.fault == nil || d.commit(c) == nil {
		t.Fatal("missing coin treated as unspent or silently absent")
	}
	check(d.db.Close())
	if bad, _, err := regOpen(dir, ""); err == nil {
		bad.db.Close()
		t.Fatal("unanchored replay accepted damage")
	}
	d, c, err = regOpen(dir, current)
	check(err)
	check(d.db.Set(key, value, pebble.Sync))
	if _, ok := c.lookup(id, 0); !ok {
		t.Fatal("repaired row")
	}
	check(d.db.Delete(regKey('B', 0), pebble.Sync))
	if report := <-d.startAudit(context.Background()); report.err == nil {
		t.Fatal("missing cold body")
	}
	check(d.db.Close())
	t.Log("v3 to v4, zero resident coins, one-bucket delta, pinned audit, cancellation, damaged coin and cold block checked")
}

func sameRegDigest(a, b string) bool {
	var x, y [32]byte
	if len(a) != 64 || len(b) != 64 {
		return false
	}
	_, e := hex.Decode(x[:], []byte(a))
	_, f := hex.Decode(y[:], []byte(b))
	return e == nil && f == nil && subtle.ConstantTimeCompare(x[:], y[:]) == 1
}
