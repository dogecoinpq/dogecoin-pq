//go:build dip360regtest

package node

import (
	"bytes"
	"dogego/pow"
	"dogego/wire"
	"github.com/cockroachdb/pebble"
	"testing"
)

func TestDIP360Resume(t *testing.T) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	db, err := pebble.Open(t.TempDir(), &pebble.Options{})
	check(err)
	defer db.Close()
	d := &regDB{db: db}
	st, err := d.beginStream(diskHeight)
	check(err)
	defer st.rows.Close()
	s := regSession{regChain: newRegChain(), store: d}
	for _, n := range []int{-1, 0, 255, 257, 65537, 1 << 20} {
		if err := s.do(regCommand{Op: "checkpoint", Limit: n}, new(regReply)); err == nil || err.Error() != "checkpoint size" {
			t.Fatal("accepted invalid checkpoint size")
		}
	}
	// Recompute a matching cache marker around a real proof and an
	// overpaying coinbase. A valid marker must never authorize the spend.
	b := regTestBlock(t, s.ids[0], 1, regSubsidy(1)+1)
	h := b.Header.EncodeWire80()
	ids := [][32]byte{pow.BlockHashLE(h[:])}
	raw, err := wire.SerializeBlock(b)
	check(err)
	sum := resumeHash(d.seal, 0, ids, [][32]byte{regBodyHash(raw)})
	put := func(kind byte, v []byte) { check(db.Set(physical(true, regKey(kind, 0)), v, pebble.Sync)) }
	put('B', raw)
	put('R', sum[:])
	if st.cached(d.seal, 0, ids) == nil {
		t.Fatal("missing cached body")
	}
	if st.cached([32]byte{1}, 0, ids) != nil || st.cached(d.seal, 0, [][32]byte{s.ids[0]}) != nil {
		t.Fatal("reused foreign window")
	}
	bad := bytes.Clone(raw)
	bad[len(bad)-1] ^= 1
	put('B', bad)
	if st.cached(d.seal, 0, ids) != nil {
		t.Fatal("accepted corrupt body")
	}
	put('B', raw)
	put('R', sum[:31])
	if st.cached(d.seal, 0, ids) != nil {
		t.Fatal("accepted truncated marker")
	}
	put('R', sum[:])
	if err = s.connectWork(windowWork(st.cached(d.seal, 0, ids), 1)[0]); err == nil || len(s.blocks) != 0 {
		t.Fatal("cached block skipped contextual validation")
	}
	valid := regTestBlock(t, s.ids[0], 1, 1)
	if err = s.connectWork(checkWork(valid, 2)); err == nil {
		t.Fatal("work reused at wrong height")
	}
	check(s.connectWork(checkWork(valid, 1)))
	st.bind(s.regChain)
	var k [36]byte
	s.spill.rows[0] = maxBucketRows
	if s.spill.change(k, 34, 1) {
		t.Fatal("late bucket capacity failure")
	}
	t.Log("foreign receipt, changed branch, damaged cache, invalid reward and wrong-height proof rejected")
}
