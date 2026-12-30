//go:build dip360regtest

package node

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"slices"
	"testing"

	"dogego/pow"
	"dogego/primitives"
	"dogego/wire"
	"github.com/cockroachdb/pebble"
)

// Build a real fixed-target chain crossing two directory boundaries.
func indexBlock(t *testing.T, c *regChain) *wire.ParsedBlock {
	height := len(c.ids)
	prev := c.ids[height-1]
	if height < 20 {
		return regTestBlock(t, prev, byte(height), 1)
	}
	cb := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevIdx: ^uint32(0), Script: binary.LittleEndian.AppendUint32([]byte{4}, uint32(height))}}, Vout: []wire.TxOut{{Value: 1, PkScript: []byte{0x51}}}}
	// Match the extra unspendable output found in Core coinbases.
	cb.Vout = append(cb.Vout, wire.TxOut{PkScript: []byte{0x6a, 1, 1}})
	b := &wire.ParsedBlock{Txs: []*wire.Tx{cb}, Header: primitives.BlockHeader{PrevBlock: prev, Version: 98<<16 | 256 | 4, Bits: regBits, Timestamp: 1296688602 + uint32(height), MerkleRoot: cb.TxHash()}}
	h := b.Header.EncodeWire80()
	id := pow.BlockHashLE(h[:])
	slices.Reverse(id[:])
	script := binary.LittleEndian.AppendUint64(append([]byte{40}, id[:]...), 1)
	parent := &wire.Tx{Version: 1, Vin: []wire.TxIn{{PrevIdx: ^uint32(0), Script: script}}}
	b.Aux = &wire.AuxPow{Coinbase: parent}
	b.Aux.ParentHeader80[0] = 1
	root := parent.TxHash()
	copy(b.Aux.ParentHeader80[36:], root[:])
	for nonce := uint32(0); nonce < 1024; nonce++ {
		binary.LittleEndian.PutUint32(b.Aux.ParentHeader80[76:], nonce)
		if regProof(b, height) == nil {
			return b
		}
	}
	t.Fatal("AuxPoW mining failed")
	return nil
}

func TestDIP360PagedIndex(t *testing.T) {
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
	// Move the same output from height one to two. The pinned native
	// RestoreMissingOutpoint calls setCoinLocked even for an existing key.
	// Check the actual replacement, its count and the subsequent replay.
	original := regTestBlock(t, c.ids[0], 2, 1)
	check(c.connect(original))
	check(d.commit(c))
	moved := original.Txs[0].TxHash()
	assertMoved := func(height int64, count int) {
		t.Helper()
		coin, ok := c.coins.LookupOutpoint(moved, 0)
		if !ok || coin.Height != height || !coin.Coinbase || c.coins.Count() != count {
			t.Fatalf("relocated coin height=%d outputs=%d", coin.Height, c.coins.Count())
		}
	}
	assertMoved(1, 1)
	a := regTestBlock(t, c.ids[0], 1, 1)
	hdr := a.Header.EncodeWire80()
	b := regTestBlock(t, pow.BlockHashLE(hdr[:]), 2, 1)
	detached, err := c.activate(0, []*wire.ParsedBlock{a, b})
	check(err)
	if detached != 1 {
		t.Fatal("expected one disconnected block")
	}
	assertMoved(2, 2)
	check(d.commit(c))
	check(d.db.Close())
	d, c, err = regOpen(dir, "")
	check(err)
	assertMoved(2, 2)
	for len(c.blocks) < indexSpan-1 {
		check(c.connect(indexBlock(t, c)))
	}
	check(d.commit(c))
	if d.index != nil {
		t.Fatal("expected legacy view")
	}
	first := c.blocks[0].Txs[0].TxHash()
	for len(c.blocks) < 2*indexSpan {
		check(c.connect(indexBlock(t, c)))
	}
	check(d.commit(c))
	if d.written != 257 || d.coinWrites != 257 || len(d.index.pages) != 2 || c.blocks[0] != nil || !c.knownParent(first) {
		t.Fatalf("directory upgrade: blocks=%d coin writes=%d", d.written, d.coinWrites)
	}
	check(d.db.Close())
	d, c, err = regOpen(dir, "")
	check(err)
	assertMoved(2, 512)
	t.Log("same outpoint moved from height 1 to 2, counts and maturity agree after legacy and indexed replay")
	if d.replayed != 512 || d.fast {
		t.Fatal("unanchored history skipped")
	}
	check(c.connect(indexBlock(t, c)))
	check(d.commit(c))
	if d.coinWrites != 1 || d.written != 1 || len(d.index.pages) != 3 {
		t.Fatal("nonincremental append")
	}
	anchor := hex.EncodeToString(d.seal[:])
	check(d.db.Close())
	d, c, err = regOpen(dir, anchor)
	check(err)
	assertMoved(2, 513)
	if !d.fast || d.opened != hotDepth || d.replayed != 0 || c.blocks[0] != nil {
		t.Fatal("read cold history")
	}
	check(c.hydrate(0))
	if d.reads != hotDepth+1 || c.blocks[0].Txs[0].TxHash() != first {
		t.Fatal("on-demand read")
	}
	// Change the coinbase bit only. Core's compatibility digest does
	// not cover this field, but the directory receipt must bind it.
	k := append(append([]byte{'c'}, first[:]...), 0, 0, 0, 0)
	coin, err := d.get(k, 10013)
	check(err)
	altered := bytes.Clone(coin)
	altered[12] ^= 1
	check(d.db.Set(k, altered, pebble.Sync))
	check(d.db.Close())
	reject := func(expected string) {
		other, _, err := regOpen(dir, expected)
		if other != nil {
			other.db.Close()
		}
		if !errors.Is(err, errState) {
			t.Fatalf("expected damaged state, got %v", err)
		}
	}
	reject(anchor)
	reject("")
	db, err := pebble.Open(regDBPath, &pebble.Options{ErrorIfNotExists: true})
	check(err)
	check(db.Set(k, coin, pebble.Sync))
	check(db.Delete(regKey('B', 0), pebble.Sync))
	check(db.Close())
	// Cold damage is deferred, never ignored when read.
	d, c, err = regOpen(dir, anchor)
	check(err)
	if c.hydrate(0) == nil || c.blocks[0] != nil {
		t.Fatal("missing cold body accepted")
	}
	check(d.db.Delete(regKey('H', 0), pebble.Sync))
	if _, _, err = c.header(1, &regCursor{db: d}); err == nil {
		t.Fatal("missing index page accepted")
	}
	check(d.db.Close())
	reject("")
	t.Log("512-block replay, 11-body anchored startup, maturity tamper, lazy corruption and one-row append checked")
}

func TestDIP360PeerRotation(t *testing.T) {
	s := regSession{regChain: newRegChain()}
	var r regReply
	if s.do(regCommand{Op: "peers", Ports: []uint16{1, 2}}, &r) == nil {
		t.Fatal("not following")
	}
	if err := s.do(regCommand{Op: "follow", Ports: []uint16{1, 2}}, &r); err != nil {
		t.Fatal(err)
	}
	for _, skip := range []int{1, 2, 4, 4} {
		s.mark(1, true)
		if s.retry[1].after != s.round+1+skip {
			t.Fatal("retry bound")
		}
		s.round = s.retry[1].after
	}
	s.mark(2, true)
	if err := s.do(regCommand{Op: "peers", Ports: []uint16{1, 3}}, &r); err != nil {
		t.Fatal(err)
	}
	if s.retry[1].misses != 3 || s.retry[2].misses != 0 || s.switches != 1 {
		t.Fatal("peer replacement")
	}
	s.mark(1, false)
	if s.retry[1].misses != 0 {
		t.Fatal("recovered peer remains penalized")
	}
}
