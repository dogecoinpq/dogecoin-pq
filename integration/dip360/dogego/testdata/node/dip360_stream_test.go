//go:build dip360regtest

package node

import (
	"bytes"
	"context"
	"encoding/hex"
	"net"
	"os"
	"time"

	"dogego/pow"
	"dogego/wire"
	"testing"

	"github.com/cockroachdb/pebble"
)

func TestDIP360StreamRecovery(t *testing.T) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	cwd, err := os.Getwd()
	check(err)
	root := t.TempDir()
	check(os.Chmod(root, 0700))
	check(os.Chdir(root))
	defer func() { check(os.Chdir(cwd)) }()
	dir, err := os.Open(".")
	check(err)
	defer dir.Close()
	d, _, err := regOpen(dir, "")
	check(err)
	genesis := hex.EncodeToString(d.seal[:])
	// Leave an unfinished alternate slot next to a real v2 database.
	partial, err := d.beginStream(diskHeight)
	check(err)
	check(partial.add(newRegChain(), regTestBlock(t, newRegChain().ids[0], 1, 1)))
	check(partial.rows.drain())
	check(partial.rows.Close())
	check(d.db.Close())
	d, c, err := regOpen(dir, genesis)
	check(err)
	if len(c.blocks) != 0 || d.epoch != 1 {
		t.Fatal("published partial initialization")
	}

	st, err := d.beginStream(diskHeight)
	check(err)
	next := newRegChain()
	var first [32]byte
	for i := 0; i < diskHeight; i++ {
		b := indexBlock(t, next)
		if i == 0 {
			first = b.Txs[0].TxHash()
		}
		check(st.add(next, b))
	}
	if next.blocks[0] != nil || next.undo[0] != nil || next.blocks[diskHeight-hotDepth] == nil {
		t.Fatal("retained cold body")
	}
	// An invalid stage must not be published even after a flush.
	check(st.rows.drain())
	view := &regDB{db: d.db, index: st.idx}
	if next.spill.drains != 1 || next.spill.live.count != diskHeight || next.coins.Count() != 0 || len(next.dirty) != 0 {
		t.Fatal("candidate coin cache not released")
	}
	if coin, ok := next.lookup(first, 0); !ok || coin.Height != 1 || !coin.Coinbase {
		t.Fatal("cold candidate lookup")
	}
	// Only digests remain in memory. Spilled outputs still count.
	st.undo = regMaxRows - diskHeight
	if !st.fits(next) {
		t.Fatal("rejected exact combined row bound")
	}
	st.undo++
	if st.fits(next) {
		t.Fatal("ignored flushed coins in combined row bound")
	}
	st.undo = 0
	stagedKey := append(append([]byte{'c'}, first[:]...), 0, 0, 0, 0)
	original, err := view.get(stagedKey, 10013)
	check(err)
	altered := bytes.Clone(original)
	altered[0] ^= 1
	check(d.db.Set(physical(st.idx.alt, stagedKey), altered, pebble.Sync))
	probe := *next.spill
	var cold [36]byte
	copy(cold[:], stagedKey[1:])
	if _, ok := probe.lookup(cold); ok || probe.view.fault == nil {
		t.Fatal("cold staged coin tamper accepted")
	}
	if st.seal(next) == nil || d.alt() || d.epoch != 1 {
		t.Fatal("corrupt staged coin accepted")
	}
	check(d.db.Set(physical(st.idx.alt, stagedKey), original, pebble.Sync))
	bodyKey := regKey('B', 0)
	body, err := view.get(bodyKey, regMaxBlock)
	check(err)
	check(d.db.Delete(physical(st.idx.alt, bodyKey), pebble.Sync))
	if st.seal(next) == nil || d.alt() || d.epoch != 1 {
		t.Fatal("missing staged block accepted")
	}
	check(st.rows.Set(bodyKey, body, nil))
	check(st.seal(next))
	check(st.rows.Close())
	next = exerciseStreamSources(t, d, view, next)
	check(d.commit(next))
	if !d.alt() || d.written != diskHeight {
		t.Fatal("expected v5 publication")
	}
	if _, err = d.get(regKey('R', 0), 32); err == nil || next.spill != nil {
		t.Fatal("published a temporary cache")
	}
	firstReceipt := hex.EncodeToString(d.seal[:])
	check(d.db.Close())
	d, c, err = regOpen(dir, firstReceipt)
	check(err)
	check(c.connect(indexBlock(t, c)))
	check(d.commit(c))
	receipt := hex.EncodeToString(d.seal[:])
	if !d.alt() || d.coinWrites != 1 {
		t.Fatal("append left active slot")
	}
	check((<-d.startAudit(context.Background())).err)

	// Simulate an interrupted rebuild of the other slot.
	interrupted, err := d.beginStream(diskHeight + 2)
	check(err)
	check(interrupted.rows.Set(regKey('B', 0), []byte{1}, nil))
	check(interrupted.rows.drain())
	check(interrupted.rows.Close())
	check(d.db.Close())
	d, c, err = regOpen(dir, receipt)
	check(err)
	if len(c.blocks) != diskHeight+1 || d.opened != hotDepth {
		t.Fatal("interrupted rebuild displaced active state")
	}
	key := append(append([]byte{'c'}, first[:]...), 0, 0, 0, 0)
	value, err := d.get(key, 10013)
	check(err)
	check(d.db.Delete(physical(true, key), pebble.Sync))
	extra := append([]byte{'c'}, make([]byte, 36)...)
	check(d.db.Set(physical(true, extra), value, pebble.Sync))
	check(d.db.Close())
	reject := func(want string) {
		t.Helper()
		if bad, _, err := openMode(dir, want, true); err == nil {
			bad.db.Close()
			t.Fatal("untrusted repair")
		}
	}
	reject("")
	reject(firstReceipt)
	check(writeFloor(dir, make([]byte, 32)))
	reject(receipt)
	raw, err := hex.DecodeString(receipt)
	check(err)
	check(writeFloor(dir, raw))
	d, c, err = openMode(dir, receipt, true)
	check(err)
	if d.fast || d.replayed != diskHeight+1 || d.coinWrites != diskHeight+1 || !sameRegDigest(receipt, hex.EncodeToString(d.seal[:])) {
		t.Fatal("repair did not replay exactly")
	}
	restored, err := d.get(key, 10013)
	check(err)
	if !bytes.Equal(restored, value) {
		t.Fatal("coin mismatch")
	}
	if _, err = d.get(extra, 10013); err == nil {
		t.Fatal("unexpected coin survived repair")
	}
	check((<-d.startAudit(context.Background())).err)
	check(d.db.Close())
	d, c, err = regOpen(dir, receipt)
	check(err)
	if _, ok := c.lookup(first, 0); !ok || !d.fast {
		t.Fatal("repair did not survive restart")
	}
	// Damage to the replay source must leave derived rows untouched.
	check(d.db.Delete(physical(true, key), pebble.Sync))
	check(d.db.Delete(physical(true, regKey('B', 0)), pebble.Sync))
	check(d.db.Close())
	reject(receipt)
	db, err := pebble.Open(regDBPath, &pebble.Options{ErrorIfNotExists: true})
	check(err)
	if _, closer, err := db.Get(physical(true, key)); err != pebble.ErrNotFound {
		if closer != nil {
			closer.Close()
		}
		t.Fatal("repair wrote before validation")
	}
	check(db.Close())
	t.Log("both interrupted slots ignored, missing and extra coins repaired, wrong receipt, stale floor and corrupt history refused")
}

// Send actual serialized blocks over the Regtest message transport.
// Each request is served from the previously verified test branch.
func exerciseStreamSources(t *testing.T, d, staged *regDB, candidate *regChain) *regChain {
	t.Helper()
	ids := candidate.ids[1:]
	data := make(map[[32]byte][]byte)
	for i, id := range ids {
		raw, err := staged.get(regKey('B', i), regMaxBlock)
		if err != nil {
			t.Fatal(err)
		}
		data[id] = raw
	}
	bad := regTestBlock(t, candidate.ids[0], 1, regSubsidy(1)+1)
	h := bad.Header.EncodeWire80()
	wrong := append([][32]byte(nil), ids...)
	wrong[0] = pow.BlockHashLE(h[:])
	raw, err := wire.SerializeBlock(bad)
	if err != nil {
		t.Fatal(err)
	}
	data[wrong[0]] = raw
	peer := func(branch [][32]byte, dropAt int) *regPlan {
		a, b := net.Pipe()
		done := make(chan struct{})
		t.Cleanup(func() { a.Close(); <-done })
		go func() {
			defer close(done)
			defer b.Close()
			b.SetDeadline(time.Now().Add(2 * time.Minute))
			link := NewMsgWriter(b, regMagic)
			count := 0
			for {
				cmd, msg, err := link.ReadMessage()
				if err != nil || cmd != "getdata" {
					return
				}
				inv, err := wire.DecodeInvPayload(msg)
				if err != nil {
					return
				}
				for _, v := range inv {
					if v.Type != wire.InvTypeWitnessBlock || data[v.Hash] == nil || link.Write("block", data[v.Hash]) != nil {
						return
					}
					count++
					if count == dropAt {
						return
					}
				}
			}
		}()
		return &regPlan{ids: branch, peer: &regSession{link: NewMsgWriter(a, regMagic)}}
	}
	s := regSession{store: d, regChain: newRegChain(), retry: make(map[uint16]regRetry)}
	a, b := peer(wrong, 0), peer(wrong, 0)
	if _, err = s.stream([]*regPlan{a, b}); err == nil || !a.failed || b.failed || d.fault != nil || len(s.blocks) != 0 {
		t.Fatal("invalid subsidy did not isolate its source")
	}
	s.mark(1, a.failed)
	if s.retry[1].after <= s.round+1 {
		t.Fatal("no retry delay")
	}
	s.downloaded = 0
	// A continuation may trust only the in-process state for the same
	// active seal, fork and previously validated header prefix.
	s.limit = indexSpan
	plan := peer(ids, 0)
	if _, err = s.stream([]*regPlan{plan}); err != nil || !s.paused || s.progress == nil || s.downloaded != indexSpan || len(s.blocks) != 0 {
		t.Fatal("initial pause", err)
	}
	progress := s.progress
	if !progress.matches(d, plan) || progress.matches(d, &regPlan{ids: wrong}) || progress.matches(d, &regPlan{ids: ids[:len(ids)-1]}) || progress.matches(d, &regPlan{fork: 1, ids: ids[1:]}) {
		t.Fatal("wrong continuation context")
	}
	progress.seal[0] ^= 1
	if progress.matches(d, plan) {
		t.Fatal("foreign receipt")
	}
	progress.seal[0] ^= 1
	// Damage a paused body. Even though the live prefix stays in memory,
	// final readback must fail before metadata or the active tip changes.
	k := physical(progress.stream.idx.alt, regKey('B', 0))
	if err = d.db.Delete(k, pebble.Sync); err != nil {
		t.Fatal(err)
	}
	s.limit, s.downloaded, s.paused = 0, 0, false
	if _, err = s.stream([]*regPlan{plan}); err == nil || s.continued != indexSpan || d.fault == nil || len(s.blocks) != 0 || d.epoch != 1 || d.alt() {
		t.Fatal("paused corruption published")
	}
	// Use a fresh session after the simulated local fault. Clear the
	// inactive slot so the source failover case has no cached downloads.
	d.fault = nil
	rows := d.writes()
	if err = rows.clearSlot(!d.alt(), false); err != nil {
		t.Fatal(err)
	}
	if err = rows.Commit(pebble.Sync); err != nil {
		t.Fatal(err)
	}
	if err = rows.Close(); err != nil {
		t.Fatal(err)
	}
	s = regSession{store: d, regChain: newRegChain(), retry: make(map[uint16]regRetry)}
	t.Log("foreign receipt, changed prefix, changed height and damaged paused row rejected")
	a, b = peer(ids, indexSpan/2+1), peer(ids, 0)
	if _, err = s.stream([]*regPlan{a, b}); err != nil {
		t.Fatal(err)
	}
	if !a.failed || b.failed || s.parallel != 2 || s.downloaded != len(ids) || s.window != indexSpan || s.staged == nil || s.staged.height != len(ids) {
		t.Fatal("interrupted second window did not recover")
	}
	s.downloaded = 0
	if _, err = s.stream([]*regPlan{{ids: wrong}}); err != nil || s.downloaded != 0 || s.ids[len(ids)] != ids[len(ids)-1] {
		t.Fatal("equal-work stream fetched or displaced tip")
	}
	t.Log("invalid reward source backed off, second-window disconnect recovered, equal-work branch skipped")
	return s.regChain
}
