//go:build dip360regtest

package node

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"dogego/pow"
	"dogego/wire"
	"github.com/cockroachdb/pebble"
)

func TestDIP360NativeRows(t *testing.T) {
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
	for i := byte(1); i <= 2; i++ {
		check(c.connect(regTestBlock(t, c.ids[i-1], i, int64(i))))
	}
	check(d.commit(c))
	if len(d.rows) != 2 {
		t.Fatal("native coins")
	}
	// Recreate a v1 database with canonical bodies and no materialized view.
	legacy := regSeal(c, d.hashes, d.epoch)
	for k := range d.rows {
		check(d.db.Delete([]byte(k), pebble.Sync))
	}
	check(d.db.Set([]byte("M"), append(binary.LittleEndian.AppendUint64(nil, d.epoch), legacy[:]...), pebble.Sync))
	check(writeFloor(dir, legacy[:]))
	check(d.db.Close())
	d, c, err = regOpen(dir, hex.EncodeToString(legacy[:]))
	check(err)
	if d.fast || d.replayed != 2 {
		t.Fatal("legacy replay")
	}
	check(c.connect(regTestBlock(t, c.ids[2], 3, 3)))
	check(d.commit(c))
	receipt := hex.EncodeToString(d.seal[:])
	check(d.db.Close())
	d, c, err = regOpen(dir, "")
	check(err)
	if d.fast || d.replayed != 3 || len(d.rows) != 3 {
		t.Fatal("unanchored replay")
	}
	check(d.db.Close())
	d, c, err = regOpen(dir, receipt)
	check(err)
	if !d.fast || d.replayed != 0 || len(c.known) != 3 {
		t.Fatal("anchored restart")
	}
	check(d.db.Close())
	var key, val []byte
	for k, v := range d.rows {
		if v[8] == 1 {
			key, val = []byte(k), v
		}
	}
	if key == nil {
		t.Fatal("first coin missing")
	}
	change := func(k, v []byte) {
		db, err := pebble.Open(regDBPath, &pebble.Options{ErrorIfNotExists: true})
		check(err)
		if v == nil {
			check(db.Delete(k, pebble.Sync))
		} else {
			check(db.Set(k, v, pebble.Sync))
		}
		check(db.Close())
	}
	reject := func() {
		for _, anchor := range []string{receipt, ""} {
			other, _, err := regOpen(dir, anchor)
			if other != nil {
				other.db.Close()
			}
			if !errors.Is(err, errState) {
				t.Fatalf("accepted damaged coin or undo, got %v", err)
			}
		}
	}
	altered := bytes.Clone(val)
	altered[0]++
	flags := bytes.Clone(val)
	flags[12] |= 2
	for _, bad := range [][]byte{nil, altered, flags, val[:12]} {
		change(key, bad)
		reject()
	}
	change(key, val)
	undo := append(regKey('u', 2), key[1:]...)
	change(undo, val)
	reject()
	change(undo, nil)
	d, _, err = regOpen(dir, receipt)
	check(err)
	check(d.db.Close())
	t.Log("v1 replay and upgrade, anchored fast start, unanchored replay, missing, modified, malformed coins and extraneous undo checked")
}

func TestDIP360PeerRecovery(t *testing.T) {
	s := &regSession{regChain: newRegChain()}
	var ids [][32]byte
	data := make(map[[32]byte][]byte)
	prev := s.ids[0]
	for i := byte(1); i <= regBatch+1; i++ {
		b := regTestBlock(t, prev, i, int64(i))
		h := b.Header.EncodeWire80()
		prev = pow.BlockHashLE(h[:])
		ids = append(ids, prev)
		raw, err := wire.SerializeBlock(b)
		if err != nil {
			t.Fatal(err)
		}
		data[prev] = raw
	}
	// Interrupt the first of two concurrent requests mid-batch. The other
	// peer must receive only its own range and the interrupted range.
	done := make(chan int, 2)
	peer := func(drop bool) *regPlan {
		a, b := net.Pipe()
		t.Cleanup(func() { a.Close() })
		b.SetDeadline(time.Now().Add(10 * time.Second))
		go func() {
			count := 0
			defer func() { b.Close(); done <- count }()
			link := NewMsgWriter(b, regMagic)
			for {
				cmd, raw, err := link.ReadMessage()
				if err != nil || cmd != "getdata" {
					return
				}
				inv, err := wire.DecodeInvPayload(raw)
				if err != nil {
					return
				}
				for _, v := range inv {
					if v.Type != wire.InvTypeWitnessBlock || data[v.Hash] == nil || link.Write("block", data[v.Hash]) != nil {
						return
					}
					count++
					if drop || count == len(ids) {
						return
					}
				}
			}
		}()
		return &regPlan{ids: ids, peer: &regSession{link: NewMsgWriter(a, regMagic)}}
	}
	if _, err := s.applyPlans([]*regPlan{peer(true), peer(false)}); err != nil {
		t.Fatal(err)
	}
	if (<-done)+(<-done) != len(ids)+1 || s.failures != 1 || len(s.blocks) != len(ids) || s.ids[len(ids)] != prev || s.coins.Count() != len(ids) {
		t.Fatal("incomplete failover")
	}
	if _, err := s.applyPlans([]*regPlan{peer(true)}); err == nil || s.ids[len(ids)] != prev || len(s.blocks) != len(ids) {
		t.Fatal("published incomplete candidate")
	}
	<-done
	t.Log("interrupted body batch retried, single-source failure preserves active tip")
}

func TestDIP360PageBoundary(t *testing.T) {
	c := newRegChain()
	a, b := net.Pipe()
	defer a.Close()
	deadline := time.Now().Add(10 * time.Second)
	a.SetDeadline(deadline)
	b.SetDeadline(deadline)
	page := make([]wire.DecodedHeader, regPage)
	prev := c.ids[0]
	for i := range page {
		h := make([]byte, 80)
		copy(h[4:], prev[:])
		binary.LittleEndian.PutUint32(h[72:], regBits)
		page[i].Header80 = h
		prev = pow.BlockHashLE(h)
	}
	raw, err := wire.EncodeHeadersPayload(page)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		defer b.Close()
		link := NewMsgWriter(b, regMagic)
		for _, want := range [][32]byte{c.ids[0], prev} {
			cmd, request, err := link.ReadMessage()
			msg, decodeErr := wire.DecodeGetHeaders(request)
			if err != nil || decodeErr != nil || cmd != "getheaders" || len(msg.Locator) != 1 || msg.Locator[0] != want {
				done <- errors.New("wrong continuation locator")
				return
			}
			// A competing branch returns the first page again.
			if err = link.Write("headers", raw); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	p := regPlan{peer: &regSession{regChain: c, link: NewMsgWriter(a, regMagic)}}
	err = p.headers()
	if peerErr := <-done; peerErr != nil {
		t.Fatal(peerErr)
	}
	if err == nil || len(p.ids) != regPage || len(c.ids) != 1 {
		t.Fatal("accepted repeated page")
	}
}

func TestDIP360EqualHeightOrder(t *testing.T) {
	s := &regSession{regChain: newRegChain()}
	if err := s.connect(regTestBlock(t, s.ids[0], 1, 1)); err != nil {
		t.Fatal(err)
	}
	tip := s.ids[1]
	other := regTestBlock(t, s.ids[0], 2, 2)
	h := other.Header.EncodeWire80()
	id := pow.BlockHashLE(h[:])
	body, err := wire.SerializeBlock(other)
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	defer a.Close()
	b.SetDeadline(time.Now().Add(5 * time.Second))
	done := make(chan error, 1)
	go func() {
		defer b.Close()
		link := NewMsgWriter(b, regMagic)
		cmd, raw, err := link.ReadMessage()
		inv, decErr := wire.DecodeInvPayload(raw)
		if err != nil || cmd != "getdata" || decErr != nil || len(inv) != 1 || inv[0].Hash != id {
			done <- errors.New("missing competing body request")
			return
		}
		done <- link.Write("block", body)
	}()
	plans := []*regPlan{{fork: 1}, {ids: [][32]byte{id}, peer: &regSession{link: NewMsgWriter(a, regMagic)}}}
	detached, err := s.choose(plans)
	if err != nil || detached != 0 || s.ids[1] != tip || s.candidate != id || len(s.side) != 1 || s.downloaded != 1 {
		t.Fatal("synchronized peer masked equal-work fork")
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	s.downloaded = 0
	if _, err = s.choose(plans); err != nil || s.downloaded != 0 || s.failures != 0 || s.candidate != id {
		t.Fatal("failed to reuse cached tie")
	}
}

func TestDIP360Advance(t *testing.T) {
	s := &regSession{regChain: newRegChain(), store: &regDB{}}
	invalid := func(n int) {
		t.Helper()
		if err := s.do(regCommand{Op: "advance", Limit: n}, new(regReply)); err == nil || err.Error() != "advance size" || s.advance != 0 {
			t.Fatal("advance limit")
		}
	}
	invalid(-1)
	invalid(0)
	invalid(regMaxHeight + 1)
	if err := s.connect(regTestBlock(t, s.ids[0], 1, 1)); err != nil {
		t.Fatal(err)
	}
	invalid(diskHeight + 1)
	tip := s.ids[1]
	for _, prev := range [][32]byte{s.ids[0], tip} {
		a, b := net.Pipe()
		b.SetDeadline(time.Now().Add(5 * time.Second))
		s.link = NewMsgWriter(a, regMagic)
		s.advance = 1
		page := make([]wire.DecodedHeader, 2)
		parent := prev
		for i := range page {
			h := make([]byte, 80)
			copy(h[4:], parent[:])
			binary.LittleEndian.PutUint32(h[72:], regBits)
			page[i].Header80 = h
			parent = pow.BlockHashLE(h)
		}
		raw, err := wire.EncodeHeadersPayload(page)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			defer b.Close()
			link := NewMsgWriter(b, regMagic)
			cmd, _, err := link.ReadMessage()
			if err != nil || cmd != "getheaders" {
				done <- errors.New("header request")
				return
			}
			done <- link.Write("headers", raw)
		}()
		p := regPlan{peer: s}
		err = p.headers()
		a.Close()
		if e := <-done; e != nil {
			t.Fatal(e)
		}
		if prev == tip {
			if err != nil || p.fork != 1 || len(p.ids) != 1 || p.ids[0] != pow.BlockHashLE(page[0].Header80) {
				t.Fatal("extension boundary")
			}
		} else if err == nil || err.Error() != "advance requires tip extension" || len(p.ids) != 0 {
			t.Fatal("partial replacement")
		}
		if len(s.ids) != 2 || s.ids[1] != tip {
			t.Fatal("headers published state")
		}
	}
}
