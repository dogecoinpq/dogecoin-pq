//go:build dip360regtest

package node

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"os"
	"syscall"
	"testing"

	"dogego/consensus"
	"dogego/wire"
)

func TestDIP360Checkpoint(t *testing.T) {
	c := newRegChain()
	b := regTestBlock(t, c.ids[0], 1, 1)
	if err := c.connect(b); err != nil {
		t.Fatal(err)
	}
	state, err := c.snapshot()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := regRestore(state)
	if err != nil || restored.ids[1] != c.ids[1] || restored.coins.Count() != 1 || len(restored.undo) != 1 {
		t.Fatal("restore", err)
	}
	// Recompute the checksum too. Framing, network, actual block validation
	// and the independent UTXO digest must survive a consistent envelope.
	header := len(regStateDomain) + 4 + 96
	for _, off := range []int{0, len(regStateDomain), header - 96, header - 64, header - 32, header, header + 4, header + 8, header + 12 + 4} {
		data := bytes.Clone(state[:len(state)-32])
		data[off] ^= 1
		sum := sha256.Sum256(data)
		if _, err = regRestore(append(data, sum[:]...)); err == nil {
			t.Fatalf("corrupt field %d", off)
		}
	}
	for _, size := range []int{0, header, header + 8, len(state) - 1} {
		if _, err = regRestore(state[:size]); err == nil {
			t.Fatal("truncated checkpoint")
		}
	}
	state[len(state)-1] ^= 1
	if _, err = regRestore(state); err == nil {
		t.Fatal("bad checksum")
	}

	// This package is built in isolation with no parallel tests.
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	if err = os.Chmod(tmp, 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.Chdir(wd); err != nil {
			t.Error(err)
		}
	}()
	dir, err := os.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	legacy, err := c.snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(regStateFile, legacy, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(".dip360-state-interrupted", state, 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := regLoad()
	if err != nil || loaded.ids[1] != c.ids[1] {
		t.Fatal("orphan temporary file", err)
	}
	if err = syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err = RunDIP360Regtest(bytes.NewReader(nil), &out); err == nil {
		t.Fatal("second writer")
	}
	if err = syscall.Flock(int(dir.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(regStateFile, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = regLoad(); err == nil {
		t.Fatal("public checkpoint")
	}
	if err = os.Chmod(regStateFile, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(regStateFile, state, 0600); err != nil {
		t.Fatal(err)
	}
	if err = RunDIP360Regtest(bytes.NewBufferString("{\"Op\":\"status\"}\n"), &out); err == nil || out.Len() != 0 {
		t.Fatal("silent reset")
	}
	if err = os.Rename(regStateFile, "saved"); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink("saved", regStateFile); err != nil {
		t.Fatal(err)
	}
	if _, err = regLoad(); err == nil {
		t.Fatal("followed symlink")
	}
}

func TestDIP360LongChainLimits(t *testing.T) {
	if regSubsidy(149) != 500000*consensus.KoinuPerCoin || regSubsidy(150) != 250000*consensus.KoinuPerCoin || regSubsidy(899) != 15625*consensus.KoinuPerCoin || regSubsidy(900) != 10000*consensus.KoinuPerCoin {
		t.Fatal("halving")
	}
	ids := make([][32]byte, regMaxHeight+1)
	for i := range ids {
		binary.LittleEndian.PutUint32(ids[i][:], uint32(i))
	}
	loc := regLocator(ids)
	if len(loc) > 101 || loc[0] != ids[regMaxHeight] || loc[len(loc)-1] != ids[0] {
		t.Fatal("locator bounds")
	}
	for i := 1; i < len(loc); i++ {
		if binary.LittleEndian.Uint32(loc[i][:]) >= binary.LittleEndian.Uint32(loc[i-1][:]) {
			t.Fatal("locator order")
		}
	}
	c := newRegChain()
	if _, err := c.activate(0, make([]*wire.ParsedBlock, regMaxHeight+1)); err == nil || len(c.ids) != 1 {
		t.Fatal("oversized branch")
	}
}
