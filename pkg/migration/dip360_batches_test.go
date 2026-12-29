package migration

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
)

func nativeFixture(t *testing.T, count int) NativeInventory {
	t.Helper()
	inv := NativeInventory{Chain: "regtest", Tip: strings.Repeat("ab", 32), Version: 3, BatchSize: 8, Fee: 1000000}
	row := sample().Unspent[1]
	for i := 0; i < count; i++ {
		v := uint32(i)
		row.Vout = &v
		inv.Unspent = append(inv.Unspent, row)
		if i%8 == 0 {
			p := [32]byte{byte(i/8 + 1)}
			dest, err := address.EncodeDIP360Regtest(3, p)
			if err != nil {
				t.Fatal(err)
			}
			pin := sha256.Sum256(append([]byte("dogecoin-pq:regtest:dip360-recipient:v1\x00\x53\x20"), p[:]...))
			inv.Targets = append(inv.Targets, NativeTarget{dest, hex.EncodeToString(pin[:]), testAddress(p[:]), 30000000})
		}
	}
	return inv
}

func TestNativeGroups(t *testing.T) {
	inv := nativeFixture(t, 256)
	p, err := PlanDIP360Regtest(inv)
	if err != nil || len(p.Groups) != 32 || len(p.Groups[31].Inputs) != 8 {
		t.Fatal("bounded plan", err)
	}
	slices.Reverse(inv.Unspent)
	c, err := StartDIP360Regtest(inv, p.PlanID)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := NextDIP360Regtest(*c, p.PlanID, strings.Repeat("ee", 32), inv.Unspent); err == nil {
		t.Fatal("origin disconnected")
	}
	if i, raw, err := NextDIP360Regtest(*c, p.PlanID, inv.Tip, inv.Unspent); err != nil || i != 0 || raw == "" {
		t.Fatal("first batch", err)
	}
	for _, edit := range []func(*NativeInventory){
		func(v *NativeInventory) { v.Targets[1] = v.Targets[0] },
		func(v *NativeInventory) { v.Targets[0].Change = v.Targets[2].Change },
		func(v *NativeInventory) { v.Targets[0].Change = v.Unspent[0].Address },
		func(v *NativeInventory) { v.Unspent[3] = v.Unspent[1] },
		func(v *NativeInventory) { v.BatchSize = 9 },
		func(v *NativeInventory) { v.Chain = "main" },
		func(v *NativeInventory) { v.Version = 2 },
		func(v *NativeInventory) { v.Unspent[100].Spendable = false },
		func(v *NativeInventory) { *v = nativeFixture(t, 257) },
	} {
		q := nativeFixture(t, 256)
		edit(&q)
		if _, err := PlanDIP360Regtest(q); err == nil {
			t.Fatal("invalid grouping")
		}
	}
	for _, edit := range []func(*NativeInventory){
		func(v *NativeInventory) { v.Unspent[255].Amount = json.RawMessage("2") },
		func(v *NativeInventory) { v.Unspent = v.Unspent[:255] },
		func(v *NativeInventory) { v.Unspent[0].Safe = new(bool) },
	} {
		q := nativeFixture(t, 256)
		edit(&q)
		if _, _, err := NextDIP360Regtest(*c, p.PlanID, inv.Tip, q.Unspent); err == nil {
			t.Fatal("remaining inventory changed")
		}
	}
	*c.Observations[31].Inputs[7].Available = false
	if _, _, err := NextDIP360Regtest(*c, p.PlanID, inv.Tip, inv.Unspent); err == nil {
		t.Fatal("conflicted suffix")
	}
}

func TestNativeEncryptedResume(t *testing.T) {
	inv := nativeFixture(t, 9)
	p, err := PlanDIP360Regtest(inv)
	if err != nil {
		t.Fatal(err)
	}
	c, err := StartDIP360Regtest(inv, p.PlanID)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	rand.Read(key)
	req := JournalRequest{Directory: journalDir(t), PlanID: p.PlanID, Head: "empty", Append: bytes.NewReader(raw)}
	if _, err := JournalDIP360Regtest(req, key); err == nil {
		t.Fatal("no anchor")
	}
	req.Anchor = journalDir(t)
	if _, err := JournalDIP360Regtest(req, key); err != nil {
		t.Fatal(err)
	}
	req.Head = "anchored"
	req.Append = nil
	if _, err := JournalRegtest(req, key); err == nil {
		t.Fatal("domain crossover")
	}
	if state, _, err := ResumeDIP360Regtest(req, make([]byte, 32)); err == nil || state != nil {
		t.Fatal("wrong key")
	}
	if state, s, err := ResumeDIP360Regtest(req, key); err != nil || state == nil || s.Count != 1 || !s.Anchored {
		t.Fatal("resume", err)
	}
	file := filepath.Join(req.Directory, "000001.dpqj")
	data, err := os.ReadFile(file)
	if err != nil || bytes.Contains(data, []byte(inv.Targets[0].Destination)) || bytes.Contains(data, []byte(inv.Unspent[0].TxID)) {
		t.Fatal("private record")
	}
	data[len(data)-1] ^= 1
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	if state, _, err := ResumeDIP360Regtest(req, key); err == nil || state != nil {
		t.Fatal("tamper")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if _, err := JournalDIP360Regtest(req, key); err == nil {
		t.Fatal("rollback")
	}
}
