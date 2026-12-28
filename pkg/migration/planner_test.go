package migration

import (
	"encoding/json"
	"math"
	"slices"
	"strings"
	"testing"
)

func sample() Inventory {
	inv := Inventory{Chain: "regtest"}
	for _, i := range []uint32{5, 2, 3, 6, 4, 1} {
		inv.Unspent = append(inv.Unspent, Coin{TxID: strings.Repeat("ab", 32), Vout: &i, Address: "mfcGAzvis9JQAb6avB6WBGiGrgWzLxuGaC", Script: "76a914" + strings.Repeat("01", 20) + "88ac", Amount: json.RawMessage("1.00000001"), Spendable: i != 6, Solvable: true, Confirmations: 5})
	}
	inv.Unspent[0].Confirmations = 0
	inv.Unspent[4].Script = "a914" + strings.Repeat("11", 20) + "87"
	for _, x := range []string{"ab", "cd"} {
		inv.Targets = append(inv.Targets, Target{Dual: "254450514801" + strings.Repeat(x, 32) + "756d6d6d6d76a914" + strings.Repeat(x, 20) + "88ac", Full: true})
	}
	inv.Targets[0].Full = false
	inv.Targets[0].Change = "mfha3wmTvGAYZ4iZ7nDdXdDDrNSGjLwRxV"
	inv.Targets[0].Keep = 90000000
	return inv
}

func TestAutomaticBatches(t *testing.T) {
	inv := sample()
	p, err := PlanRegtest(inv, 2, 1000000)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Batches) != 2 || p.Skipped["unavailable"] != 1 || p.Skipped["pending_or_unsafe"] != 1 || p.Skipped["unsupported_script"] != 1 {
		t.Fatal("filtering")
	}
	b, c := p.Batches[0], p.Batches[1]
	if b.Transfer != 109000002 || c.Transfer != 99000001 || b.Inputs[0].Vout != 1 || b.Inputs[1].Vout != 2 || c.Inputs[0].Vout != 3 || b.Unsigned[174:176] != "02" || c.Unsigned[92:94] != "01" {
		t.Fatal("batch mismatch")
	}
	slices.Reverse(inv.Unspent)
	q, err := PlanRegtest(inv, 2, 1000000)
	if err != nil || q.Digest != p.Digest {
		t.Fatal("unstable plan")
	}
	for _, edit := range []func(*Inventory){
		func(i *Inventory) { i.Chain = "main" },
		func(i *Inventory) {
			i.Unspent[0].TxID = strings.Repeat("AB", 32)
			i.Unspent[0].Vout = i.Unspent[1].Vout
		},
		func(i *Inventory) { i.Unspent[1].Vout = nil },
		func(i *Inventory) { i.Unspent[1].Address = i.Targets[0].Change },
		func(i *Inventory) { i.Unspent[1].Amount = json.RawMessage("92233720368.54775807") },
		func(i *Inventory) { i.Unspent[1].Amount = json.RawMessage("0.000000001") },
		func(i *Inventory) { i.Unspent[1].Amount = json.RawMessage("1e-8") },
		func(i *Inventory) { i.Targets[1].Full = false },
		func(i *Inventory) { i.Targets[1].Dual = i.Targets[0].Dual },
		func(i *Inventory) { i.Targets[1].Dual = i.Targets[1].Dual[:92] + i.Targets[0].Dual[92:] },
		func(i *Inventory) { i.Targets[1].Dual = strings.Replace(i.Targets[1].Dual, "756d", "7575", 1) },
		func(i *Inventory) { i.Targets[0].Change = i.Unspent[0].Address },
		func(i *Inventory) { i.Targets[0].Keep = math.MaxInt64 },
		func(i *Inventory) { i.Targets = i.Targets[:1] },
	} {
		bad := sample()
		edit(&bad)
		if r, err := PlanRegtest(bad, 2, 1000000); err == nil || r != nil {
			t.Fatal("invalid plan yielded results")
		}
	}
}

func TestStrictInventory(t *testing.T) {
	for _, s := range []string{`{"chain":"regtest","CHAIN":"regtest"}`, `{"targets":[{"keep_koinu":1,"keep_koinu":2}]}`, `{"unspent":[{"vout":null}]}`, `{"extra":true}`, `{}{}`, strings.Repeat(" ", 4<<20) + "{}"} {
		if _, err := ReadInventory(strings.NewReader(s)); err == nil {
			t.Fatal("accepted invalid document")
		}
	}
}

func TestInventoryBoundaries(t *testing.T) {
	for _, edit := range []func(*Inventory){
		func(i *Inventory) { i.Unspent[0].Script = i.Targets[0].Dual },
		func(i *Inventory) { i.Unspent[1].TxID = strings.Repeat("00", 32) },
		func(i *Inventory) { *i.Unspent[1].Vout = math.MaxUint32 },
		func(i *Inventory) { i.Unspent[1].RedeemScript = "51" },
		func(i *Inventory) { i.Targets[0].Keep = 199000002 },
		func(i *Inventory) {
			i.Targets[1].Change = i.Targets[0].Change
			i.Targets[1].Full = false
			i.Targets[1].Keep = 1
		},
		func(i *Inventory) { i.Targets[1].Dual = i.Targets[1].Dual[:92] + strings.Repeat("02", 20) + "88ac" },
		func(i *Inventory) { i.Targets[0].Change = "mfWxJ45yp2SFn7UciZyNpvDKrzbhyfKrY8" },
		func(i *Inventory) {
			i.Targets[1].Dual = i.Targets[1].Dual[:12] + strings.Repeat("00", 32) + i.Targets[1].Dual[76:]
		},
	} {
		inv := sample()
		edit(&inv)
		if p, err := PlanRegtest(inv, 2, 1000000); err == nil || p != nil {
			t.Fatal("unsafe inventory")
		}
	}
	for _, size := range []int{0, 9} {
		if _, err := PlanRegtest(sample(), size, 1); err == nil {
			t.Fatal("batch size")
		}
	}
	for _, fee := range []int64{0, 100000001} {
		if _, err := PlanRegtest(sample(), 2, fee); err == nil {
			t.Fatal("fee")
		}
	}
	inv := sample()
	unsafe := false
	inv.Unspent[0].Confirmations = 2
	inv.Unspent[0].Safe = &unsafe
	inv.Unspent[1].TxID = "bc" + strings.Repeat("01", 31)
	inv.Unspent[3].Solvable = false
	p, err := PlanRegtest(inv, 2, 1000000)
	if err != nil || p.Batches[1].Inputs[0].Vout != 2 || p.Skipped["pending_or_unsafe"] != 1 {
		t.Fatal("ordering or unsafe coin", err)
	}
	want := "0200000001" + strings.Repeat("01", 31) + "bc0200000000ffffffff01c19ee6050000000044" + inv.Targets[1].Dual + "00000000"
	if p.Batches[1].Unsigned != want {
		t.Fatalf("wire order: %s", p.Batches[1].Unsigned)
	}
}

func TestSkippedScriptReuse(t *testing.T) {
	inv := sample()
	inv.Unspent[0].Address = ""
	inv.Unspent[0].Script = "76a914" + strings.Repeat("02", 20) + "88ac"
	if p, err := PlanRegtest(inv, 2, 1000000); err == nil || p != nil {
		t.Fatal("pending change key reused")
	}
	inv = sample()
	inv.Targets[1].Change = "mfnsvtcCyP2gwYLXKPLksyiAr4MZ6ewZNw"
	if p, err := PlanRegtest(inv, 2, 1000000); err == nil || p != nil {
		t.Fatal("unexpected change address")
	}
	for _, s := range []string{`{"unspent":[{"ſpendable":true}]}`, `{"unspent":[{"amount":[[0]]}]}`} {
		if _, err := ReadInventory(strings.NewReader(s)); err == nil {
			t.Fatal("ambiguous document")
		}
	}
	inv.Unspent = make([]Coin, 4097)
	if _, err := PlanRegtest(inv, 2, 1); err == nil {
		t.Fatal("too many rows")
	}
}
