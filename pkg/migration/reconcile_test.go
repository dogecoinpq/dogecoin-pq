package migration

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/dogecoinpq/dogecoin-pq/pkg/audit"
)

func testAddress(pub []byte) string {
	h := audit.Hash160(pub)
	raw := append([]byte{0x6f}, h[:]...)
	checksum := legacyDigest(raw)
	n := new(big.Int).SetBytes(append(raw, checksum[:4]...))
	var result []byte
	for n.Sign() > 0 {
		r := new(big.Int)
		n.QuoRem(n, big.NewInt(58), r)
		result = append(result, b58Alphabet[r.Int64()])
	}
	slices.Reverse(result)
	return string(result)
}

func observedID(raw []byte) string {
	h := legacyDigest(raw)
	slices.Reverse(h[:])
	return hex.EncodeToString(h[:])
}

func TestReconcileCheckpoint(t *testing.T) {
	key, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer key.Zero()
	pub := key.PubKey().SerializeCompressed()
	addr := testAddress(pub)
	prev := legacyScript(addr)
	inv := sample()
	for i := range inv.Unspent {
		if i == 4 {
			continue
		}
		inv.Unspent[i].Address = addr
		inv.Unspent[i].Script = hex.EncodeToString(prev)
	}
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
	read := func(expected string) *Report {
		t.Helper()
		data, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		report, err := ReconcileRegtest(bytes.NewReader(data), expected)
		if err != nil && report != nil {
			t.Fatal("partial report")
		}
		return report
	}
	check := func(state string, lost bool) {
		t.Helper()
		r := read(strings.ToUpper(p.Digest))
		if r == nil || r.AllConfirmed || r.Batches[0].State != state || r.Batches[0].LostConfirmation != lost || r.Batches[1].State != "untracked_review" {
			t.Fatalf("expected %s, got %v", state, r)
		}
	}
	reject := func() {
		t.Helper()
		if read(p.Digest) != nil {
			t.Fatal("accepted inconsistent snapshot")
		}
	}
	check("untracked_review", false)
	if read(strings.Repeat("a", 64)) != nil {
		t.Fatal("wrong plan")
	}
	o := &c.Observations[0]
	o.Inputs[0], o.Inputs[1] = o.Inputs[1], o.Inputs[0]
	reject()
	o.Inputs[0], o.Inputs[1] = o.Inputs[1], o.Inputs[0]
	*o.Inputs[0].Available = false
	check("conflict_or_missing", false)
	*o.Inputs[0].Available = true
	b := p.Batches[0]
	raw, _ := hex.DecodeString(b.Unsigned)
	// Fill scripts from the last input backwards so earlier offsets stay fixed.
	signed := bytes.Clone(raw)
	for i := len(b.Inputs) - 1; i >= 0; i-- {
		pos := 41 + i*41
		pre := append(bytes.Clone(raw[:pos]), 25)
		pre = append(pre, prev...)
		pre = append(pre, raw[pos+1:]...)
		h := legacyDigest(append(pre, 1, 0, 0, 0))
		der := ecdsa.Sign(key, h[:]).Serialize()
		script := append([]byte{byte(len(der) + 1)}, der...)
		script = append(script, 1, 33)
		script = append(script, pub...)
		signed = slices.Replace(signed, pos, pos+1, append([]byte{byte(len(script))}, script...)...)
	}
	set := func(b []byte) { o.TxID = observedID(b); o.SignedHex = hex.EncodeToString(b) }
	for _, pos := range []int{0, 5, 41, 42, 46, len(signed) - 6, len(signed) - 1} {
		bad := bytes.Clone(signed)
		bad[pos] ^= 1
		set(bad)
		reject()
	}
	for i := 0; i < len(signed); i++ {
		set(signed[:i])
		reject()
	}
	set(signed)
	o.TxID = strings.Repeat("00", 32)
	reject()
	set(signed)
	check("signed_unseen", false)
	*o.InPool = true
	reject()
	for _, in := range o.Inputs {
		*in.Available = false
	}
	check("mempool", false)
	*o.Confirmations = 1
	reject()
	*o.InPool = false
	check("confirmed", false)
	*o.Confirmations = 0
	*o.WasConfirmed = true
	*o.InPool = true
	check("mempool", true)
	*o.InPool = false
	for _, in := range o.Inputs {
		*in.Available = true
	}
	check("reorg_review", true)
	*o.Confirmations = -1
	check("conflict_or_missing", true)
	o.InPool = nil
	reject()
}
