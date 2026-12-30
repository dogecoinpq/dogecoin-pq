package migration

import (
	"bytes"
	"crypto/rand"
	"encoding/asn1"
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
	review := func(idx int, fresh []Coin, ok bool) {
		t.Helper()
		raw, err := json.Marshal(BatchRequest{Checkpoint: c, Unspent: fresh})
		if err != nil {
			t.Fatal(err)
		}
		batch, err := ReviewBatchRegtest(bytes.NewReader(raw), p.Digest, idx)
		if (err == nil) != ok || (ok && (batch == nil || batch.Unsigned != p.Batches[idx].Unsigned)) || (!ok && batch != nil) {
			t.Fatal("unexpected batch preview", idx, err)
		}
	}
	fresh := []Coin{inv.Unspent[1], inv.Unspent[2], inv.Unspent[5]}
	review(0, fresh, true)
	review(1, fresh[1:2], false)
	review(-1, fresh, false)
	review(2, fresh, false)
	review(0, append(slices.Clone(fresh), fresh[0]), false)
	shiftedAmounts := slices.Clone(fresh)
	shiftedAmounts[0].Amount = json.RawMessage("1.00000002")
	shiftedAmounts[2].Amount = json.RawMessage("1.00000000")
	review(0, shiftedAmounts, false) // identical output total but different source amounts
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
	sign := func(b Batch) []byte {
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
		return signed
	}
	signed := sign(p.Batches[0])
	set := func(b []byte) { o.TxID = observedID(b); o.SignedHex = hex.EncodeToString(b) }
	for _, pos := range []int{0, 5, 41, 42, 46, len(signed) - 6, len(signed) - 1} {
		bad := bytes.Clone(signed)
		bad[pos] ^= 1
		set(bad)
		reject()
	}
	set(append(bytes.Clone(signed), 0))
	reject()
	for _, pos := range []int{42 + int(signed[42]), 44 + int(signed[42])} {
		bad := bytes.Clone(signed)
		bad[pos] = 0x7f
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
	review(0, fresh, false)
	*o.InPool = true
	reject()
	for _, in := range o.Inputs {
		*in.Available = false
	}
	check("mempool", false)
	review(1, fresh[1:2], false)
	*o.Confirmations = 1
	reject()
	*o.InPool = false
	check("confirmed", false)
	review(1, fresh[1:2], true)
	review(0, fresh, false)
	review(1, fresh, false)
	// Durable recovery must not forget a signed transaction or a prior confirmation.
	journalKey := make([]byte, 32)
	rand.Read(journalKey)
	defer clear(journalKey)
	q := JournalRequest{Directory: journalDir(t), PlanID: p.Digest, Head: "empty"}
	record := func(ok bool) {
		t.Helper()
		raw, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		q.Append = bytes.NewReader(raw)
		result, err := JournalRegtest(q, journalKey)
		if (err == nil) != ok {
			t.Fatal("journal transition", err)
		}
		if ok {
			q.Head = result.Head
		}
	}
	record(true)
	other := c.Observations[1]
	otherRaw := sign(p.Batches[1])
	c.Observations[1].SignedHex = hex.EncodeToString(otherRaw)
	c.Observations[1].TxID = observedID(otherRaw)
	*other.Confirmations = 2
	*other.Inputs[0].Available = false
	if r := read(p.Digest); r == nil || !r.AllConfirmed {
		t.Fatal("both batches confirmed")
	}
	*other.Confirmations = 0
	*other.Inputs[0].Available = true
	c.Observations[1] = other
	*o.Confirmations = 0
	record(false)
	*o.WasConfirmed = true
	*o.InPool = true
	check("mempool", true)
	record(true)
	*o.InPool = false
	for _, in := range o.Inputs {
		*in.Available = true
	}
	check("reorg_review", true)
	record(true)
	// Both missing and substituted signatures are forbidden even without
	// a previous confirmation. This unit check isolates the continuity rule.
	prior := *o
	unseen := *o
	never := false
	unseen.WasConfirmed = &never
	history := Checkpoint{Observations: []Observation{unseen}}
	changed := unseen
	changed.SignedHex = ""
	changed.TxID = ""
	if continuous(&history, &Checkpoint{Observations: []Observation{changed}}) {
		t.Fatal("forgot signed transaction")
	}
	changed = unseen
	changed.SignedHex += "00"
	if continuous(&history, &Checkpoint{Observations: []Observation{changed}}) {
		t.Fatal("replaced signature")
	}
	o.TxID, o.SignedHex = "", ""
	*o.WasConfirmed = false
	record(false)
	*o = prior
	*o.WasConfirmed = true
	*o.Confirmations = -1
	reject()
	*o.Inputs[0].Available = false
	check("conflict_or_missing", true)
	o.InPool = nil
	reject()
}

func TestLegacyCanonicalSignatures(t *testing.T) {
	key, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer key.Zero()
	for _, pub := range [][]byte{key.PubKey().SerializeCompressed(), key.PubKey().SerializeUncompressed()} {
		prev := legacyScript(testAddress(pub))
		raw := []byte{2, 0, 0, 0, 0}
		pre := append(bytes.Clone(raw[:4]), 25)
		pre = append(pre, prev...)
		digest := legacyDigest(append(pre, 1, 0, 0, 0))
		sig := ecdsa.Sign(key, digest[:])
		pack := func(der []byte) []byte {
			script := append([]byte{byte(len(der) + 1)}, der...)
			script = append(script, 1, byte(len(pub)))
			return append(script, pub...)
		}
		if !verifyLegacyInput(raw, 4, prev, pack(sig.Serialize())) {
			t.Fatal("valid signature")
		}
		r, s := sig.R(), sig.S()
		s.Negate()
		if !s.IsOverHalfOrder() || !ecdsa.NewSignature(&r, &s).Verify(digest[:], key.PubKey()) {
			t.Fatal("invalid high-S control")
		}
		rb, sb := r.Bytes(), s.Bytes()
		der, err := asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(rb[:]), new(big.Int).SetBytes(sb[:])})
		if err != nil || verifyLegacyInput(raw, 4, prev, pack(der)) {
			t.Fatal("accepted high-S signature")
		}
	}
}
