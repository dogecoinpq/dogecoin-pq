package recovery

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/hd"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
	"github.com/dogecoinpq/dogecoin-pq/pkg/txv3"
)

func newSource(t *testing.T, p Plan) AccountSource {
	t.Helper()
	w, blob, key, err := Generate(p)
	if err != nil {
		t.Fatal(err)
	}
	w.Close()
	t.Cleanup(func() { clear(key) })
	return AccountSource{blob, key, AccountState{Plan: p}}
}

func multiPlans() []Plan {
	return []Plan{
		{address.Regtest, P2PQH, pqc.AlgMLDSA44, 0, [3]uint32{2, 1, 1}},
		{address.Regtest, P2PQH, pqc.AlgMLDSA44, 17, [3]uint32{2, 1, 1}},
		{address.Regtest, P2PQH, pqc.AlgHybridSecp256k1MLDSA44, 17, [3]uint32{2, 1, 1}},
		{address.Regtest, P2PQH, pqc.AlgMLDSA65, 17, [3]uint32{2, 1, 1}},
		{address.Regtest, P2PQH, pqc.AlgSLHDSASHA2128s, 17, [3]uint32{2, 1, 1}},
		{address.Regtest, DualRegtest, pqc.AlgHybridSecp256k1MLDSA44, 17, [3]uint32{2, 1}},
	}
}

func TestMultiBoundsAndAtomicity(t *testing.T) {
	net := address.Regtest
	p := multiPlans()[0]
	a := newSource(t, p)
	encoded, err := json.Marshal(a)
	if err != nil || string(encoded) != "{}" || fmt.Sprintf("%#v", a) != "[redacted]" {
		t.Fatal("source diagnostics")
	}
	b := newSource(t, multiPlans()[1])
	other := p
	other.Network = address.Testnet
	exhausted := b
	exhausted.State.Next[0] = 3
	swapped := b
	swapped.State.Plan.Account++
	badKey := b
	badKey.Key = a.Key
	for _, sources := range [][]AccountSource{
		nil, make([]AccountSource, MaxAccounts+1), {a, newSource(t, p)}, {a, newSource(t, other)},
		{a, badKey}, {a, exhausted}, {a, swapped},
	} {
		if raw, k, err := PackMulti(sources, net); err == nil || raw != nil || k != nil {
			t.Fatal("partial pack")
		}
	}
	blob, key, err := PackMulti([]AccountSource{a, b}, net)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	if len(blob) != 159 || len(key) != 32 {
		t.Fatal("v2 size")
	}
	reject := func(raw, k []byte, n address.Network) {
		t.Helper()
		if blob, key, err := AdvanceMulti(raw, k, n, nil); blob != nil || key != nil || !errors.Is(err, ErrBackup) {
			t.Fatal("checkpoint accepted an invalid source or processed metadata first")
		}
		if m, err := RestoreMulti(raw, k, n); m != nil || !errors.Is(err, ErrBackup) {
			t.Fatal("partial restore or incorrect error")
		}
	}
	for i := range blob {
		damaged := bytes.Clone(blob)
		damaged[i] ^= 1
		reject(damaged, key, net)
	}
	reject(blob[:len(blob)-recordSize], key, net)
	reject(append(bytes.Clone(blob), 0), key, net)
	reject(blob, a.Key, net)
	reject(blob, key[:31], net)
	reject(blob, key, address.Testnet)
	reject(blob, key, "")
	reject(a.Snapshot, a.Key, net)
	if w, err := Restore(blob, key, net); w != nil || err == nil {
		t.Fatal("v2 accepted as v1")
	}
	// Even authenticated but inconsistent records must fail as one unit.
	raw, _, err := openMulti(blob, key, net)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	for _, off := range []int{32, 33, 34, 39, 51, 55, 59} {
		bad := bytes.Clone(raw)
		bad[63+off] = 0xff
		sealed, k, err := sealMulti(bad)
		clear(bad)
		if err != nil {
			t.Fatal(err)
		}
		reject(sealed, k, net)
		clear(k)
	}
	copy(raw[63:], raw[:63])
	dup, k, err := sealMulti(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(k)
	reject(dup, k, net)
}

func TestMultiAccountLifetime(t *testing.T) {
	for _, empty := range []*MultiWallet{nil, {}} {
		empty.Close()
		if w, err := empty.Lookup(P2PQH, pqc.AlgMLDSA44, 0); w != nil || !errors.Is(err, ErrPlan) || len(empty.States()) != 0 {
			t.Fatal("empty set")
		}
	}
	p := multiPlans()
	a, b := newSource(t, p[0]), newSource(t, p[1])
	for _, bad := range [][]AccountSource{nil, {a, a}, {a, {Snapshot: b.Snapshot, Key: b.Key, State: AccountState{Plan: p[1], Next: [3]uint32{3}}}}} {
		if _, _, err := PackMulti(bad, address.Regtest); !errors.Is(err, ErrPlan) {
			t.Fatal("metadata error")
		}
	}
	raw, k, err := PackMulti([]AccountSource{a, b}, address.Regtest)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(k)
	m, err := RestoreMulti(raw, k, address.Regtest)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	w, err := m.Lookup(P2PQH, p[0].Algorithm, p[0].Account)
	if err != nil {
		t.Fatal(err)
	}
	w.Close()
	if _, err := m.Lookup(P2PQH, p[0].Algorithm, p[0].Account); !errors.Is(err, hd.ErrMasterRetired) {
		t.Fatal("retired wallet")
	}
	if _, err := m.Lookup(P2PQH, p[1].Algorithm, p[1].Account); err != nil {
		t.Fatal("other account retired")
	}
}

func TestMultiAdvanceAndRetire(t *testing.T) {
	for _, net := range []address.Network{address.Mainnet, address.Testnet, address.Regtest} {
		sources := make([]AccountSource, MaxAccounts)
		for i := range sources {
			sources[i] = newSource(t, Plan{net, P2PQH, pqc.AlgMLDSA65, uint32(i), [3]uint32{4094, 1, 1}})
			sources[i].State.Next[0] = 1
		}
		raw, k, err := PackMulti(sources, net)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(k)
		m, err := RestoreMulti(raw, k, net)
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		if len(m.States()) != MaxAccounts {
			t.Fatal("account lost")
		}
		w, err := m.Lookup(P2PQH, pqc.AlgMLDSA65, 63)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.Lookup(P2PQH, pqc.AlgMLDSA44, 63); err == nil {
			t.Fatal("wrong algorithm")
		}
		for _, mutate := range []func([]AccountState){
			func(s []AccountState) { s[0].Next[0] = 0 },
			func(s []AccountState) { s[63].Next[2] = 2 },
			func(s []AccountState) { s[1].Plan.Counts[0]-- },
			func(s []AccountState) { s[1], s[2] = s[2], s[1] },
		} {
			bad := m.States()
			mutate(bad)
			if _, _, err := AdvanceMulti(raw, k, net, bad); !errors.Is(err, ErrPlan) {
				t.Fatal("invalid update")
			}
		}
		states := m.States()
		if _, _, err := AdvanceMulti(raw, k, net, states[:63]); !errors.Is(err, ErrPlan) {
			t.Fatal("missing account")
		}
		states[63].Next = states[63].Plan.Counts
		next, k2, err := AdvanceMulti(raw, k, net, states)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(k2)
		if _, err := RestoreMulti(next, k, net); err == nil {
			t.Fatal("old key accepted")
		}
		m2, err := RestoreMulti(next, k2, net)
		if err != nil {
			t.Fatal(err)
		}
		defer m2.Close()
		if !slices.Equal(states, m2.States()) || m.States()[63].Next[0] != 1 {
			t.Fatal("cursor drift")
		}
		alias := *m
		alias.Close()
		if _, _, err := w.P2PQHKey(0, 0); !errors.Is(err, hd.ErrMasterRetired) {
			t.Fatal("surviving master")
		}
		if _, err := m.Lookup(P2PQH, pqc.AlgMLDSA65, 63); err == nil {
			t.Fatal("retired lookup")
		}
	}
}

// Serialize only public expected outputs. Exercise every reserved slot, even
// exhausted and unused slots. Dual keys are also spent by the Core harness.
func publicSlots(t *testing.T, w *Wallet) []byte {
	t.Helper()
	var out []byte
	for b, count := range w.Plan().Counts {
		for i := uint32(0); i < count; i++ {
			if w.Plan().Profile == DualRegtest {
				ec, pq, err := w.DualKeys(uint32(b), i)
				if err != nil {
					t.Fatal(err)
				}
				out = append(out, ec.PubKey().SerializeCompressed()...)
				out = append(out, pq.PublicKey...)
				ec.Zero()
				clear(pq.PrivateKey)
				continue
			}
			addr, kp, err := w.P2PQHKey(uint32(b), i)
			if err != nil {
				t.Fatal(err)
			}
			clear(kp.PrivateKey)
			spk, d, err := txv3.ScriptPubKeyFromAddress(addr)
			if err != nil || d.Network != w.Plan().Network || !d.MatchesPublicKey(kp.PublicKey) {
				t.Fatal("address")
			}
			out = append(out, spk...)
		}
	}
	return out
}

func TestMultiFreshProcess(t *testing.T) {
	plans := multiPlans()
	net := address.Regtest
	if os.Getenv("DPQ_MULTI_CHILD") == "1" {
		const maxFixture = 1 << 20
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, maxFixture+1))
		defer clear(raw)
		size := 33 + len(plans)*63
		if err != nil || len(raw) <= size+32 || len(raw) > maxFixture {
			t.Fatal("missing input")
		}
		m, err := RestoreMulti(raw[:size], raw[size:size+32], net)
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		var got []byte
		var signers []*pqc.KeyPair
		var prev []txv3.TxOut
		tx := &txv3.Tx{Version: txv3.Version3}
		states := m.States()
		if len(states) != len(plans) {
			t.Fatal("plan count")
		}
		for i, p := range plans {
			if states[i].Plan != p || states[i].Next != [3]uint32{2, 1, 0} {
				t.Fatal("lost account state")
			}
			w, err := m.Lookup(p.Profile, p.Algorithm, p.Account)
			if err != nil {
				t.Fatal(err)
			}
			at := size + 32 + len(got)
			got = append(got, publicSlots(t, w)...)
			if p.Profile != P2PQH {
				continue
			}
			// Each account has four fixed slots. Use its original external
			// and change scripts from the public record supplied by the parent.
			const width = 36
			change := at + int(p.Counts[0])*width
			if p.Counts[0] < 2 || p.Counts[1] == 0 || change+width > len(raw) {
				t.Fatal("missing original scripts")
			}
			_, kp, err := w.P2PQHKey(hd.ChangeExternal, 1)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(kp.PrivateKey)
			signers = append(signers, kp)
			prev = append(prev, txv3.TxOut{ValueKoinu: 200000000, ScriptPubKey: raw[at+width : at+2*width]})
			tx.Inputs = append(tx.Inputs, txv3.TxIn{PrevTxID: [32]byte{byte(i + 1)}, Sequence: 0xffffffff})
			tx.Outputs = append(tx.Outputs, txv3.TxOut{ValueKoinu: 190000000, ScriptPubKey: raw[change : change+width]})
		}
		if !bytes.Equal(got, raw[size+32:]) {
			t.Fatal("public outputs changed")
		}
		for i, kp := range signers {
			if err := txv3.SignP2PQHInput(tx, prev, i, net, txv3.SigHashAll, kp); err != nil {
				t.Fatal(err)
			}
		}
		if err := txv3.VerifyAllP2PQHInputs(tx, prev, net); err != nil {
			t.Fatal(err)
		}
		return
	}
	var want []byte
	var sources []AccountSource
	for _, p := range plans {
		s := newSource(t, p)
		s.State.Next = [3]uint32{1, 0, 0}
		w, err := Restore(s.Snapshot, s.Key, net)
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, publicSlots(t, w)...)
		w.Close()
		sources = append(sources, s)
	}
	raw, key, err := PackMulti(sources, net)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	var states []AccountState
	for _, s := range sources {
		clear(s.Key)
		clear(s.Snapshot)
		states = append(states, AccountState{s.State.Plan, [3]uint32{2, 1, 0}})
	}
	next, k2, err := AdvanceMulti(raw, key, net, states)
	if err != nil {
		t.Fatal(err)
	}
	clear(key)
	defer clear(k2)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestMultiFreshProcess$")
	cmd.Dir = t.TempDir()
	cmd.Env = []string{"DPQ_MULTI_CHILD=1"}
	cmd.Stdin = io.MultiReader(bytes.NewReader(next), bytes.NewReader(k2), bytes.NewReader(want))
	if result, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("fresh restore: %v %s", err, result)
	}
}
