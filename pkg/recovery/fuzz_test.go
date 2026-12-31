package recovery

import (
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

func FuzzParseStates(f *testing.F) {
	// Seed 1: valid single-record multi-wallet plaintext body.
	plan := Plan{
		Network:   address.Regtest,
		Profile:   P2PQH,
		Algorithm: pqc.AlgMLDSA44,
		Account:   0,
		Counts:    [3]uint32{4, 2, 1},
	}
	w, snap, key, err := Generate(plan)
	if err == nil {
		w.Close()
		defer clear(key)
		if body, err := openSnapshot(snap, key); err == nil {
			rec := make([]byte, recordSize)
			copy(rec, body)
			clear(body)
			writeNext(rec, [3]uint32{1, 1, 0})
			f.Add(rec, byte(3))
			// Seed 2: duplicate account identity (must be rejected).
			dup := append(append([]byte(nil), rec...), rec...)
			f.Add(dup, byte(3))
		}
	}
	f.Add([]byte{}, byte(1))
	f.Add(make([]byte, recordSize), byte(2))
	f.Add(make([]byte, (MaxAccounts+1)*recordSize), byte(3))

	f.Fuzz(func(t *testing.T, body []byte, netSel byte) {
		if len(body) > (MaxAccounts+2)*recordSize {
			return
		}
		var net address.Network
		switch netSel % 4 {
		case 0:
			net = address.Mainnet
		case 1:
			net = address.Testnet
		case 2:
			net = address.Regtest
		default:
			net = ""
		}
		states, err := parseStates(body, net)
		if err != nil {
			return
		}
		if len(states) == 0 || len(states) > MaxAccounts {
			t.Fatalf("parseStates returned %d states", len(states))
		}
		seen := make(map[accountID]bool, len(states))
		for _, st := range states {
			if st.Plan.Network != net {
				t.Fatalf("network mismatch: got %q want %q", st.Plan.Network, net)
			}
			if err := st.Plan.validate(); err != nil {
				t.Fatalf("accepted invalid plan: %v", err)
			}
			id := st.Plan.id()
			if seen[id] {
				t.Fatalf("accepted duplicate account id %+v", id)
			}
			seen[id] = true
			for b := range st.Next {
				if st.Next[b] > st.Plan.Counts[b] {
					t.Fatalf("cursor %d > count %d on branch %d", st.Next[b], st.Plan.Counts[b], b)
				}
			}
		}
	})
}

func FuzzRestoreSnapshots(f *testing.F) {
	plan := Plan{
		Network:   address.Regtest,
		Profile:   P2PQH,
		Algorithm: pqc.AlgMLDSA44,
		Account:   0,
		Counts:    [3]uint32{2, 1, 0},
	}
	w, snap, key, err := Generate(plan)
	if err == nil {
		w.Close()
		f.Add(snap, key, byte(2))
		msnap, mkey, err := PackMulti([]AccountSource{{
			Snapshot: snap,
			Key:      key,
			State:    AccountState{Plan: plan, Next: [3]uint32{1, 0, 0}},
		}}, address.Regtest)
		if err == nil {
			f.Add(msnap, mkey, byte(2))
		}
	}
	f.Add([]byte("DPQB\x01"), make([]byte, 32), byte(2))
	f.Add([]byte("DPQB\x02"), make([]byte, 32), byte(2))
	f.Add([]byte{}, []byte{}, byte(0))

	f.Fuzz(func(t *testing.T, snapshot, key []byte, netSel byte) {
		if len(snapshot) > (MaxAccounts+2)*recordSize+128 || len(key) > 64 {
			return
		}
		var net address.Network
		switch netSel % 3 {
		case 0:
			net = address.Mainnet
		case 1:
			net = address.Testnet
		default:
			net = address.Regtest
		}
		if w, err := Restore(snapshot, key, net); err == nil {
			defer w.Close()
			if w.Plan().Network != net {
				t.Fatalf("Restore returned wrong network %q", w.Plan().Network)
			}
		}
		if mw, err := RestoreMulti(snapshot, key, net); err == nil {
			defer mw.Close()
			for _, st := range mw.States() {
				if st.Plan.Network != net {
					t.Fatalf("RestoreMulti returned wrong network %q", st.Plan.Network)
				}
			}
		}
	})
}
