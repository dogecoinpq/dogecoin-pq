package recovery

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/hd"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
	"github.com/dogecoinpq/dogecoin-pq/pkg/txv3"
)

func TestAddressRoundTrip(t *testing.T) {
	for _, alg := range pqc.Supported() {
		spec, _ := pqc.SpecOf(alg)
		for _, net := range []address.Network{address.Mainnet, address.Testnet, address.Regtest} {
			t.Run(spec.Name+"/"+string(net), func(t *testing.T) {
				plan := Plan{net, P2PQH, alg, 27, [3]uint32{3, 2, 1}}
				w, blob, key, err := Generate(plan)
				if err != nil {
					t.Fatal(err)
				}
				defer clear(key)
				defer w.Close()
				saved := make(map[uint32]string)
				for branch, count := range plan.Counts {
					addr, kp, err := w.P2PQHKey(uint32(branch), count-1)
					if err != nil {
						t.Fatal(err)
					}
					clear(kp.PrivateKey)
					saved[uint32(branch)] = addr
				}
				w.Close()
				if _, _, err := w.P2PQHKey(0, 0); !errors.Is(err, hd.ErrInactiveMaster) {
					t.Fatal("closed wallet accepted")
				}
				restored, err := Restore(blob, key, net)
				if err != nil {
					t.Fatal(err)
				}
				defer restored.Close()
				if restored.Plan() != plan {
					t.Fatal("lost account metadata")
				}
				for branch, count := range restored.Plan().Counts {
					addr, kp, err := restored.P2PQHKey(uint32(branch), count-1)
					if err != nil {
						t.Fatal(err)
					}
					clear(kp.PrivateKey)
					if addr != saved[uint32(branch)] {
						t.Fatal("different restored address")
					}
					script, d, err := txv3.ScriptPubKeyFromAddress(strings.ToUpper(addr))
					if err != nil || d.Network != net || d.Algorithm != alg || !d.MatchesPublicKey(kp.PublicKey) {
						t.Fatal("address metadata mismatch")
					}
					got, hash, ok := txv3.ParseP2PQHScriptPubKey(script)
					if !ok || got != alg || hash != d.PubKeyHash {
						t.Fatal("incorrect script")
					}
					if _, _, err := restored.P2PQHKey(uint32(branch), count); !errors.Is(err, ErrPlan) {
						t.Fatal("out-of-range slot")
					}
				}
			})
		}
	}
}

func TestSnapshotRejectsInvalidInput(t *testing.T) {
	plan := Plan{address.Regtest, P2PQH, pqc.AlgMLDSA44, 2, [3]uint32{1, 1}}
	w, blob, key, err := Generate(plan)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	defer clear(key)
	if len(blob) != 84 || len(key) != 32 {
		t.Fatal("unexpected envelope size")
	}
	if _, _, err := w.DualKeys(0, 0); !errors.Is(err, ErrPlan) {
		t.Fatal("wrong signing profile")
	}
	reject := func(raw, k []byte, n address.Network) {
		t.Helper()
		if got, err := Restore(raw, k, n); got != nil || !errors.Is(err, ErrBackup) {
			t.Fatal("accepted invalid backup")
		}
	}
	for i := range blob {
		bad := bytes.Clone(blob)
		bad[i] ^= 1
		reject(bad, key, plan.Network)
	}
	reject(blob[:len(blob)-1], key, plan.Network)
	reject(append(bytes.Clone(blob), 0), key, plan.Network)
	reject(blob, key[:16], plan.Network)
	reject(blob, make([]byte, 32), plan.Network)
	reject(blob, key, address.Mainnet)
	reject(blob, key, "")
	for _, bad := range []Plan{
		{}, {address.Regtest, 0, plan.Algorithm, 0, plan.Counts},
		{address.Mainnet, DualRegtest, pqc.AlgHybridSecp256k1MLDSA44, 0, plan.Counts},
		{address.Regtest, DualRegtest, plan.Algorithm, 0, plan.Counts},
		{address.Regtest, P2PQH, pqc.AlgFNDSA512, 0, plan.Counts},
		{address.Regtest, P2PQH, plan.Algorithm, 0, [3]uint32{^uint32(0), 2}},
	} {
		if _, _, _, err := Generate(bad); !errors.Is(err, ErrPlan) {
			t.Fatal("invalid plan accepted")
		}
	}
}

func TestDualProfileIsolation(t *testing.T) {
	plan := Plan{address.Regtest, DualRegtest, pqc.AlgHybridSecp256k1MLDSA44, 0, [3]uint32{1, 1}}
	// A synthetic seed is deliberately reused across profiles only for this test.
	seed := make([]byte, 32)
	dual, err := openWallet(plan, seed)
	if err != nil {
		t.Fatal(err)
	}
	defer dual.Close()
	if _, _, err := dual.P2PQHKey(0, 0); !errors.Is(err, ErrPlan) {
		t.Fatal("dual profile returned a P2PQH address")
	}
	ec, pq, err := dual.DualKeys(0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer ec.Zero()
	defer clear(pq.PrivateKey)
	plan.Profile = P2PQH
	standard, err := openWallet(plan, seed)
	if err != nil {
		t.Fatal(err)
	}
	defer standard.Close()
	_, pair, err := standard.P2PQHKey(0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(pair.PrivateKey)
	if bytes.Equal(ec.PubKey().SerializeCompressed(), pair.PublicKey[:33]) || bytes.Equal(pq.PublicKey, pair.PublicKey[33:]) {
		t.Fatal("key reused across profiles")
	}
}

// The parent retires its keys. A new process receives only the two synthetic
// backup artifacts and public scripts via a private pipe, with no wallet files.
func TestFreshProcess(t *testing.T) {
	if os.Getenv("DPQ_CHILD_RESTORE") == "1" {
		var input [84 + 32 + 2*36]byte
		defer clear(input[:])
		if _, err := io.ReadFull(os.Stdin, input[:]); err != nil {
			t.Fatal(err)
		}
		w, err := Restore(input[:84], input[84:116], address.Regtest)
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()
		if w.Plan().Counts != [3]uint32{3, 2, 0} || w.Plan().Account != 7 {
			t.Fatal("lost account or discovery bounds")
		}
		_, kp, err := w.P2PQHKey(hd.ChangeExternal, 2)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(kp.PrivateKey)
		addr, change, err := w.P2PQHKey(hd.ChangeInternal, 1)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(change.PrivateKey)
		script, _, err := txv3.ScriptPubKeyFromAddress(addr)
		if err != nil || !bytes.Equal(script, input[152:]) {
			t.Fatal("change mismatch")
		}
		prev := []txv3.TxOut{{ValueKoinu: 200000000, ScriptPubKey: input[116:152]}}
		tx := &txv3.Tx{Version: 3, Inputs: []txv3.TxIn{{PrevTxID: [32]byte{1}, Sequence: 0xffffffff}}, Outputs: []txv3.TxOut{{ValueKoinu: 100000000, ScriptPubKey: script}}}
		if err := txv3.SignP2PQHInput(tx, prev, 0, address.Regtest, txv3.SigHashAll, kp); err != nil {
			t.Fatal(err)
		}
		if err := txv3.VerifyAllP2PQHInputs(tx, prev, address.Regtest); err != nil {
			t.Fatal(err)
		}
		return
	}
	w, blob, key, err := Generate(Plan{address.Regtest, P2PQH, pqc.AlgHybridSecp256k1MLDSA44, 7, [3]uint32{3, 2}})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	defer w.Close()
	var scripts []byte
	for branch, index := range []uint32{2, 1} {
		addr, kp, err := w.P2PQHKey(uint32(branch), index)
		if err != nil {
			t.Fatal(err)
		}
		clear(kp.PrivateKey)
		script, _, err := txv3.ScriptPubKeyFromAddress(addr)
		if err != nil || len(script) != 36 {
			t.Fatal("bad script")
		}
		scripts = append(scripts, script...)
	}
	w.Close()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestFreshProcess$", "-test.v")
	cmd.Dir = t.TempDir()
	cmd.Env = []string{"DPQ_CHILD_RESTORE=1", "HOME=" + cmd.Dir}
	cmd.Stdin = io.MultiReader(bytes.NewReader(blob), bytes.NewReader(key), bytes.NewReader(scripts))
	if result, err := cmd.Output(); err != nil || !bytes.Contains(result, []byte("--- PASS: TestFreshProcess ")) {
		t.Fatalf("fresh process recovery failed: %v", err)
	}
}

func TestAccountBounds(t *testing.T) {
	p := Plan{address.Regtest, DualRegtest, pqc.AlgHybridSecp256k1MLDSA44, 0, [3]uint32{4095, 1, 0}}
	if err := p.validate(); err != nil {
		t.Fatal(err)
	}
	for _, counts := range [][3]uint32{{4096, 1, 0}, {1, 0, 1}, {0, 1, 0}} {
		p.Counts = counts
		if !errors.Is(p.validate(), ErrPlan) {
			t.Fatal("invalid branch plan accepted")
		}
	}
	// Successful authentication must not bypass plan validation.
	w, snapshot, key, err := Generate(Plan{address.Regtest, P2PQH, pqc.AlgMLDSA44, 0, [3]uint32{1}})
	if err != nil {
		t.Fatal(err)
	}
	w.Close()
	defer clear(key)
	aead, err := envelope(key)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := aead.Open(nil, nil, snapshot[len(header):], []byte(header))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(plain)
	plain[33] = 0xff
	invalid := aead.Seal([]byte(header), nil, plain, []byte(header))
	if got, err := Restore(invalid, key, address.Regtest); got != nil || !errors.Is(err, ErrBackup) {
		t.Fatal("unsupported authenticated profile accepted")
	}
}

func TestWalletLifetime(t *testing.T) {
	for _, w := range []*Wallet{nil, {}} {
		w.Close()
		if _, kp, err := w.P2PQHKey(0, 0); kp != nil || !errors.Is(err, ErrPlan) {
			t.Fatal("inactive wallet derived a key")
		}
	}
	w, _, key, err := Generate(Plan{address.Regtest, P2PQH, pqc.AlgMLDSA44, 0, [3]uint32{1}})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	alias := *w
	w.Close()
	if _, kp, err := alias.P2PQHKey(0, 0); kp != nil || !errors.Is(err, hd.ErrMasterRetired) {
		t.Fatal("wallet copy survived retirement")
	}
}
