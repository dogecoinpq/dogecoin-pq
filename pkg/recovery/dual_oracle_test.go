package recovery

import (
	"bytes"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

// Exercise the actual native derivation header off-node. No wallet key is
// imported or exported. Only this fresh throwaway seed is passed on stdin.
func TestDualHDOracle(t *testing.T) {
	bin := os.Getenv("DOGEPQ_HD_ORACLE")
	if bin == "" {
		t.Skip("requires the standalone OpenSSL oracle")
	}
	if !filepath.IsAbs(bin) {
		t.Fatal("expected absolute oracle path")
	}
	seed := make([]byte, 32)
	rand.Read(seed)
	defer clear(seed)
	w, err := openWallet(Plan{Network: address.Regtest, Profile: DualRegtest, Algorithm: pqc.AlgHybridSecp256k1MLDSA44, Account: 0x01020304, Counts: [3]uint32{1, 258}}, seed)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	ec, pq, err := w.DualKeys(1, 257)
	if err != nil {
		t.Fatal(err)
	}
	defer ec.Zero()
	defer clear(pq.PrivateKey)
	for mode, want := range map[string][]byte{"--dual-ec": ec.PubKey().SerializeCompressed(), "--dual-pq": pq.PublicKey} {
		cmd := exec.Command(bin, mode)
		cmd.Stdin = bytes.NewReader(seed)
		cmd.Env = []string{"LANG=C"}
		got, err := cmd.Output()
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s: native profile-2 public key mismatch: %v", mode, err)
		}
	}
}
