package address

import (
	"bytes"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
)

// Only synthetic one-time roots are sent to this standalone fixture.
func TestDIP360HDOracle(t *testing.T) {
	bin := os.Getenv("DOGEPQ_HD_ORACLE")
	if bin == "" {
		t.Skip("requires the standalone OpenSSL oracle")
	}
	if !filepath.IsAbs(bin) {
		t.Fatal("expected absolute oracle path")
	}
	root := make([]byte, 32)
	rand.Read(root)
	defer clear(root)
	for v, mode := range map[byte]string{2: "--dip360-v2", 3: "--dip360-v3"} {
		info := "dogecoin-pq:regtest:dip360-hd:v1\x00" + string([]byte{v, 1, 1, 2, 3, 4, 0, 0, 0, 1, 0, 0, 0, 15})
		seed, err := hkdf.Key(sha256.New, root, nil, info, 32)
		if err != nil {
			t.Fatal(err)
		}
		pub, _ := mldsa44.NewKeyFromSeed((*[32]byte)(seed))
		clear(seed)
		cmd := exec.Command(bin, mode)
		cmd.Stdin = bytes.NewReader(root)
		cmd.Env = []string{"LANG=C"}
		got, err := cmd.Output()
		if err != nil || !bytes.Equal(got, pub.Bytes()) {
			t.Fatalf("native v%d oracle mismatch: %v", v, err)
		}
	}
}
