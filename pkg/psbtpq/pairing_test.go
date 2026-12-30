package psbtpq

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dogecoinpq/dogecoin-pq/pkg/recovery"
	"github.com/dogecoinpq/dogecoin-pq/pkg/txv3"
)

func pairFixture(t *testing.T) (PairStore, *SimulatorIdentity, DevicePin, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	id, pin, err := NewSimulatorIdentity()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(id.Close)
	fp, err := PairFingerprint(pin)
	if err != nil {
		t.Fatal(err)
	}
	return PairStore(dir), id, pin, fp
}

func TestRegistryRevocation(t *testing.T) {
	store, _, pin, fp := pairFixture(t)
	if err := store.Enroll(pin, strings.Repeat("0", 64)); !errors.Is(err, ErrPairing) {
		t.Fatal("wrong pairing record")
	}
	if err := store.Enroll(pin, strings.ToUpper(fp)); err != nil {
		t.Fatal(err)
	}
	if store.Enroll(pin, fp) == nil {
		t.Fatal("replaced enrollment")
	}
	reject := func(registry PairStore, expected string, want error) {
		t.Helper()
		h, d := net.Pipe()
		defer d.Close()
		deadline := time.Now().Add(time.Second)
		result, err := registry.Exchange(h, deadline, expected, nil)
		var b [1]byte
		if n, e := d.Read(b[:]); n != 0 || e != io.EOF || result != nil || !errors.Is(err, want) {
			t.Fatalf("pre-TLS rejection failed: %v", err)
		}
	}
	reject(store, "../invalid", ErrPairing)
	reject(store, strings.Repeat("a", 64), ErrPairing)
	if err := store.Revoke(fp); err != nil {
		t.Fatal(err)
	}
	reopened := PairStore(string(store))
	if err := reopened.Revoke(fp); err != nil {
		t.Fatal(err)
	}
	reject(reopened, fp, ErrRevoked)
	if err := reopened.Enroll(pin, fp); !errors.Is(err, ErrRevoked) {
		t.Fatal("re-enrolled revoked device")
	}
	_, _, other, otherFP := pairFixture(t)
	rotated := DevicePin{CertificateDER: other.CertificateDER, MLDSA44: pin.MLDSA44}
	rotatedFP, err := PairFingerprint(rotated)
	if err != nil || !errors.Is(store.Enroll(rotated, rotatedFP), ErrRevoked) {
		t.Fatal("certificate reissue restored revoked key")
	}
	if err := store.Enroll(other, otherFP); err != nil {
		t.Fatal(err)
	}
	entry := filepath.Join(string(store), otherFP+".pair")
	stored, err := os.ReadFile(entry)
	if err != nil || !bytes.Equal(stored, append(bytes.Clone(other.MLDSA44), other.CertificateDER...)) {
		t.Fatal("unexpected disk record")
	}
	stored[0] ^= 1
	if err := os.WriteFile(entry, stored, 0600); err != nil {
		t.Fatal(err)
	}
	reject(store, otherFP, ErrPairing)
	if err := os.Rename(entry, entry+".moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(entry+".moved", entry); err != nil {
		t.Fatal(err)
	}
	reject(store, otherFP, ErrPairing)
	if err := os.Chmod(string(store), 0755); err != nil {
		t.Fatal(err)
	}
	reject(store, fp, ErrPairing)
}

func testRevokedApproval(t *testing.T, wire []byte, wallets *recovery.MultiWallet, trusted map[OutpointID]txv3.TxOut) {
	t.Helper()
	store, id, pin, fp := pairFixture(t)
	if err := store.Enroll(pin, fp); err != nil {
		t.Fatal(err)
	}
	host, device := net.Pipe()
	deadline := time.Now().Add(10 * time.Second)
	done := make(chan error, 1)
	go func() {
		done <- id.ServeAuthenticated(device, deadline, wallets, trusted, func(DeviceReview) bool {
			return store.Revoke(fp) == nil
		})
	}()
	result, err := store.Exchange(host, deadline, fp, wire)
	if deviceErr := <-done; deviceErr != nil || !errors.Is(err, ErrRevoked) || result != nil {
		t.Fatalf("revoked reply released: %v %v", err, deviceErr)
	}
}
