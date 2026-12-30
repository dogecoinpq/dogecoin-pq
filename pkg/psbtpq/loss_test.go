package psbtpq

import (
	"bytes"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dogecoinpq/dogecoin-pq/pkg/recovery"
	"github.com/dogecoinpq/dogecoin-pq/pkg/txv3"
)

func recoverDevice(s PairStore, prev, next string, pin DevicePin, signer *SimulatorIdentity) error {
	host, device := net.Pipe()
	deadline := time.Now().Add(10 * time.Second)
	done := make(chan error, 1)
	go func() { done <- signer.ProveIdentity(device, deadline) }()
	err := s.RecoverLost(host, deadline, prev, next, pin)
	proof := <-done
	if err == nil {
		return proof
	}
	return err
}

func TestLostDeviceBoundaries(t *testing.T) {
	s, _, old, prev := pairFixture(t)
	_, a, pa, fa := pairFixture(t)
	_, b, pb, fb := pairFixture(t)
	if s.Enroll(old, prev) != nil || s.ReportLost(strings.Repeat("0", 64)) == nil || recoverDevice(s, prev, fa, pa, a) == nil {
		t.Fatal("missing loss report accepted")
	}
	if s.ReportLost(strings.ToUpper(prev)) != nil || s.ReportLost(prev) != nil || !errors.Is(s.Enroll(old, prev), ErrRevoked) {
		t.Fatal("lost identity active")
	}
	if rotateDevice(s, prev, fa, pa, a) == nil || recoverDevice(s, prev, fa, pa, b) == nil || recoverDevice(s, prev, fb, pa, a) == nil {
		t.Fatal("unexpected replacement")
	}
	path := filepath.Join(string(s), tombstone(old))
	initial, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	results := make(chan error, 2)
	go func() { results <- recoverDevice(s, prev, fa, pa, a) }()
	go func() { results <- recoverDevice(s, prev, fb, pb, b) }()
	if x, y := <-results, <-results; (x == nil) == (y == nil) {
		t.Fatal("ambiguous recovery")
	}
	if _, err := os.Stat(filepath.Join(string(s), fb+".pair")); err == nil {
		fa, fb = fb, fa
		pa, pb = pb, pa
		a, b = b, a
	}
	if recoverDevice(s, prev, fa, pa, a) != nil || recoverDevice(s, prev, fb, pb, b) == nil {
		t.Fatal("incorrect retry")
	}
	if s.Revoke(fa) != nil || recoverDevice(s, prev, fa, pa, a) == nil || s.ReportLost(fa) == nil {
		t.Fatal("converted revocation")
	}
	still, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(initial, still) {
		t.Fatal("loss marker changed")
	}
	if os.WriteFile(path, initial[:3], 0600) != nil || s.ReportLost(prev) == nil || recoverDevice(s, prev, fb, pb, b) == nil {
		t.Fatal("incomplete marker accepted")
	}
}

// Use the restored accounts independently of the replacement identity.
func signAfterLoss(t *testing.T, wire []byte, restore func() *recovery.MultiWallet, trusted map[OutpointID]txv3.TxOut) []byte {
	t.Helper()
	s, _, old, prev := pairFixture(t)
	if s.Enroll(old, prev) != nil || s.ReportLost(prev) != nil {
		t.Fatal("loss report")
	}
	_, signer, replacement, next := pairFixture(t)
	if err := recoverDevice(s, prev, next, replacement, signer); err != nil {
		t.Fatal(err)
	}
	wallets := restore()
	defer wallets.Close()
	host, device := net.Pipe()
	deadline := time.Now().Add(15 * time.Second)
	done := make(chan error, 1)
	go func() {
		done <- signer.ServeAuthenticated(device, deadline, wallets, trusted, func(review DeviceReview) bool {
			return len(review.Paths) == 2 && review.Paths[0].Account == 7 && review.Paths[1].Account == 41 && review.Summary.VerifiedChangeKoinu == 30000000
		})
	}()
	signed, err := s.Exchange(host, deadline, next, wire)
	if e := <-done; err != nil || e != nil {
		t.Fatalf("replacement signing failed: %v %v", err, e)
	}
	return signed
}
