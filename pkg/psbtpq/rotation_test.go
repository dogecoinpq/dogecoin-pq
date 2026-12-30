package psbtpq

import (
	"encoding/hex"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func rotateDevice(s PairStore, oldID, newID string, pin DevicePin, signer *SimulatorIdentity) error {
	host, device := net.Pipe()
	deadline := time.Now().Add(5 * time.Second)
	done := make(chan error, 1)
	go func() { done <- signer.ProveIdentity(device, deadline) }()
	err := s.Rotate(host, deadline, oldID, newID, pin)
	proof := <-done
	if err == nil {
		return proof
	}
	return err
}

func TestRotateReplacement(t *testing.T) {
	s, _, old, prev := pairFixture(t)
	if err := s.Enroll(old, prev); err != nil {
		t.Fatal(err)
	}
	_, signer, pin, next := pairFixture(t)
	_, other, alternative, alt := pairFixture(t)
	if rotateDevice(s, prev, next, pin, other) == nil {
		t.Fatal("unproven device")
	}
	for _, p := range []DevicePin{{MLDSA44: old.MLDSA44, CertificateDER: pin.CertificateDER}, {MLDSA44: pin.MLDSA44, CertificateDER: old.CertificateDER}} {
		fp, err := PairFingerprint(p)
		if err != nil || !errors.Is(rotateDevice(s, prev, fp, p, signer), ErrPairing) {
			t.Fatal("partial key rotation")
		}
	}
	if _, err := os.Lstat(filepath.Join(string(s), tombstone(old))); !os.IsNotExist(err) {
		t.Fatal("retired before proof")
	}
	// Recreate a crash after durable retirement but before publishing the new pin.
	digest, err := hex.DecodeString(next)
	if err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(string(s), tombstone(old))
	if err := os.WriteFile(marker, append([]byte("dogecoin-pq:rotate:regtest:v1\x00"), digest...), 0600); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(rotateDevice(s, prev, alt, alternative, other), ErrRevoked) {
		t.Fatal("redirected recovery")
	}
	for range 2 {
		if err := rotateDevice(s, prev, next, pin, signer); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Revoke(next); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(rotateDevice(s, prev, next, pin, signer), ErrRevoked) {
		t.Fatal("resurrected successor")
	}
}

func TestRotationCannotConvertRevocation(t *testing.T) {
	s, _, old, prev := pairFixture(t)
	_, signer, pin, next := pairFixture(t)
	if s.Enroll(old, prev) != nil || s.Revoke(prev) != nil {
		t.Fatal("setup")
	}
	marker := filepath.Join(string(s), tombstone(old))
	for _, data := range [][]byte{nil, []byte("truncated")} {
		if err := os.WriteFile(marker, data, 0600); err != nil {
			t.Fatal(err)
		}
		if !errors.Is(rotateDevice(s, prev, next, pin, signer), ErrRevoked) {
			t.Fatal("converted denial marker")
		}
	}
	if _, err := os.Lstat(filepath.Join(string(s), next+".pair")); !os.IsNotExist(err) {
		t.Fatal("new pin activated")
	}
}

func TestCompetingRotations(t *testing.T) {
	s, _, old, prev := pairFixture(t)
	if err := s.Enroll(old, prev); err != nil {
		t.Fatal(err)
	}
	_, a, pa, fa := pairFixture(t)
	_, b, pb, fb := pairFixture(t)
	results := make(chan error, 2)
	go func() { results <- rotateDevice(s, prev, fa, pa, a) }()
	go func() { results <- rotateDevice(s, prev, fb, pb, b) }()
	first, second := <-results, <-results
	if (first == nil) == (second == nil) {
		t.Fatal("expected one successful rotation")
	}
	root, err := s.open()
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	_, ea := readPair(root, fa)
	_, eb := readPair(root, fb)
	if (ea == nil) == (eb == nil) || !errors.Is(checkActive(root, old), ErrRevoked) {
		t.Fatal("ambiguous final registry")
	}
}
