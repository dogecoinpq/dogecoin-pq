package psbtpq

import (
	"bytes"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"time"

	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

// Rotate authenticates a newly provisioned, independently pinned signer.
// The trusted host authorizes retirement. No old device or wallet is needed.
// Retry the identical request after interrupted publication. Never remove
// the old revocation marker, even when activation of the new key fails.
func (s PairStore) Rotate(conn net.Conn, deadline time.Time, oldID, newID string, next DevicePin) error {
	return s.replaceSigner(conn, deadline, oldID, newID, next, false)
}

// RecoverLost authenticates a successor for an explicitly reported loss.
// It never changes the original denial marker or restores a wallet.
func (s PairStore) RecoverLost(conn net.Conn, deadline time.Time, oldID, newID string, next DevicePin) error {
	return s.replaceSigner(conn, deadline, oldID, newID, next, true)
}

func (s PairStore) replaceSigner(conn net.Conn, deadline time.Time, oldID, newID string, next DevicePin, lost bool) error {
	if conn == nil {
		return ErrPairing
	}
	defer conn.Close()
	spec, err := pqc.SpecOf(pqc.AlgMLDSA44)
	if err != nil || len(next.MLDSA44) != spec.PubKeyBytes || len(next.CertificateDER) > 4096 {
		return ErrPairing
	}
	next = DevicePin{MLDSA44: bytes.Clone(next.MLDSA44), CertificateDER: bytes.Clone(next.CertificateDER)}
	id, err := checkedPin(next, newID)
	if err != nil {
		return err
	}
	root, err := s.open()
	if err != nil {
		return err
	}
	defer root.Close()
	old, err := readPair(root, oldID)
	if err != nil {
		return err
	}
	if lost && !reportedLost(root, old) {
		return ErrPairing
	}
	prior, e := x509.ParseCertificate(old.CertificateDER)
	cert, err := x509.ParseCertificate(next.CertificateDER)
	if err != nil || e != nil || bytes.Equal(prior.RawSubjectPublicKeyInfo, cert.RawSubjectPublicKeyInfo) ||
		bytes.Equal(old.MLDSA44, next.MLDSA44) {
		return ErrPairing
	}
	if err := checkActive(root, next); err != nil {
		return err
	}
	if _, err := authenticateDevice(conn, deadline, next); err != nil {
		return err
	}
	return commitRotation(root, old, id, next, lost)
}

// The existing deny marker doubles as a write-once choice of successor.
// A plain revocation, a partial file or a different target cannot be resumed.
func commitRotation(root *os.Root, old DevicePin, id string, next DevicePin, lost bool) error {
	digest, err := hex.DecodeString(id)
	if err != nil || len(digest) != 32 {
		return ErrPairing
	}
	record := append([]byte("dogecoin-pq:rotate:regtest:v1\x00"), digest...)
	marker := tombstone(old)
	if lost {
		if !reportedLost(root, old) {
			return ErrPairing
		}
		marker += ".replacement"
		record = append([]byte("dogecoin-pq:loss-replacement:regtest:v1\x00"), digest...)
	}
	if err := checkActive(root, next); err != nil {
		return err
	}
	if _, err := root.Lstat(marker); errors.Is(err, os.ErrNotExist) {
		if _, err := root.Lstat(id + ".pair"); !errors.Is(err, os.ErrNotExist) {
			return ErrPairing
		}
		if err := publishRegistry(root, marker, record); err != nil {
			return err
		}
	} else if err == nil {
		saved, err := registryBytes(root, marker, int64(len(record)))
		if err != nil || subtle.ConstantTimeCompare(record, saved) != 1 {
			return ErrRevoked
		}
		if syncRegistry(root) != nil {
			return ErrPairing
		}
	} else {
		return ErrPairing
	}
	if err := checkActive(root, next); err != nil {
		return err
	}
	if _, err := root.Lstat(id + ".pair"); errors.Is(err, os.ErrNotExist) {
		return publishPair(root, id, next)
	}
	if _, err := readPair(root, id); err != nil || syncRegistry(root) != nil {
		return ErrPairing
	}
	return checkActive(root, next)
}
