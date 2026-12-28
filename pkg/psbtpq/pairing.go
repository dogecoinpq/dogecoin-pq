package psbtpq

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

var (
	ErrPairing = errors.New("psbtpq: untrusted pairing or unavailable registry")
	ErrRevoked = errors.New("psbtpq: device identity revoked")
)

// PairStore is a trusted local host directory, not an enrollment channel.
// Files contain only public pins. A revocation covers the ML-DSA identity,
// including reissues of the TLS certificate under the same identity.
type PairStore string

func (s PairStore) open() (*os.Root, error) {
	if s == "" || filepath.Clean(string(s)) != string(s) {
		return nil, ErrPairing
	}
	st, err := os.Lstat(string(s))
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
		return nil, ErrPairing
	}
	r, err := os.OpenRoot(string(s))
	if err != nil {
		return nil, ErrPairing
	}
	actual, err := r.Stat(".")
	if err != nil || actual.Mode().Perm() != 0700 || !os.SameFile(st, actual) {
		r.Close()
		return nil, ErrPairing
	}
	return r, nil
}

func pinDigest(domain string, parts ...[]byte) string {
	h := sha256.New()
	h.Write([]byte(domain + "\x00"))
	for _, p := range parts {
		h.Write(p)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// PairFingerprint must be confirmed in full over an independent trusted
// path. The first component has a fixed size, the remainder is the leaf DER.
func PairFingerprint(pin DevicePin) (string, error) {
	spec, err := pqc.SpecOf(pqc.AlgMLDSA44)
	if err != nil || len(pin.MLDSA44) != spec.PubKeyBytes || len(pin.CertificateDER) > 4096 {
		return "", ErrPairing
	}
	cert, err := x509.ParseCertificate(pin.CertificateDER)
	if err != nil || cert.PublicKeyAlgorithm != x509.Ed25519 || cert.VerifyHostname(deviceName) != nil ||
		len(cert.Raw) != len(pin.CertificateDER) || cert.IsCA || cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return "", ErrPairing
	}
	if _, ok := cert.PublicKey.(ed25519.PublicKey); !ok {
		return "", ErrPairing
	}
	return pinDigest("dogecoin-pq:pair:regtest:v1", pin.MLDSA44, pin.CertificateDER), nil
}

func pairID(s string) (string, error) {
	if len(s) != 64 {
		return "", ErrPairing
	}
	id, err := hex.DecodeString(s)
	if err != nil {
		return "", ErrPairing
	}
	return hex.EncodeToString(id), nil
}

func checkedPin(pin DevicePin, expected string) (string, error) {
	actual, err := PairFingerprint(pin)
	if err != nil {
		return "", err
	}
	id, err := pairID(expected)
	if err != nil {
		return "", err
	}
	a, _ := hex.DecodeString(actual)
	b, _ := hex.DecodeString(id)
	if subtle.ConstantTimeCompare(a, b) != 1 {
		return "", ErrPairing
	}
	return actual, nil
}

func tombstone(pin DevicePin) string {
	return pinDigest("dogecoin-pq:revoke:regtest:v1", pin.MLDSA44) + ".revoked"
}

func checkActive(root *os.Root, pin DevicePin) error {
	_, err := root.Lstat(tombstone(pin))
	if err == nil {
		return ErrRevoked
	}
	if !errors.Is(err, os.ErrNotExist) {
		return ErrPairing
	}
	return nil
}

func syncRegistry(root *os.Root) error {
	dir, err := root.Open(".")
	if err != nil {
		return ErrPairing
	}
	defer dir.Close()
	if dir.Sync() != nil {
		return ErrPairing
	}
	return nil
}

// Enroll never replaces an earlier pin. The expected fingerprint must
// come from the operator's independent pairing record, not a live socket.
func (s PairStore) Enroll(pin DevicePin, expected string) error {
	id, err := checkedPin(pin, expected)
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(pin.CertificateDER)
	if err != nil || time.Now().Before(cert.NotBefore) || time.Now().After(cert.NotAfter) {
		return ErrPairing
	}
	root, err := s.open()
	if err != nil {
		return err
	}
	defer root.Close()
	if err := checkActive(root, pin); err != nil {
		return err
	}
	return publishPair(root, id, pin)
}

func publishPair(root *os.Root, id string, pin DevicePin) error {
	if err := publishRegistry(root, id+".pair", append(bytes.Clone(pin.MLDSA44), pin.CertificateDER...)); err != nil {
		return err
	}
	return checkActive(root, pin)
}

func publishRegistry(root *os.Root, target string, data []byte) error {
	name := ".enroll-" + rand.Text()
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return ErrPairing
	}
	defer root.Remove(name)
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil || closeErr != nil || root.Link(name, target) != nil || syncRegistry(root) != nil {
		return ErrPairing
	}
	return nil
}

func registryBytes(root *os.Root, name string, limit int64) ([]byte, error) {
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return nil, ErrPairing
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, ErrPairing
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Mode().Perm() != 0600 || !os.SameFile(info, st) {
		return nil, ErrPairing
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, ErrPairing
	}
	return data, nil
}

func readPair(root *os.Root, expected string) (DevicePin, error) {
	id, err := pairID(expected)
	if err != nil {
		return DevicePin{}, err
	}
	name := id + ".pair"
	data, err := registryBytes(root, name, 8192)
	if err != nil {
		return DevicePin{}, err
	}
	spec, err := pqc.SpecOf(pqc.AlgMLDSA44)
	if err != nil {
		return DevicePin{}, ErrPairing
	}
	if len(data) <= spec.PubKeyBytes {
		return DevicePin{}, ErrPairing
	}
	pin := DevicePin{CertificateDER: data[spec.PubKeyBytes:], MLDSA44: data[:spec.PubKeyBytes:spec.PubKeyBytes]}
	if _, err := checkedPin(pin, id); err != nil {
		return DevicePin{}, err
	}
	return pin, nil
}

// Revoke is idempotent. Even an incomplete marker blocks future sessions.
func (s PairStore) Revoke(expected string) error {
	root, err := s.open()
	if err != nil {
		return err
	}
	defer root.Close()
	pin, err := readPair(root, expected)
	if err != nil {
		return err
	}
	f, err := root.OpenFile(tombstone(pin), os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err == nil {
		syncErr := f.Sync()
		if f.Close() != nil || syncErr != nil {
			return ErrPairing
		}
	} else if !errors.Is(err, os.ErrExist) {
		return ErrPairing
	}
	return syncRegistry(root)
}

// Exchange owns one connection. Recheck revocation after authentication and
// withhold an in-flight reply if the host revoked the identity in the meantime.
func (s PairStore) Exchange(conn net.Conn, deadline time.Time, expected string, unsigned []byte) ([]byte, error) {
	if conn == nil {
		return nil, ErrPairing
	}
	defer conn.Close()
	if len(unsigned) > DeviceMaxBytes {
		return nil, ErrBoundsExceeded
	}
	root, err := s.open()
	if err != nil {
		return nil, err
	}
	defer root.Close()
	pin, err := readPair(root, expected)
	if err != nil {
		return nil, err
	}
	if err := checkActive(root, pin); err != nil {
		return nil, err
	}
	original := bytes.Clone(unsigned)
	channel, err := authenticateDevice(conn, deadline, pin)
	if err != nil {
		return nil, err
	}
	if err := checkActive(root, pin); err != nil {
		return nil, err
	}
	result, err := ExchangeDevice(channel, deadline, original)
	if err != nil {
		return nil, err
	}
	if err := checkActive(root, pin); err != nil {
		return nil, err
	}
	return result, nil
}
