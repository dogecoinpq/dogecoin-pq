package psbtpq

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"os"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
)

const (
	identityName   = "identity.dpqi"
	identityDomain = "dogecoin-pq:device-identity:regtest:v1\x00"
	identityLimit  = 8192
)

var ErrIdentity = errors.New("psbtpq: unable to create or restore simulator identity")

func identityCipher(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, ErrIdentity
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrIdentity
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// ProvisionIdentity creates an encrypted, non-replacing simulator identity.
// The independent wrapping key must be random and stored off the device.
// No spending wallet, seed or address is persisted by this operation.
func ProvisionIdentity(directory string, key []byte) (DevicePin, error) {
	aead, err := identityCipher(key)
	if err != nil {
		return DevicePin{}, ErrIdentity
	}
	root, err := PairStore(directory).open()
	if err != nil {
		return DevicePin{}, ErrIdentity
	}
	defer root.Close()
	secret := make([]byte, 64, identityLimit)
	defer func() { clear(secret) }()
	if _, err := rand.Read(secret); err != nil {
		return DevicePin{}, ErrIdentity
	}
	signer := ed25519.NewKeyFromSeed(secret[:32])
	defer clear(signer)
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{deviceName},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(365 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, signer.Public(), signer)
	if err != nil || len(der) > 4096 {
		return DevicePin{}, ErrIdentity
	}
	secret = append(secret, der...)
	identity, pin, err := unpackIdentity(secret, now)
	if err != nil {
		return DevicePin{}, err
	}
	identity.Close()
	raw := aead.Seal(nil, nil, secret, []byte(identityDomain))
	tmp := ".provision-" + rand.Text()
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return DevicePin{}, ErrIdentity
	}
	defer root.Remove(tmp)
	_, err = f.Write(raw)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil || closeErr != nil || root.Link(tmp, identityName) != nil || syncRegistry(root) != nil {
		return DevicePin{}, ErrIdentity
	}
	return pin, nil
}

// RestoreIdentity never generates a replacement on error. Call Close when
// the signer exits. The host must continue to enforce its own PairStore.
func RestoreIdentity(directory string, key []byte) (*SimulatorIdentity, DevicePin, error) {
	aead, err := identityCipher(key)
	if err != nil {
		return nil, DevicePin{}, ErrIdentity
	}
	root, err := PairStore(directory).open()
	if err != nil {
		return nil, DevicePin{}, ErrIdentity
	}
	defer root.Close()
	st, err := root.Lstat(identityName)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Size() > identityLimit {
		return nil, DevicePin{}, ErrIdentity
	}
	f, err := root.Open(identityName)
	if err != nil {
		return nil, DevicePin{}, ErrIdentity
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || actual.Mode().Perm() != 0600 || !os.SameFile(st, actual) {
		return nil, DevicePin{}, ErrIdentity
	}
	raw, err := io.ReadAll(io.LimitReader(f, identityLimit+1))
	if err != nil || int64(len(raw)) != st.Size() {
		return nil, DevicePin{}, ErrIdentity
	}
	plain, err := aead.Open(nil, nil, raw, []byte(identityDomain))
	if err != nil {
		return nil, DevicePin{}, ErrIdentity
	}
	defer clear(plain)
	return unpackIdentity(plain, time.Now())
}

func unpackIdentity(plain []byte, now time.Time) (*SimulatorIdentity, DevicePin, error) {
	if len(plain) <= 64 || len(plain) > 64+4096 {
		return nil, DevicePin{}, ErrIdentity
	}
	der := bytes.Clone(plain[64:])
	cert, err := x509.ParseCertificate(der)
	if err != nil || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) ||
		cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) != nil {
		return nil, DevicePin{}, ErrIdentity
	}
	ed := ed25519.NewKeyFromSeed(plain[:32])
	pk, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok || !pk.Equal(ed.Public()) {
		clear(ed)
		return nil, DevicePin{}, ErrIdentity
	}
	pub, priv := mldsa44.NewKeyFromSeed((*[32]byte)(plain[32:64]))
	public, err := pub.MarshalBinary()
	if err != nil {
		clear(ed)
		return nil, DevicePin{}, ErrIdentity
	}
	pin := DevicePin{CertificateDER: bytes.Clone(der), MLDSA44: public}
	if _, err := PairFingerprint(pin); err != nil {
		clear(ed)
		return nil, DevicePin{}, ErrIdentity
	}
	sk, err := priv.MarshalBinary()
	if err != nil {
		clear(ed)
		return nil, DevicePin{}, ErrIdentity
	}
	return &SimulatorIdentity{certificate: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: ed}, private: sk}, pin, nil
}
