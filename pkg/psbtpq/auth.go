package psbtpq

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"time"

	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
	"github.com/dogecoinpq/dogecoin-pq/pkg/recovery"
	"github.com/dogecoinpq/dogecoin-pq/pkg/txv3"
)

const (
	deviceName     = "regtest-device.invalid"
	deviceProtocol = "dpqf-regtest/1"
	deviceDomain   = "dogecoin-pq:device-auth:regtest:v1"
	exporterLabel  = "EXPORTER-dogecoin-pq-device-v1"
)

var ErrAuthentication = errors.New("psbtpq: device authentication failed")

// DevicePin is public pairing material. Provision both fields together via
// a trusted path independent of the transport. Never learn them on connect.
type DevicePin struct {
	CertificateDER []byte
	MLDSA44        []byte
}

// SimulatorIdentity is independent of wallet keys and is not a
// manufacturer credential. Close after all sessions have ended.
type SimulatorIdentity struct {
	certificate tls.Certificate
	private     []byte
}

func (SimulatorIdentity) Format(s fmt.State, verb rune) {
	_, _ = s.Write([]byte("[device identity redacted]"))
}

func (d *SimulatorIdentity) Close() {
	if d == nil {
		return
	}
	if key, ok := d.certificate.PrivateKey.(ed25519.PrivateKey); ok {
		clear(key)
	}
	clear(d.private)
	*d = SimulatorIdentity{}
}

func NewSimulatorIdentity() (*SimulatorIdentity, DevicePin, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, DevicePin{}, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{deviceName}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		clear(key)
		return nil, DevicePin{}, err
	}
	pq, err := pqc.GenerateKey(pqc.AlgMLDSA44)
	if err != nil {
		clear(key)
		return nil, DevicePin{}, err
	}
	id := &SimulatorIdentity{certificate: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, private: pq.PrivateKey}
	return id, DevicePin{bytes.Clone(der), pq.PublicKey}, nil
}

func deviceTLS() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		NextProtos:       []string{deviceProtocol}, SessionTicketsDisabled: true}
}

// The exporter binds the proof to this TLS handshake. No application
// transaction, account or user-controlled challenge is signed here.
func deviceBinding(c *tls.Conn) ([]byte, error) {
	if err := c.Handshake(); err != nil {
		return nil, ErrAuthentication
	}
	state := c.ConnectionState()
	if state.NegotiatedProtocol != deviceProtocol || state.DidResume {
		return nil, ErrAuthentication
	}
	binding, err := state.ExportKeyingMaterial(exporterLabel, []byte(deviceProtocol), 32)
	if err != nil {
		return nil, ErrAuthentication
	}
	return append([]byte(deviceDomain+"\x00"), binding...), nil
}

// ServeAuthenticated owns one connection and closes it on all paths.
// There is no client authentication. Local display approval is mandatory.
func (d *SimulatorIdentity) ServeAuthenticated(conn net.Conn, deadline time.Time, wallets *recovery.MultiWallet, trusted map[OutpointID]txv3.TxOut, confirm func(DeviceReview) bool) error {
	if conn == nil {
		return ErrAuthentication
	}
	defer conn.Close()
	channel, err := d.prove(conn, deadline)
	if err != nil {
		return err
	}
	return ServeDevice(channel, deadline, wallets, trusted, confirm)
}

// ProveIdentity authenticates a replacement without loading a wallet or
// accepting any transaction. The proof is bound to this TLS session.
func (d *SimulatorIdentity) ProveIdentity(conn net.Conn, deadline time.Time) error {
	if conn == nil {
		return ErrAuthentication
	}
	defer conn.Close()
	_, err := d.prove(conn, deadline)
	return err
}

func (d *SimulatorIdentity) prove(conn net.Conn, deadline time.Time) (*tls.Conn, error) {
	if d == nil || len(d.private) == 0 || startLink(conn, deadline) != nil {
		return nil, ErrAuthentication
	}
	cfg := deviceTLS()
	cfg.Certificates = []tls.Certificate{d.certificate}
	channel := tls.Server(conn, cfg)
	msg, err := deviceBinding(channel)
	if err != nil {
		return nil, err
	}
	proof, err := pqc.Sign(pqc.AlgMLDSA44, d.private, msg, []byte(deviceDomain))
	if err != nil {
		return nil, ErrAuthentication
	}
	if n, err := channel.Write(proof); err != nil || n != len(proof) {
		return nil, ErrAuthentication
	}
	return channel, nil
}

func authenticateDevice(conn net.Conn, deadline time.Time, pin DevicePin) (*tls.Conn, error) {
	spec, _ := pqc.SpecOf(pqc.AlgMLDSA44)
	if len(pin.MLDSA44) != spec.PubKeyBytes || len(pin.CertificateDER) > 4096 || startLink(conn, deadline) != nil {
		return nil, ErrAuthentication
	}
	pin.CertificateDER = bytes.Clone(pin.CertificateDER)
	pin.MLDSA44 = bytes.Clone(pin.MLDSA44)
	cert, err := x509.ParseCertificate(pin.CertificateDER)
	if err != nil {
		return nil, ErrAuthentication
	}
	cfg := deviceTLS()
	cfg.ServerName = deviceName
	cfg.RootCAs = x509.NewCertPool()
	cfg.RootCAs.AddCert(cert)
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) != 1 || subtle.ConstantTimeCompare(cs.PeerCertificates[0].Raw, pin.CertificateDER) != 1 {
			return ErrAuthentication
		}
		return nil
	}
	channel := tls.Client(conn, cfg)
	msg, err := deviceBinding(channel)
	if err != nil {
		return nil, err
	}
	proof := make([]byte, spec.SigBytes)
	if _, err := io.ReadFull(channel, proof); err != nil {
		return nil, ErrAuthentication
	}
	ok, err := pqc.Verify(pqc.AlgMLDSA44, pin.MLDSA44, msg, proof, []byte(deviceDomain))
	if err != nil || !ok {
		return nil, ErrAuthentication
	}
	return channel, nil
}

// ExchangeAuthenticated sends no envelope until both pins have been
// verified. It consumes one connection, with no fallback to plaintext.
func ExchangeAuthenticated(conn net.Conn, deadline time.Time, pin DevicePin, unsigned []byte) ([]byte, error) {
	if conn == nil {
		return nil, ErrAuthentication
	}
	defer conn.Close()
	if len(unsigned) > DeviceMaxBytes {
		return nil, ErrBoundsExceeded
	}
	request := bytes.Clone(unsigned)
	channel, err := authenticateDevice(conn, deadline, pin)
	if err != nil {
		return nil, err
	}
	return ExchangeDevice(channel, deadline, request)
}
