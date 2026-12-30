package psbtpq

import (
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

func TestDevicePairing(t *testing.T) {
	id, pin, err := NewSimulatorIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer id.Close()
	other, different, err := NewSimulatorIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if fmt.Sprintf("%#v", *id) != "[device identity redacted]" || fmt.Sprint(id) != "[device identity redacted]" {
		t.Fatal("identity formatting")
	}
	for name, want := range map[string]DevicePin{
		"different certificate": {different.CertificateDER, pin.MLDSA44},
		"different identity":    {pin.CertificateDER, different.MLDSA44},
		"missing pin":           {},
		"truncated pin":         {pin.CertificateDER, pin.MLDSA44[:32]},
	} {
		t.Run(name, func(t *testing.T) {
			h, d := net.Pipe()
			deadline := time.Now().Add(3 * time.Second)
			done := make(chan error, 1)
			go func() { done <- id.ServeAuthenticated(d, deadline, nil, nil, nil) }()
			result, err := ExchangeAuthenticated(h, deadline, want, []byte("invalid envelope"))
			if err2 := <-done; !errors.Is(err, ErrAuthentication) || result != nil || err2 == nil {
				t.Fatal("pairing failure expected", err, err2)
			}
		})
	}
	private := id.private
	id.Close()
	if !bytes.Equal(private, make([]byte, len(private))) {
		t.Fatal("identity not cleared")
	}
	h, d := net.Pipe()
	defer h.Close()
	if err := id.ServeAuthenticated(d, time.Now().Add(time.Second), nil, nil, nil); !errors.Is(err, ErrAuthentication) {
		t.Fatal("closed identity")
	}
}

// Present the same certificate on every connection. Replaying a valid proof
// from an earlier connection must still fail before the envelope parser.
func TestDeviceChannelBinding(t *testing.T) {
	id, pin, err := NewSimulatorIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer id.Close()
	var first []byte
	for _, scenario := range []string{"valid", "replay", "corrupt", "truncated", "wrong context"} {
		t.Run(scenario, func(t *testing.T) {
			h, d := net.Pipe()
			deadline := time.Now().Add(5 * time.Second)
			done := make(chan error, 1)
			go func() {
				defer d.Close()
				if err := d.SetDeadline(deadline); err != nil {
					done <- err
					return
				}
				cfg := deviceTLS()
				cfg.Certificates = []tls.Certificate{id.certificate}
				server := tls.Server(d, cfg)
				msg, err := deviceBinding(server)
				if err != nil {
					done <- err
					return
				}
				ctx := deviceDomain
				if scenario == "wrong context" {
					ctx += ".other"
				}
				proof, err := pqc.Sign(pqc.AlgMLDSA44, id.private, msg, []byte(ctx))
				if err != nil {
					done <- err
					return
				}
				switch scenario {
				case "valid":
					first = bytes.Clone(proof)
				case "replay":
					proof = first
				case "corrupt":
					proof[0] ^= 1
				case "truncated":
					proof = proof[:len(proof)-1]
				}
				_, err = server.Write(proof)
				done <- err
			}()
			channel, err := authenticateDevice(h, deadline, pin)
			h.Close()
			if writeErr := <-done; writeErr != nil {
				t.Fatal(writeErr)
			}
			if scenario == "valid" {
				if err != nil || channel == nil {
					t.Fatal("pairing failed", err)
				}
			} else if !errors.Is(err, ErrAuthentication) || channel != nil {
				t.Fatal("unexpected trust", err)
			}
		})
	}
}
