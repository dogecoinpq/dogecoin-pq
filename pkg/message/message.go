// Package message implements experimental address-bound P2PQH message proofs.
// It has no transaction, chain-state, identity or freshness semantics.
package message

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

const (
	Domain          = "dogecoin-pq:message:v1"
	header          = "DPQM\x01"
	MaxMessageBytes = 4096
	MaxProofBytes   = 8192
)

var (
	ErrMessage = errors.New("message: invalid message or address for selected network")
	ErrProof   = errors.New("message: invalid proof")
)

func transcript(network address.Network, addr string, msg []byte) (*address.Decoded, []byte, error) {
	if len(addr) > 90 || len(msg) == 0 || len(msg) > MaxMessageBytes {
		return nil, nil, ErrMessage
	}
	d, err := address.DecodeP2PQH(addr)
	if err != nil || d.Network != network {
		return nil, nil, ErrMessage
	}
	b := append([]byte(Domain), 0, byte(len(network)))
	b = append(b, network...)
	b = append(b, d.Version, byte(d.Algorithm))
	b = append(b, d.PubKeyHash[:]...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(msg)))
	return d, append(b, msg...), nil
}

// Sign returns a detached binary proof. The caller owns the private key.
// The proof discloses the full public key, including both Hybrid components.
func Sign(network address.Network, addr string, msg []byte, kp *pqc.KeyPair) ([]byte, error) {
	d, b, err := transcript(network, addr, msg)
	if err != nil {
		return nil, err
	}
	if kp == nil || kp.Algorithm != d.Algorithm || !d.MatchesPublicKey(kp.PublicKey) {
		return nil, ErrMessage
	}
	sig, err := pqc.Sign(d.Algorithm, kp.PrivateKey, b, []byte(Domain))
	if err != nil {
		return nil, err
	}
	proof := append([]byte(header), byte(d.Algorithm))
	proof = append(proof, kp.PublicKey...)
	proof = append(proof, sig...)
	// Ensure the supplied secret and public halves actually belong together.
	if err := Verify(network, addr, msg, proof); err != nil {
		return nil, err
	}
	return proof, nil
}

// Verify requires the network, address and exact original bytes from the
// verifier. It never takes a network or an expected address from the proof.
func Verify(network address.Network, addr string, msg, proof []byte) error {
	d, b, err := transcript(network, addr, msg)
	if err != nil {
		return err
	}
	spec, err := pqc.SpecOf(d.Algorithm)
	if err != nil || len(proof) > MaxProofBytes || len(proof) != len(header)+1+spec.PubKeyBytes+spec.SigBytes ||
		!bytes.HasPrefix(proof, []byte(header)) || proof[len(header)] != byte(d.Algorithm) {
		return ErrProof
	}
	payload := proof[len(header)+1:]
	pub, sig := payload[:spec.PubKeyBytes], payload[spec.PubKeyBytes:]
	if !d.MatchesPublicKey(pub) {
		return ErrProof
	}
	ok, err := pqc.Verify(d.Algorithm, pub, b, sig, []byte(Domain))
	if err != nil || !ok {
		return ErrProof
	}
	return nil
}
