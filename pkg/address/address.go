// Package address implements the proposed P2PQH (Pay-to-Post-Quantum-Public-Key-Hash)
// Bech32m address format for Dogecoin (dq1... mainnet, tdq1... testnet, rdq1... regtest).
package address

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"strings"

	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

const (
	// Version0 is the initial P2PQH address format version.
	Version0 byte = 0x00

	// HashDomain domain-separates P2PQH public key hashing.
	HashDomain = "dogecoin-pq:p2pqh:v1"

	bech32mConst = 0x2bc830a3
	charset      = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
)

// Network selects the Bech32m human-readable part (HRP).
type Network string

const (
	Mainnet Network = "dq"
	Testnet Network = "tdq"
	Regtest Network = "rdq"
)

var (
	ErrInvalidAddress   = errors.New("address: invalid bech32m P2PQH address")
	ErrInvalidChecksum  = errors.New("address: invalid bech32m checksum")
	ErrUnsupportedVer   = errors.New("address: unsupported P2PQH version")
	ErrInvalidPayload   = errors.New("address: invalid P2PQH payload length")
	ErrEmptyPublicKey   = errors.New("address: empty public key")
)

// Decoded represents a parsed P2PQH address.
type Decoded struct {
	Network   Network
	Version   byte
	Algorithm pqc.AlgorithmID
	PubKeyHash [32]byte // 256-bit digest for 128-bit post-quantum Grover resistance
}

// PubKeyHash computes the 256-bit domain-separated commitment to (alg, pubKey).
// Upgrading from legacy 160-bit HASH160 to 256-bit SHA-256 preserves 128-bit
// security even under Grover's quadratic quantum search speedup.
func PubKeyHash(alg pqc.AlgorithmID, pubKey []byte) ([32]byte, error) {
	if len(pubKey) == 0 {
		return [32]byte{}, ErrEmptyPublicKey
	}
	h := sha256.New()
	h.Write([]byte(HashDomain))
	h.Write([]byte{0x00, byte(alg)})
	h.Write(pubKey)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

// EncodeP2PQHHash encodes a 32-byte P2PQH public-key commitment into a Bech32m
// address for the given network and algorithm without requiring the full public key.
// Payload layout (34 bytes): [version(1B) || algID(1B) || pkHash(32B)].
func EncodeP2PQHHash(net Network, alg pqc.AlgorithmID, pkHash [32]byte) (string, error) {
	if net != Mainnet && net != Testnet && net != Regtest {
		return "", fmt.Errorf("%w: unknown network %q", ErrInvalidAddress, net)
	}
	if _, err := pqc.SpecOf(alg); err != nil {
		return "", err
	}
	raw := make([]byte, 34)
	raw[0] = Version0
	raw[1] = byte(alg)
	copy(raw[2:], pkHash[:])

	data5, err := convertBits(raw, 8, 5, true)
	if err != nil {
		return "", err
	}
	return bech32mEncode(string(net), data5)
}

// EncodeP2PQH encodes a post-quantum public key into a Bech32m P2PQH address.
// Payload layout (34 bytes): [version(1B) || algID(1B) || SHA256(pubkey)(32B)].
func EncodeP2PQH(net Network, alg pqc.AlgorithmID, pubKey []byte) (string, error) {
	spec, err := pqc.SpecOf(alg)
	if err != nil {
		return "", err
	}
	if len(pubKey) != spec.PubKeyBytes {
		return "", fmt.Errorf("%w: got %d bytes, want %d for %s", pqc.ErrInvalidKeySize, len(pubKey), spec.PubKeyBytes, spec.Name)
	}
	digest, err := PubKeyHash(alg, pubKey)
	if err != nil {
		return "", err
	}
	return EncodeP2PQHHash(net, alg, digest)
}

// DecodeP2PQH parses and validates a Bech32m P2PQH address.
func DecodeP2PQH(addr string) (*Decoded, error) {
	hrp, data5, err := bech32mDecode(addr)
	if err != nil {
		return nil, err
	}
	net := Network(hrp)
	if net != Mainnet && net != Testnet && net != Regtest {
		return nil, fmt.Errorf("%w: unsupported hrp %q", ErrInvalidAddress, hrp)
	}
	raw, err := convertBits(data5, 5, 8, false)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidAddress, err)
	}
	if len(raw) != 34 {
		return nil, fmt.Errorf("%w: got %d bytes, want 34", ErrInvalidPayload, len(raw))
	}
	if raw[0] != Version0 {
		return nil, fmt.Errorf("%w: 0x%02x", ErrUnsupportedVer, raw[0])
	}
	alg := pqc.AlgorithmID(raw[1])
	if _, err := pqc.SpecOf(alg); err != nil {
		return nil, err
	}
	var out Decoded
	out.Network = net
	out.Version = raw[0]
	out.Algorithm = alg
	copy(out.PubKeyHash[:], raw[2:])
	return &out, nil
}

// MatchesPublicKey checks whether pubKey hashes to the given P2PQH address.
func (d *Decoded) MatchesPublicKey(pubKey []byte) bool {
	if d == nil || d.Version != Version0 {
		return false
	}
	spec, err := pqc.SpecOf(d.Algorithm)
	if err != nil || len(pubKey) != spec.PubKeyBytes {
		return false
	}
	digest, err := PubKeyHash(d.Algorithm, pubKey)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(digest[:], d.PubKeyHash[:]) == 1
}

// --- BIP-350 Bech32m implementation (self-contained, zero external dependencies) ---

var gen = [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}

func polymod(values []byte) uint32 {
	chk := uint32(1)
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := 0; i < 5; i++ {
			if (top>>uint(i))&1 == 1 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}

func hrpExpand(hrp string) []byte {
	out := make([]byte, 0, len(hrp)*2+1)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]>>5)
	}
	out = append(out, 0)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]&31)
	}
	return out
}

func createChecksum(hrp string, data []byte) []byte {
	vals := append(hrpExpand(hrp), data...)
	vals = append(vals, 0, 0, 0, 0, 0, 0)
	mod := polymod(vals) ^ bech32mConst
	out := make([]byte, 6)
	for i := 0; i < 6; i++ {
		out[i] = byte((mod >> uint(5*(5-i))) & 31)
	}
	return out
}

func verifyChecksum(hrp string, data []byte) bool {
	return polymod(append(hrpExpand(hrp), data...)) == bech32mConst
}

func bech32mEncode(hrp string, data []byte) (string, error) {
	if len(hrp) == 0 {
		return "", ErrInvalidAddress
	}
	combined := append(append([]byte(nil), data...), createChecksum(hrp, data)...)
	var b strings.Builder
	b.Grow(len(hrp) + 1 + len(combined))
	b.WriteString(hrp)
	b.WriteByte('1')
	for _, d := range combined {
		if int(d) >= len(charset) {
			return "", ErrInvalidAddress
		}
		b.WriteByte(charset[d])
	}
	return b.String(), nil
}

func bech32mDecode(s string) (string, []byte, error) {
	if len(s) < 8 || len(s) > 90 {
		return "", nil, ErrInvalidAddress
	}
	var hasLower, hasUpper bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 33 || c > 126 {
			return "", nil, ErrInvalidAddress
		}
		if c >= 'a' && c <= 'z' {
			hasLower = true
		}
		if c >= 'A' && c <= 'Z' {
			hasUpper = true
		}
	}
	if hasLower && hasUpper {
		return "", nil, ErrInvalidAddress
	}
	lower := strings.ToLower(s)
	pos := strings.LastIndexByte(lower, '1')
	if pos < 1 || pos+7 > len(lower) {
		return "", nil, ErrInvalidAddress
	}
	hrp := lower[:pos]
	dataPart := lower[pos+1:]
	data := make([]byte, len(dataPart))
	for i := 0; i < len(dataPart); i++ {
		idx := strings.IndexByte(charset, dataPart[i])
		if idx < 0 {
			return "", nil, ErrInvalidAddress
		}
		data[i] = byte(idx)
	}
	if !verifyChecksum(hrp, data) {
		return "", nil, ErrInvalidChecksum
	}
	return hrp, data[:len(data)-6], nil
}

func convertBits(data []byte, fromBits, toBits uint, pad bool) ([]byte, error) {
	acc := uint32(0)
	bits := uint(0)
	maxv := uint32((1 << toBits) - 1)
	var out []byte
	for _, value := range data {
		if uint32(value)>>fromBits != 0 {
			return nil, ErrInvalidAddress
		}
		acc = (acc << fromBits) | uint32(value)
		bits += fromBits
		for bits >= toBits {
			bits -= toBits
			out = append(out, byte((acc>>bits)&maxv))
		}
	}
	if pad {
		if bits > 0 {
			out = append(out, byte((acc<<(toBits-bits))&maxv))
		}
	} else if bits >= fromBits || ((acc<<(toBits-bits))&maxv) != 0 {
		return nil, ErrInvalidAddress
	}
	return out, nil
}
