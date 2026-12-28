// Package recovery implements bounded single- and multi-account research backups.
// Keep the random recovery key separate from the encrypted snapshot. No
// passwords, wallet files, undocumented paths or implicit network selection.
package recovery

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/hd"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

type Profile byte

const (
	P2PQH       Profile = 1
	DualRegtest Profile = 2
	header              = "DPQB\x01"
	bodySize            = 32 + 3 + 4*4
	keySize             = 32
	maxKeys             = 4096
)

var (
	ErrPlan   = errors.New("recovery: invalid account, profile or branch")
	ErrBackup = errors.New("recovery: invalid snapshot, network or recovery key")
)

// Plan fully enumerates a fixed account. Counts are exclusive upper bounds
// for external, change and emergency key indices, in that order.
type Plan struct {
	Network   address.Network
	Profile   Profile
	Algorithm pqc.AlgorithmID
	Account   uint32
	Counts    [3]uint32
}

func (p Plan) validate() error {
	if p.Counts[0] == 0 || uint64(p.Counts[0])+uint64(p.Counts[1])+uint64(p.Counts[2]) > maxKeys {
		return ErrPlan
	}
	if err := (hd.Path{Network: p.Network, Algorithm: p.Algorithm}).Validate(); err != nil {
		return ErrPlan
	}
	switch p.Profile {
	case P2PQH:
	case DualRegtest:
		if p.Network != address.Regtest || p.Algorithm != pqc.AlgHybridSecp256k1MLDSA44 || p.Counts[2] != 0 {
			return ErrPlan
		}
	default:
		return ErrPlan
	}
	return nil
}

type Wallet struct {
	plan   Plan
	master *hd.Master
}

func (w *Wallet) Plan() Plan {
	if w == nil {
		return Plan{}
	}
	return w.plan
}

// Close retires all aliases of this wallet. Callers own and must clear any
// previously returned private keys separately.
func (w *Wallet) Close() {
	if w != nil {
		w.master.Zeroize()
	}
}

func (w *Wallet) path(profile Profile, branch, index uint32) (hd.Path, error) {
	if w == nil || w.plan.Profile != profile || branch >= 3 || index >= w.plan.Counts[branch] {
		return hd.Path{}, ErrPlan
	}
	return hd.Path{Network: w.plan.Network, Algorithm: w.plan.Algorithm, Account: w.plan.Account,
		Change: branch, Index: index}, nil
}

func (w *Wallet) P2PQHKey(branch, index uint32) (string, *pqc.KeyPair, error) {
	path, err := w.path(P2PQH, branch, index)
	if err != nil {
		return "", nil, err
	}
	return w.master.DeriveP2PQHAddress(path)
}

// DualKeys splits independently namespaced key material for the legacy v2
// Regtest template. It never returns a Hybrid address or signs a v3 message.
func (w *Wallet) DualKeys(branch, index uint32) (*secp256k1.PrivateKey, *pqc.KeyPair, error) {
	path, err := w.path(DualRegtest, branch, index)
	if err != nil {
		return nil, nil, err
	}
	pair, err := w.master.DeriveKeyPair(path)
	if err != nil {
		return nil, nil, err
	}
	defer clear(pair.PrivateKey)
	ec := secp256k1.PrivKeyFromBytes(pair.PrivateKey[:32])
	pq := &pqc.KeyPair{Algorithm: pqc.AlgMLDSA44, PublicKey: bytes.Clone(pair.PublicKey[33:]), PrivateKey: bytes.Clone(pair.PrivateKey[32:])}
	return ec, pq, nil
}

func networkByte(net address.Network) byte {
	switch net {
	case address.Mainnet:
		return 1
	case address.Testnet:
		return 2
	case address.Regtest:
		return 3
	}
	return 0
}

func openWallet(plan Plan, seed []byte) (*Wallet, error) {
	if plan.Profile == DualRegtest {
		dual, err := hkdf.Key(sha256.New, seed, nil, "dogecoin-pq:dual-regtest-wallet:v1\x00", 32)
		if err != nil {
			return nil, err
		}
		defer clear(dual)
		seed = dual
	}
	m, err := hd.NewMaster(seed)
	if err != nil {
		return nil, err
	}
	return &Wallet{plan: plan, master: m}, nil
}

func envelope(key []byte) (cipher.AEAD, error) {
	if len(key) != keySize {
		return nil, ErrBackup
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// Generate creates a wallet, encrypted snapshot and independent random key.
// The caller must protect both artifacts and clear the key after use.
func Generate(plan Plan) (wallet *Wallet, snapshot, key []byte, err error) {
	if err := plan.validate(); err != nil {
		return nil, nil, nil, err
	}
	body := make([]byte, bodySize)
	defer clear(body)
	rand.Read(body[:32])
	body[32], body[33], body[34] = networkByte(plan.Network), byte(plan.Profile), byte(plan.Algorithm)
	binary.BigEndian.PutUint32(body[35:], plan.Account)
	for i, count := range plan.Counts {
		binary.BigEndian.PutUint32(body[39+i*4:], count)
	}
	key = make([]byte, keySize)
	rand.Read(key)
	aead, err := envelope(key)
	if err != nil {
		clear(key)
		return nil, nil, nil, err
	}
	wallet, err = openWallet(plan, body[:32])
	if err != nil {
		clear(key)
		return nil, nil, nil, err
	}
	snapshot = aead.Seal([]byte(header), nil, body, []byte(header))
	return wallet, snapshot, key, nil
}

// Restore authenticates the entire fixed-size snapshot before parsing it.
// expected must come from the caller's network selection.
func Restore(snapshot, key []byte, expected address.Network) (*Wallet, error) {
	body, err := openSnapshot(snapshot, key)
	if err != nil {
		return nil, err
	}
	defer clear(body)
	plan, err := decodePlan(body, expected)
	if err != nil {
		return nil, err
	}
	return openWallet(plan, body[:32])
}

// The caller owns the returned plaintext and must clear it.
func openSnapshot(snapshot, key []byte) ([]byte, error) {
	aead, err := envelope(key)
	if err != nil || len(snapshot) != len(header)+bodySize+aead.Overhead() || !bytes.HasPrefix(snapshot, []byte(header)) {
		return nil, ErrBackup
	}
	body, err := aead.Open(nil, nil, snapshot[len(header):], []byte(header))
	if err != nil {
		return nil, ErrBackup
	}
	return body, nil
}

func decodePlan(body []byte, expected address.Network) (Plan, error) {
	if len(body) != bodySize || networkByte(expected) == 0 || body[32] != networkByte(expected) {
		return Plan{}, ErrBackup
	}
	plan := Plan{Network: expected, Profile: Profile(body[33]), Algorithm: pqc.AlgorithmID(body[34]), Account: binary.BigEndian.Uint32(body[35:])}
	for i := range plan.Counts {
		plan.Counts[i] = binary.BigEndian.Uint32(body[39+i*4:])
	}
	if plan.validate() != nil {
		return Plan{}, ErrBackup
	}
	return plan, nil
}
