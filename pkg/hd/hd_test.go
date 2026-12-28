package hd

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

func TestDeterministicRecoveryAndIsolation(t *testing.T) {
	seed, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")

	m1, err := NewMaster(seed)
	if err != nil {
		t.Fatalf("NewMaster 1: %v", err)
	}
	defer m1.Zeroize()

	m2, err := NewMaster(seed)
	if err != nil {
		t.Fatalf("NewMaster 2: %v", err)
	}
	defer m2.Zeroize()

	msg := []byte("dogecoin-pq DIP-PQ-0005 deterministic backup recovery test")
	ctx := []byte(pqc.DefaultContext)

	for _, alg := range pqc.Supported() {
		spec, _ := pqc.SpecOf(alg)
		t.Run(spec.Name, func(t *testing.T) {
			p := Path{
				Network:   address.Mainnet,
				Algorithm: alg,
				Account:   0,
				Change:    ChangeExternal,
				Index:     0,
			}
			addr1, kp1, err := m1.DeriveP2PQHAddress(p)
			if err != nil {
				t.Fatalf("DeriveP2PQHAddress 1: %v", err)
			}
			addr2, kp2, err := m2.DeriveP2PQHAddress(p)
			if err != nil {
				t.Fatalf("DeriveP2PQHAddress 2: %v", err)
			}
			defer clear(kp1.PrivateKey)
			defer clear(kp2.PrivateKey)
			if addr1 != addr2 || !bytes.Equal(kp1.PublicKey, kp2.PublicKey) || !bytes.Equal(kp1.PrivateKey, kp2.PrivateKey) {
				t.Fatal("deterministic recovery produced different keypair/address from identical seed")
			}

			sig, err := pqc.Sign(alg, kp1.PrivateKey, msg, ctx)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			ok, err := pqc.Verify(alg, kp2.PublicKey, msg, sig, ctx)
			if err != nil || !ok {
				t.Fatalf("Verify recovered keypair = (%v, %v), want (true, nil)", ok, err)
			}
		})
	}

	// Isolation 1: Hybrid 0x11 ML-DSA-44 half MUST NOT equal standalone ML-DSA-44 (0x01) at same path
	kpML44, err := m1.DeriveKeyPair(Path{Network: address.Mainnet, Algorithm: pqc.AlgMLDSA44, Account: 0, Change: 0, Index: 0})
	if err != nil {
		t.Fatal(err)
	}
	kpHyb, err := m1.DeriveKeyPair(Path{Network: address.Mainnet, Algorithm: pqc.AlgHybridSecp256k1MLDSA44, Account: 0, Change: 0, Index: 0})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(kpML44.PublicKey, kpHyb.PublicKey[33:]) {
		t.Fatal("Hybrid 0x11 and ML-DSA-44 0x01 reused the same ML-DSA-44 public key")
	}

	// Isolation 2: Network separation (mainnet vs testnet vs regtest)
	kpTest, err := m1.DeriveKeyPair(Path{Network: address.Testnet, Algorithm: pqc.AlgMLDSA44, Account: 0, Change: 0, Index: 0})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(kpML44.PublicKey, kpTest.PublicKey) {
		t.Fatal("mainnet and testnet derived identical public keys")
	}

	// Isolation 3: Change role separation (external 0 vs internal 1 vs emergency 2)
	kpChg1, err := m1.DeriveKeyPair(Path{Network: address.Mainnet, Algorithm: pqc.AlgMLDSA44, Account: 0, Change: ChangeInternal, Index: 0})
	if err != nil {
		t.Fatal(err)
	}
	kpChg2, err := m1.DeriveKeyPair(Path{Network: address.Mainnet, Algorithm: pqc.AlgMLDSA44, Account: 0, Change: ChangeEmergency, Index: 0})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(kpML44.PublicKey, kpChg1.PublicKey) || bytes.Equal(kpML44.PublicKey, kpChg2.PublicKey) || bytes.Equal(kpChg1.PublicKey, kpChg2.PublicKey) {
		t.Fatal("distinct change roles derived identical public keys")
	}
}

func TestValidationAndZeroize(t *testing.T) {
	if _, err := NewMaster(make([]byte, 31)); !errors.Is(err, ErrInvalidSeedLength) {
		t.Fatalf("31-byte seed err = %v, want ErrInvalidSeedLength", err)
	}
	if _, err := NewMaster(make([]byte, 129)); !errors.Is(err, ErrInvalidSeedLength) {
		t.Fatalf("129-byte seed err = %v, want ErrInvalidSeedLength", err)
	}

	m, err := NewMaster(make([]byte, 64))
	if err != nil {
		t.Fatalf("64-byte BIP-39 seed: %v", err)
	}
	for _, bad := range []Path{
		{Network: "bc", Algorithm: pqc.AlgMLDSA44},
		{Network: address.Mainnet, Algorithm: pqc.AlgorithmID(0x99)},
		{Network: address.Mainnet, Algorithm: pqc.AlgMLDSA44, Change: 3},
	} {
		if _, err := m.DeriveKeyPair(bad); !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("bad path %+v err = %v, want ErrInvalidPath", bad, err)
		}
	}

	// Zeroize must clear PRK completely
	m.Zeroize()
	var zero [32]byte
	if m.prk != zero {
		t.Fatal("Zeroize did not clear Master PRK")
	}
}

func TestHDPQCrossLanguageVectors(t *testing.T) {
	path := filepath.Join("..", "..", "vectors", "hd_pq_v1.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var vf struct {
		Schema           string `json:"schema"`
		MasterSalt       string `json:"master_salt"`
		DeriveDomain     string `json:"derive_domain"`
		PublicTestSeed   string `json:"public_test_seed_hex"`
		PRKDigestSHA256  string `json:"prk_sha256_hex"`
		DerivedAddresses []struct {
			Name            string `json:"name"`
			Network         string `json:"network"`
			AlgID           byte   `json:"alg_id"`
			Account         uint32 `json:"account"`
			Change          uint32 `json:"change"`
			Index           uint32 `json:"index"`
			PubKeyHashHex   string `json:"pubkey_hash_hex"`
			P2PQHAddress    string `json:"p2pqh_address"`
			ECDSAPubKeyHex  string `json:"ecdsa_pubkey_hex,omitempty"`
			SLHDSAPubKeyHex string `json:"slhdsa_pubkey_hex,omitempty"`
		} `json:"derived_addresses"`
	}
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("unmarshal vectors: %v", err)
	}
	if vf.MasterSalt != MasterSalt || vf.DeriveDomain != DeriveDomain {
		t.Fatalf("domain mismatch: salt=%q derive=%q", vf.MasterSalt, vf.DeriveDomain)
	}
	seed, err := hex.DecodeString(vf.PublicTestSeed)
	if err != nil {
		t.Fatalf("decode test seed: %v", err)
	}
	m, err := NewMaster(seed)
	if err != nil {
		t.Fatalf("NewMaster: %v", err)
	}
	defer m.Zeroize()

	prkDigest := sha256.Sum256(m.prk[:])
	if hex.EncodeToString(prkDigest[:]) != vf.PRKDigestSHA256 {
		t.Fatalf("prk sha256 = %x, want %s", prkDigest, vf.PRKDigestSHA256)
	}

	for _, tc := range vf.DerivedAddresses {
		t.Run(tc.Name, func(t *testing.T) {
			addr, kp, err := m.DeriveP2PQHAddress(Path{
				Network:   address.Network(tc.Network),
				Algorithm: pqc.AlgorithmID(tc.AlgID),
				Account:   tc.Account,
				Change:    tc.Change,
				Index:     tc.Index,
			})
			if err != nil {
				t.Fatalf("DeriveP2PQHAddress: %v", err)
			}
			defer Zeroize(kp.PrivateKey)

			if addr != tc.P2PQHAddress {
				t.Fatalf("address = %q, want %q", addr, tc.P2PQHAddress)
			}
			pkHash, err := address.PubKeyHash(kp.Algorithm, kp.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(pkHash[:]) != tc.PubKeyHashHex {
				t.Fatalf("pubkey_hash = %x, want %s", pkHash, tc.PubKeyHashHex)
			}
			if tc.ECDSAPubKeyHex != "" && hex.EncodeToString(kp.PublicKey[:33]) != tc.ECDSAPubKeyHex {
				t.Fatalf("ecdsa_pubkey = %x, want %s", kp.PublicKey[:33], tc.ECDSAPubKeyHex)
			}
			if tc.SLHDSAPubKeyHex != "" && hex.EncodeToString(kp.PublicKey) != tc.SLHDSAPubKeyHex {
				t.Fatalf("slhdsa_pubkey = %x, want %s", kp.PublicKey, tc.SLHDSAPubKeyHex)
			}
		})
	}
}

func TestMasterRetirement(t *testing.T) {
	m, err := NewMaster(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	alias := *m
	m.Zeroize()
	m.Zeroize()
	p := Path{Network: address.Regtest, Algorithm: pqc.AlgMLDSA44}
	for _, inactive := range []*Master{nil, {}, m, &alias} {
		inactive.Zeroize()
		if key, err := inactive.DeriveKeyPair(p); key != nil || !errors.Is(err, ErrInactiveMaster) {
			t.Fatal("inactive master returned a key or wrong error")
		}
		if addr, key, err := inactive.DeriveP2PQHAddress(p); addr != "" || key != nil || !errors.Is(err, ErrInactiveMaster) {
			t.Fatal("inactive master returned an address or wrong error")
		}
	}
}

func TestConcurrentRetirement(t *testing.T) {
	m, err := NewMaster(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	p := Path{Network: address.Regtest, Algorithm: pqc.AlgMLDSA44}
	done := make(chan error, 1)
	go func() {
		kp, err := m.DeriveKeyPair(p)
		if kp != nil {
			clear(kp.PrivateKey)
		}
		done <- err
	}()
	m.Zeroize()
	if err := <-done; err != nil && !errors.Is(err, ErrInactiveMaster) {
		t.Fatal(err)
	}
	if kp, err := m.DeriveKeyPair(p); kp != nil || !errors.Is(err, ErrInactiveMaster) {
		t.Fatal("retired master still active")
	}
}
