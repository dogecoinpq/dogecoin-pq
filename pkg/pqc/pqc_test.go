package pqc

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

func TestRoundTripAllAlgorithms(t *testing.T) {
	msg := []byte("dogecoin-pq transaction sighash test vector")
	ctx := []byte("dogecoin-pq:v1:mainnet")

	for _, alg := range Supported() {
		spec, err := SpecOf(alg)
		if err != nil {
			t.Fatalf("SpecOf(0x%02x): %v", byte(alg), err)
		}
		t.Run(spec.Name, func(t *testing.T) {
			kp, err := GenerateKey(alg)
			if err != nil {
				t.Fatalf("GenerateKey: %v", err)
			}
			if len(kp.PublicKey) != spec.PubKeyBytes {
				t.Fatalf("pubkey len = %d, want %d", len(kp.PublicKey), spec.PubKeyBytes)
			}
			if len(kp.PrivateKey) != spec.PrivKeyBytes {
				t.Fatalf("privkey len = %d, want %d", len(kp.PrivateKey), spec.PrivKeyBytes)
			}
			sig, err := Sign(alg, kp.PrivateKey, msg, ctx)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if len(sig) != spec.SigBytes {
				t.Fatalf("sig len = %d, want %d", len(sig), spec.SigBytes)
			}
			ok, err := Verify(alg, kp.PublicKey, msg, sig, ctx)
			if err != nil || !ok {
				t.Fatalf("Verify valid sig = (%v, %v), want (true, nil)", ok, err)
			}

			// Domain separation: wrong context must fail
			ok, err = Verify(alg, kp.PublicKey, msg, sig, []byte("dogecoin-pq:v1:testnet"))
			if err != nil || ok {
				t.Fatalf("Verify wrong context = (%v, %v), want (false, nil)", ok, err)
			}

			// Tampered message must fail
			badMsg := append([]byte(nil), msg...)
			badMsg[0] ^= 0xff
			ok, err = Verify(alg, kp.PublicKey, badMsg, sig, ctx)
			if err != nil || ok {
				t.Fatalf("Verify tampered msg = (%v, %v), want (false, nil)", ok, err)
			}

			// Tampered signature must fail
			badSig := bytes.Clone(sig)
			badSig[len(badSig)/2] ^= 0x01
			ok, err = Verify(alg, kp.PublicKey, msg, badSig, ctx)
			if err != nil || ok {
				t.Fatalf("Verify tampered sig = (%v, %v), want (false, nil)", ok, err)
			}

			// Truncated signature must fail cleanly
			ok, err = Verify(alg, kp.PublicKey, msg, sig[:len(sig)-1], ctx)
			if err != nil || ok {
				t.Fatalf("Verify truncated sig = (%v, %v), want (false, nil)", ok, err)
			}
		})
	}
}

func TestHybridSingleComponentTamperAndHighS(t *testing.T) {
	msg := []byte("dogecoin-pq hybrid composite signature test")
	ctx := []byte("dogecoin-pq:tx:v3:mainnet")

	kp, err := GenerateKey(AlgHybridSecp256k1MLDSA44)
	if err != nil {
		t.Fatalf("GenerateKey hybrid: %v", err)
	}
	sig, err := Sign(AlgHybridSecp256k1MLDSA44, kp.PrivateKey, msg, ctx)
	if err != nil {
		t.Fatalf("Sign hybrid: %v", err)
	}

	// 1. Tamper ONLY secp256k1 R component (ML-DSA-44 remains valid) -> must fail
	tamperEC := bytes.Clone(sig)
	tamperEC[10] ^= 0x01
	if ok, err := Verify(AlgHybridSecp256k1MLDSA44, kp.PublicKey, msg, tamperEC, ctx); err != nil || ok {
		t.Fatalf("Verify tampered ECDSA component = (%v, %v), want (false, nil)", ok, err)
	}

	// 2. Tamper ONLY ML-DSA-44 component (secp256k1 remains valid) -> must fail
	tamperPQ := bytes.Clone(sig)
	tamperPQ[secp256k1SigSize+100] ^= 0x01
	if ok, err := Verify(AlgHybridSecp256k1MLDSA44, kp.PublicKey, msg, tamperPQ, ctx); err != nil || ok {
		t.Fatalf("Verify tampered ML-DSA component = (%v, %v), want (false, nil)", ok, err)
	}

	// 3. Malleate valid low-S into high-S (N - s) -> must be rejected
	highSSig := bytes.Clone(sig)
	var s secp256k1.ModNScalar
	if overflow := s.SetByteSlice(highSSig[32:64]); overflow {
		t.Fatal("unexpected scalar overflow")
	}
	s.Negate()
	if !s.IsOverHalfOrder() {
		t.Fatal("expected negated low-S to be over half order")
	}
	negBytes := s.Bytes()
	copy(highSSig[32:64], negBytes[:])
	if ok, err := Verify(AlgHybridSecp256k1MLDSA44, kp.PublicKey, msg, highSSig, ctx); err != nil || ok {
		t.Fatalf("Verify high-S ECDSA signature = (%v, %v), want (false, nil)", ok, err)
	}

	// 4. Reject zero secp256k1 private scalar
	zeroPriv := bytes.Clone(kp.PrivateKey)
	for i := 0; i < secp256k1PrivKeySize; i++ {
		zeroPriv[i] = 0
	}
	if _, err := Sign(AlgHybridSecp256k1MLDSA44, zeroPriv, msg, ctx); !errors.Is(err, ErrInvalidKeySize) {
		t.Fatalf("Sign zero scalar err = %v, want ErrInvalidKeySize", err)
	}

	// 5. Reject non-compressed secp256k1 pubkey prefix (0x04)
	badPub := bytes.Clone(kp.PublicKey)
	badPub[0] = 0x04
	if _, err := Verify(AlgHybridSecp256k1MLDSA44, badPub, msg, sig, ctx); !errors.Is(err, ErrInvalidKeySize) {
		t.Fatalf("Verify bad pubkey prefix err = %v, want ErrInvalidKeySize", err)
	}
}

func TestParseAlgorithm(t *testing.T) {
	cases := map[string]AlgorithmID{
		"hybrid-mldsa44":    AlgHybridSecp256k1MLDSA44,
		"HYBRID":            AlgHybridSecp256k1MLDSA44,
		"secp256k1+mldsa44": AlgHybridSecp256k1MLDSA44,
		"mldsa44":           AlgMLDSA44,
		"ML-DSA-44":         AlgMLDSA44,
		"mldsa65":           AlgMLDSA65,
		"slhdsa128s":        AlgSLHDSASHA2128s,
		"SLH-DSA-SHA2-128s": AlgSLHDSASHA2128s,
	}
	for in, want := range cases {
		got, err := ParseAlgorithm(in)
		if err != nil || got != want {
			t.Fatalf("ParseAlgorithm(%q) = (0x%02x, %v), want 0x%02x", in, byte(got), err, byte(want))
		}
	}
	if _, err := ParseAlgorithm("ecdsa"); err == nil {
		t.Fatal("expected error for unsupported algorithm")
	}
}

func TestHybridECDSADigestFramingVector(t *testing.T) {
	ctx := []byte("dogecoin-pq:tx:v3:mainnet")
	msg := []byte("hybrid framing deterministic vector")
	// Independent SHA256("dogecoin-pq:hybrid-ecdsa:v1" || 0x00 || len(ctx) || ctx || msg)
	const wantDigestHex = "fd99bc0a8af2dd2f9cf419a63d7637354dceb782e118be6908982ad18abba1b8"

	gotDigest := hybridECDSADigest(ctx, msg)
	if hex.EncodeToString(gotDigest[:]) != wantDigestHex {
		t.Fatalf("hybridECDSADigest = %x, want %s", gotDigest, wantDigestHex)
	}

	// Deterministic hybrid keypair (secp256k1 scalar=1, ML-DSA-44 zero seed)
	var ecPriv [32]byte
	ecPriv[31] = 1
	ecSK := secp256k1.PrivKeyFromBytes(ecPriv[:])
	pqPK, pqSK := mldsa44.NewKeyFromSeed(&[mldsa44.SeedSize]byte{})
	pqPub, err := pqPK.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary pk: %v", err)
	}
	pqPriv, err := pqSK.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary sk: %v", err)
	}
	pub := append(ecSK.PubKey().SerializeCompressed(), pqPub...)
	priv := append(ecPriv[:], pqPriv...)

	sig, err := Sign(AlgHybridSecp256k1MLDSA44, priv, msg, ctx)
	if err != nil {
		t.Fatalf("Sign hybrid deterministic: %v", err)
	}
	// Independently verify the compact 64B ECDSA half directly against wantDigestHex
	var r, s secp256k1.ModNScalar
	if r.SetByteSlice(sig[:32]) || s.SetByteSlice(sig[32:64]) || s.IsOverHalfOrder() {
		t.Fatal("invalid or high-S compact ECDSA half")
	}
	wantDigest, _ := hex.DecodeString(wantDigestHex)
	if !ecdsa.NewSignature(&r, &s).Verify(wantDigest, ecSK.PubKey()) {
		t.Fatal("compact ECDSA half failed independent verification against DIP-PQ-0001 §6 digest")
	}
	if ok, err := Verify(AlgHybridSecp256k1MLDSA44, pub, msg, sig, ctx); err != nil || !ok {
		t.Fatalf("Verify hybrid deterministic = (%v, %v), want (true, nil)", ok, err)
	}
}

func TestPublicHybridVector(t *testing.T) {
	raw, err := os.ReadFile("../../vectors/hybrid_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Algorithm AlgorithmID `json:"alg_id"`
		Context   string      `json:"context"`
		Message   string      `json:"message_hex"`
		PublicKey string      `json:"pubkey_hex"`
		Signature string      `json:"signature_hex"`
		Digest    string      `json:"ecdsa_digest_hex"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	decode := func(s string) []byte {
		t.Helper()
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if v.Algorithm != AlgHybridSecp256k1MLDSA44 || v.Context != "dogecoin-pq:tx:v3:regtest" {
		t.Fatal("wrong hybrid profile")
	}
	msg, ctx := decode(v.Message), []byte(v.Context)
	sum := hybridECDSADigest(ctx, msg)
	if !bytes.Equal(sum[:], decode(v.Digest)) {
		t.Fatal("unexpected hybrid digest")
	}
	if ok, err := Verify(v.Algorithm, decode(v.PublicKey), msg, decode(v.Signature), ctx); err != nil || !ok {
		t.Fatalf("hybrid fixture failed: %v", err)
	}
}
