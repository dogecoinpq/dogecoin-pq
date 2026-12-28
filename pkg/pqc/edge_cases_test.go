package pqc

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
)

func TestContextBoundariesAndDefaultContextParity(t *testing.T) {
	msg := []byte("dogecoin-pq context boundary test")
	kp, err := GenerateKey(AlgHybridSecp256k1MLDSA44)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	// Empty/nil context must behave identically to explicit DefaultContext.
	sigDefault, err := Sign(AlgHybridSecp256k1MLDSA44, kp.PrivateKey, msg, nil)
	if err != nil {
		t.Fatalf("Sign(nil ctx): %v", err)
	}
	ok, err := Verify(AlgHybridSecp256k1MLDSA44, kp.PublicKey, msg, sigDefault, []byte(DefaultContext))
	if err != nil || !ok {
		t.Fatalf("Verify(DefaultContext) = (%v, %v), want (true, nil)", ok, err)
	}
	sigExplicit, err := Sign(AlgHybridSecp256k1MLDSA44, kp.PrivateKey, msg, []byte(DefaultContext))
	if err != nil {
		t.Fatalf("Sign(DefaultContext): %v", err)
	}
	if !bytes.Equal(sigDefault, sigExplicit) {
		t.Fatal("nil context and explicit DefaultContext produced different signatures")
	}

	// Max FIPS 204/205 & Hybrid context length = 255 bytes succeeds; 256 bytes fails.
	ctx255 := bytes.Repeat([]byte{'A'}, 255)
	sig255, err := Sign(AlgHybridSecp256k1MLDSA44, kp.PrivateKey, msg, ctx255)
	if err != nil {
		t.Fatalf("Sign(255B ctx): %v", err)
	}
	if ok, err := Verify(AlgHybridSecp256k1MLDSA44, kp.PublicKey, msg, sig255, ctx255); err != nil || !ok {
		t.Fatalf("Verify(255B ctx) = (%v, %v), want (true, nil)", ok, err)
	}

	ctx256 := bytes.Repeat([]byte{'A'}, 256)
	if _, err := Sign(AlgHybridSecp256k1MLDSA44, kp.PrivateKey, msg, ctx256); !errors.Is(err, ErrContextTooLong) {
		t.Fatalf("Sign(256B ctx) err = %v, want ErrContextTooLong", err)
	}
	if ok, err := Verify(AlgHybridSecp256k1MLDSA44, kp.PublicKey, msg, sig255, ctx256); ok || !errors.Is(err, ErrContextTooLong) {
		t.Fatalf("Verify(256B ctx) = (%v, %v), want (false, ErrContextTooLong)", ok, err)
	}
}

func TestUnsupportedAndReservedAlgorithmsRejected(t *testing.T) {
	msg := []byte("reserved algorithm rejection")
	for _, alg := range []AlgorithmID{0x00, AlgFNDSA512, 0x05, 0x10, 0xFF} {
		if _, err := SpecOf(alg); !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Fatalf("SpecOf(0x%02x) err = %v, want ErrUnsupportedAlgorithm", byte(alg), err)
		}
		if _, err := GenerateKey(alg); !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Fatalf("GenerateKey(0x%02x) err = %v, want ErrUnsupportedAlgorithm", byte(alg), err)
		}
		if _, err := Sign(alg, make([]byte, 64), msg, nil); !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Fatalf("Sign(0x%02x) err = %v, want ErrUnsupportedAlgorithm", byte(alg), err)
		}
		if ok, err := Verify(alg, make([]byte, 64), msg, make([]byte, 64), nil); ok || !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Fatalf("Verify(0x%02x) = (%v, %v), want (false, ErrUnsupportedAlgorithm)", byte(alg), ok, err)
		}
	}
}

func TestHybridScalarOverflowZeroAndInvalidCurvePoint(t *testing.T) {
	msg := []byte("hybrid scalar boundary test")
	ctx := []byte("dogecoin-pq:tx:v3:regtest")
	kp, err := GenerateKey(AlgHybridSecp256k1MLDSA44)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	sig, err := Sign(AlgHybridSecp256k1MLDSA44, kp.PrivateKey, msg, ctx)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	// secp256k1 group order N
	orderN, _ := hex.DecodeString("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
	zero32 := make([]byte, 32)

	// Zero / overflow R and S scalars MUST fail verification cleanly.
	muts := []struct {
		name   string
		offset int
		val    []byte
	}{
		{"zero_r", 0, zero32},
		{"zero_s", 32, zero32},
		{"overflow_r_eq_N", 0, orderN},
		{"overflow_s_eq_N", 32, orderN},
	}
	for _, m := range muts {
		bad := bytes.Clone(sig)
		copy(bad[m.offset:m.offset+32], m.val)
		if ok, err := Verify(AlgHybridSecp256k1MLDSA44, kp.PublicKey, msg, bad, ctx); err != nil || ok {
			t.Fatalf("%s: Verify = (%v, %v), want (false, nil)", m.name, ok, err)
		}
	}

	// Private key with secp256k1 scalar == N MUST fail Sign with ErrInvalidKeySize.
	badPriv := bytes.Clone(kp.PrivateKey)
	copy(badPriv[:32], orderN)
	if _, err := Sign(AlgHybridSecp256k1MLDSA44, badPriv, msg, ctx); !errors.Is(err, ErrInvalidKeySize) {
		t.Fatalf("Sign(scalar == N) err = %v, want ErrInvalidKeySize", err)
	}

	// Compressed pubkey with x >= field prime p (0x02 || 0xff*32) MUST fail Verify with ErrInvalidKeySize.
	badPub := bytes.Clone(kp.PublicKey)
	badPub[0] = 0x02
	for i := 1; i < secp256k1PubKeySize; i++ {
		badPub[i] = 0xff
	}
	if ok, err := Verify(AlgHybridSecp256k1MLDSA44, badPub, msg, sig, ctx); ok || !errors.Is(err, ErrInvalidKeySize) {
		t.Fatalf("Verify(x >= p) = (%v, %v), want (false, ErrInvalidKeySize)", ok, err)
	}
}

func TestKeyLengthRejectionAndDeterministicSigningAllAlgorithms(t *testing.T) {
	msg := []byte("deterministic pqc signing check")
	ctx := []byte("dogecoin-pq:v1")

	for _, alg := range Supported() {
		spec, err := SpecOf(alg)
		if err != nil {
			t.Fatal(err)
		}
		t.Run(spec.Name, func(t *testing.T) {
			kp, err := GenerateKey(alg)
			if err != nil {
				t.Fatalf("GenerateKey: %v", err)
			}
			sig1, err := Sign(alg, kp.PrivateKey, msg, ctx)
			if err != nil {
				t.Fatalf("Sign 1: %v", err)
			}
			sig2, err := Sign(alg, kp.PrivateKey, msg, ctx)
			if err != nil {
				t.Fatalf("Sign 2: %v", err)
			}
			if !bytes.Equal(sig1, sig2) {
				t.Fatalf("%s Sign is not deterministic across repeated calls", spec.Name)
			}

			// Wrong private key lengths
			if _, err := Sign(alg, kp.PrivateKey[:len(kp.PrivateKey)-1], msg, ctx); !errors.Is(err, ErrInvalidKeySize) {
				t.Fatalf("short privkey err = %v, want ErrInvalidKeySize", err)
			}
			if _, err := Sign(alg, append(bytes.Clone(kp.PrivateKey), 0x00), msg, ctx); !errors.Is(err, ErrInvalidKeySize) {
				t.Fatalf("long privkey err = %v, want ErrInvalidKeySize", err)
			}

			// Wrong public key lengths
			if ok, err := Verify(alg, kp.PublicKey[:len(kp.PublicKey)-1], msg, sig1, ctx); ok || !errors.Is(err, ErrInvalidKeySize) {
				t.Fatalf("short pubkey = (%v, %v), want (false, ErrInvalidKeySize)", ok, err)
			}
			if ok, err := Verify(alg, append(bytes.Clone(kp.PublicKey), 0x00), msg, sig1, ctx); ok || !errors.Is(err, ErrInvalidKeySize) {
				t.Fatalf("long pubkey = (%v, %v), want (false, ErrInvalidKeySize)", ok, err)
			}
		})
	}
}
