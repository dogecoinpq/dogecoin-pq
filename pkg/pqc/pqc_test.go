package pqc

import (
	"bytes"
	"testing"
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
		})
	}
}

func TestParseAlgorithm(t *testing.T) {
	cases := map[string]AlgorithmID{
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
