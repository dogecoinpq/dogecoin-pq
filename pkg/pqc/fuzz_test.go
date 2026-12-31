package pqc

import (
	"bytes"
	"errors"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

func FuzzVerify(f *testing.F) {
	msg := []byte("dogecoin-pq fuzz verification seed")
	ctx := []byte(DefaultContext)

	for _, alg := range Supported() {
		kp, err := GenerateKey(alg)
		if err != nil {
			f.Fatal(err)
		}
		sig, err := Sign(alg, kp.PrivateKey, msg, ctx)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(byte(alg), kp.PublicKey, msg, sig, ctx)
		// Truncated signature seed.
		f.Add(byte(alg), kp.PublicKey, msg, sig[:len(sig)-1], ctx)
		// Oversized context seed (256 bytes).
		f.Add(byte(alg), kp.PublicKey, msg, sig, bytes.Repeat([]byte{'x'}, 256))

		if alg == AlgHybridSecp256k1MLDSA44 {
			// High-S malleable ECDSA seed (s' = N - s).
			highS := bytes.Clone(sig)
			var s secp256k1.ModNScalar
			s.SetByteSlice(highS[32:64])
			s.Negate()
			sBytes := s.Bytes()
			copy(highS[32:64], sBytes[:])
			f.Add(byte(alg), kp.PublicKey, msg, highS, ctx)
		}
	}
	// Reserved / unknown algorithm IDs.
	f.Add(byte(AlgFNDSA512), []byte{0x01}, msg, []byte{0x02}, ctx)
	f.Add(byte(0x00), []byte{}, msg, []byte{}, []byte{})
	f.Add(byte(0xff), []byte{0x02}, msg, []byte{0x03}, []byte{})

	f.Fuzz(func(t *testing.T, algByte byte, pubKey, payload, sig, fuzzCtx []byte) {
		if len(pubKey) > 4096 || len(payload) > 4096 || len(sig) > 16384 || len(fuzzCtx) > 512 {
			return
		}
		alg := AlgorithmID(algByte)
		ok, err := Verify(alg, pubKey, payload, sig, fuzzCtx)

		if len(fuzzCtx) > 255 {
			if ok || !errors.Is(err, ErrContextTooLong) {
				t.Fatalf("len(ctx)=%d: got ok=%v err=%v, want ErrContextTooLong", len(fuzzCtx), ok, err)
			}
			return
		}

		spec, specErr := SpecOf(alg)
		if specErr != nil {
			if ok || !errors.Is(err, ErrUnsupportedAlgorithm) {
				t.Fatalf("unsupported alg=0x%02x: got ok=%v err=%v, want ErrUnsupportedAlgorithm", algByte, ok, err)
			}
			return
		}

		if !ok {
			return
		}
		if err != nil {
			t.Fatalf("Verify returned ok=true with non-nil err=%v", err)
		}
		if len(pubKey) != spec.PubKeyBytes || len(sig) != spec.SigBytes {
			t.Fatalf("Verify accepted wrong lengths pk=%d sig=%d for alg=0x%02x", len(pubKey), len(sig), algByte)
		}
		if alg == AlgHybridSecp256k1MLDSA44 {
			var r, s secp256k1.ModNScalar
			if r.SetByteSlice(sig[0:32]) || s.SetByteSlice(sig[32:64]) || r.IsZero() || s.IsZero() || s.IsOverHalfOrder() {
				t.Fatalf("Verify accepted non-canonical or high-S ECDSA component in Hybrid 0x11")
			}
		}
	})
}
