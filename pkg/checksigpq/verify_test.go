package checksigpq

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
)

func TestUpstreamBareSpends(t *testing.T) {
	for _, tc := range []struct {
		file string
		id   byte
	}{{"ml44", 3}, {"ml87", 5}, {"slh128s", 2}} {
		t.Run(tc.file, func(t *testing.T) {
			data, err := os.ReadFile("testdata/" + tc.file + ".json")
			if err != nil {
				t.Fatal(err)
			}
			var obj map[string]string
			if err := json.Unmarshal(data, &obj); err != nil {
				t.Fatal(err)
			}
			field := func(name string) []byte {
				b, err := hex.DecodeString(obj[name])
				if err != nil || len(b) == 0 {
					t.Fatalf("invalid field %s", name)
				}
				return b
			}
			c, d, k, s := field("commitment"), field("digest"), field("public_key"), field("signature")
			if c[0] != tc.id || len(d) != 32 {
				t.Fatal("wrong fixture profile")
			}
			check := func(want error, c, d, k, s []byte) {
				t.Helper()
				if got := Verify(c, [32]byte(d), k, s); !errors.Is(got, want) {
					t.Fatalf("got %v, want %v", got, want)
				}
			}
			flip := func(b []byte) []byte { b = bytes.Clone(b); b[len(b)-1] ^= 1; return b }
			check(nil, c, d, k, s)
			check(ErrKey, flip(c), d, k, s)
			check(ErrKey, c, d, flip(k), s)
			otherKey := flip(k)
			otherHash := sha256.Sum256(otherKey)
			check(ErrSignature, append([]byte{tc.id}, otherHash[:]...), d, otherKey, s)
			check(ErrSignature, c, flip(d), k, s)
			check(ErrSignature, c, d, k, flip(s))
			check(ErrSignature, c, d, k, s[:len(s)-1])
			check(ErrSignature, c, d, k, append(bytes.Clone(s), 1))
			check(ErrKey, c, d, k[:len(k)-1], s)
			check(ErrKey, c, d, append(bytes.Clone(k), 0), s)
			for _, other := range []byte{2, 3, 5} {
				if other != tc.id {
					check(ErrKey, append([]byte{other}, c[1:]...), d, k, s)
				}
			}
			for _, id := range []byte{0, 1, 4, 6, 0x11, 0x80, 0xff} {
				check(ErrAlgorithm, append([]byte{id}, c[1:]...), d, k, s)
			}
			for _, wrong := range [][]byte{nil, c[:32], append([]byte{0}, c...), append([]byte("DPQ1"), c[1:]...), []byte("dq1" + obj["commitment"])} {
				check(ErrCommitment, wrong, d, k, s)
			}
		})
	}
}

// These deterministic local test keys exist only to test context separation.
// Positive interoperability is checked against other implementations above.
func TestLocalContextIsDistinct(t *testing.T) {
	digest := sha256.Sum256([]byte("context test"))
	ctx := []byte("dogecoin-pq:v1")
	check := func(id byte, key, sig []byte, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(key)
		if err := Verify(append([]byte{id}, sum[:]...), digest, key, sig); !errors.Is(err, ErrSignature) {
			t.Fatalf("algorithm %x: got %v, want wrong context rejected", id, err)
		}
	}
	p44, s44 := mldsa44.NewKeyFromSeed(&[mldsa44.SeedSize]byte{})
	sig44 := make([]byte, mldsa44.SignatureSize)
	check(3, p44.Bytes(), sig44, mldsa44.SignTo(s44, digest[:], ctx, false, sig44))
	p87, s87 := mldsa87.NewKeyFromSeed(&[mldsa87.SeedSize]byte{})
	sig87 := make([]byte, mldsa87.SignatureSize)
	check(5, p87.Bytes(), sig87, mldsa87.SignTo(s87, digest[:], ctx, false, sig87))
	pk, sk, err := slhdsa.GenerateKey(bytes.NewReader(make([]byte, 48)), slhdsa.SHA2_128s)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := pk.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := slhdsa.SignDeterministic(&sk, slhdsa.NewMessage(digest[:]), ctx)
	check(2, pub, sig, err)
}
