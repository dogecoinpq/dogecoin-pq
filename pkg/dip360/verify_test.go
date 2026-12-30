package dip360

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
)

// Domain-separated synthetic messages exercise the witness layer only.
// They do not claim to be upstream transaction digest vectors.
func fixture(t *testing.T, v Version, id, kind byte, ctx []byte) Input {
	t.Helper()
	digest := sha256.Sum256(append([]byte("dogecoin-pq:regtest:dip360-fixture:v1\x00"), byte(v), id, kind))
	var pk, sig []byte
	var err error
	switch id {
	case 1:
		pub, priv, e := mldsa44.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		pk = pub.Bytes()
		sig = make([]byte, mldsa44.SignatureSize)
		err = mldsa44.SignTo(priv, digest[:], ctx, false, sig)
	case 2:
		pub, priv, e := mldsa87.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		pk = pub.Bytes()
		sig = make([]byte, mldsa87.SignatureSize)
		err = mldsa87.SignTo(priv, digest[:], ctx, false, sig)
	case 3:
		pub, priv, e := slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_128s)
		if e != nil {
			t.Fatal(e)
		}
		pk, e = pub.MarshalBinary()
		if e != nil {
			t.Fatal(e)
		}
		sig, err = slhdsa.SignDeterministic(&priv, slhdsa.NewMessage(digest[:]), ctx)
	default:
		t.Fatal("bad fixture")
	}
	if err != nil {
		t.Fatal(err)
	}
	external := sha256.Sum256(append([]byte{id}, pk...))
	return Input{ScriptPubKey: append([]byte{0x50 + byte(v), 32}, external[:]...), Witness: [][]byte{append(sig, kind), pk, {id}}, InputCount: 1, OutputCount: 1, HashType: kind, Digest: digest}
}

func check(t *testing.T, v Version, set []Input, budget, want uint64, wantErr error) {
	t.Helper()
	used, err := VerifyBatch(v, set, budget)
	if used != want || !errors.Is(err, wantErr) {
		t.Fatalf("got %d, %v, want %d, %v", used, err, want, wantErr)
	}
}

func TestDraftWitness(t *testing.T) {
	set := []Input{fixture(t, OriginalV2, 1, 1, nil), fixture(t, OriginalV2, 2, 2, nil), fixture(t, OriginalV2, 3, 3, nil)}
	check(t, OriginalV2, set, 28, 28, nil)
	check(t, OriginalV2, set, 27, 0, ErrBudget)
	check(t, ProposedV3, set, 28, 0, ErrEnvelope)
	check(t, OriginalV2, nil, 28, 0, ErrStack)
	for i := range set {
		in := set[i]
		in.Digest[0] ^= 1
		check(t, OriginalV2, []Input{in}, 28, 0, ErrSignature)
		in = set[i]
		in.Witness[0][0] ^= 1
		check(t, OriginalV2, set, 28, 0, ErrSignature)
		check(t, OriginalV2, set, 27, 0, ErrBudget)
		in.Witness[0][0] ^= 1
		in.Witness[1][0] ^= 1
		check(t, OriginalV2, set, 28, 0, ErrCommitment)
		in.Witness[1][0] ^= 1
	}
	for _, kind := range []byte{1, 2, 3, 0x81, 0x82, 0x83} {
		in := fixture(t, ProposedV3, 1, kind, nil)
		check(t, ProposedV3, []Input{in}, 3, 3, nil)
		check(t, OriginalV2, []Input{in}, 3, 0, ErrEnvelope)
	}
	check(t, OriginalV2, []Input{fixture(t, OriginalV2, 1, 1, []byte("dogecoin-checksigpq-v1"))}, 3, 0, ErrSignature)
}

func TestMalformedWitness(t *testing.T) {
	good := fixture(t, OriginalV2, 1, 3, nil)
	bad := func(want error, mutate func(*Input)) {
		t.Helper()
		in := good
		in.ScriptPubKey = append([]byte(nil), good.ScriptPubKey...)
		in.Witness = nil
		for _, w := range good.Witness {
			in.Witness = append(in.Witness, append([]byte(nil), w...))
		}
		mutate(&in)
		check(t, OriginalV2, []Input{in}, 100, 0, want)
	}
	for _, id := range []byte{0, 4, 5, 0x11, 255} {
		bad(ErrAlgorithm, func(in *Input) { in.Witness[2][0] = id })
	}
	for _, kind := range []byte{0, 4, 0x41, 0x80, 0x84, 0xff} {
		bad(ErrHashType, func(in *Input) { in.HashType = kind; w := in.Witness[0]; w[len(w)-1] = kind })
	}
	for i := 0; i < 3; i++ {
		bad(ErrStack, func(in *Input) { in.Witness[i] = in.Witness[i][1:] })
		bad(ErrStack, func(in *Input) { in.Witness[i] = append(in.Witness[i], 0) })
	}
	bad(ErrHashType, func(in *Input) { in.HashType = 1 })
	bad(ErrHashType, func(in *Input) { in.Index = 1; in.InputCount = 2 })
	bad(ErrHashType, func(in *Input) { in.InputCount = 0 })
	bad(ErrStack, func(in *Input) { in.Witness = in.Witness[:2] })
	bad(ErrStack, func(in *Input) { in.Witness = append(in.Witness, nil) })
	bad(ErrEnvelope, func(in *Input) { in.ScriptSig = []byte{0} })
	bad(ErrEnvelope, func(in *Input) { in.ScriptPubKey = in.ScriptPubKey[:33] })
	bad(ErrEnvelope, func(in *Input) { in.ScriptPubKey[1] = 31 })
	bad(ErrCommitment, func(in *Input) { in.ScriptPubKey[2] ^= 1 })
	check(t, Version(4), []Input{good}, 3, 0, ErrEnvelope)
}

// Section 10 supplies encoding examples, not signed spends. A matching
// public commitment alone must never make an invalid signature pass.
func TestPublishedPrograms(t *testing.T) {
	for _, v := range []struct {
		id            byte
		pkLen, sigLen int
		hash          string
	}{
		{1, 1312, 2420, "25fbb760f0c460049d51c40ecdf5bea991c0c0aae26a4e9521b50025700ff6c5"},
		{3, 32, 7856, "3cea1c8fb8815b13cc24bb320c9b7887ad2a0c76c96bb249720f7c550924d4e6"},
	} {
		program, err := hex.DecodeString(v.hash)
		if err != nil || len(program) != 32 {
			t.Fatal("bad fixture")
		}
		pk := make([]byte, v.pkLen)
		if v.id == 3 {
			for i := range pk {
				pk[i] = byte(i)
			}
		}
		in := Input{ScriptPubKey: append([]byte{0x52, 32}, program...), Witness: [][]byte{append(make([]byte, v.sigLen), 1), pk, {v.id}}, InputCount: 1, OutputCount: 1, HashType: 1}
		check(t, OriginalV2, []Input{in}, 20, 0, ErrSignature)
	}
}
