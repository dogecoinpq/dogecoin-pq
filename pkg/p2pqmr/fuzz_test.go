package p2pqmr

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

func FuzzDecodeAddress(f *testing.F) {
	root1 := sha256.Sum256([]byte("p2pqmr fuzz root 1"))
	root2 := sha256.Sum256([]byte("p2pqmr fuzz root 2"))
	for _, net := range []address.Network{address.Mainnet, address.Testnet, address.Regtest} {
		addr, err := EncodeAddress(net, root1)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(addr)
		f.Add(strings.ToUpper(addr))
		// Corrupted checksum character
		b := []byte(addr)
		b[len(b)-1] ^= 0x01
		f.Add(string(b))
		// P2PQH v0 address (must always be rejected by P2PQMR v1 decoder)
		p2pqh, err := address.EncodeP2PQHHash(net, pqc.AlgMLDSA44, root2)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(p2pqh)
	}
	f.Add("")
	f.Add("dq1")
	f.Add("bc1pqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq")

	f.Fuzz(func(t *testing.T, addr string) {
		if len(addr) > 256 {
			return
		}
		dec, err := DecodeAddress(addr)
		if err != nil {
			return
		}
		if dec.Version != AddressVersion1 {
			t.Fatalf("DecodeAddress accepted non-v1 version 0x%02x", dec.Version)
		}
		reencoded, err := EncodeAddress(dec.Network, dec.MerkleRoot)
		if err != nil {
			t.Fatalf("EncodeAddress failed on decoded address: %v", err)
		}
		if reencoded != strings.ToLower(addr) {
			t.Fatalf("canonical round-trip mismatch: got %q, want %q", reencoded, strings.ToLower(addr))
		}
		// Cross-version isolation: P2PQH (v0) decoder MUST reject every valid P2PQMR (v1) address.
		if _, err := address.DecodeP2PQH(addr); err == nil {
			t.Fatalf("address.DecodeP2PQH accepted P2PQMR v1 address %q", addr)
		}
	})
}

func FuzzVerifyInclusionAndScript(f *testing.F) {
	l0 := Leaf{Version: LeafVersion0, AlgID: pqc.AlgHybridSecp256k1MLDSA44, RelativeLockBlocks: 0, PubKeyHash: sha256.Sum256([]byte("leaf0"))}
	l1 := Leaf{Version: LeafVersion0, AlgID: pqc.AlgSLHDSASHA2128s, RelativeLockBlocks: 43200, PubKeyHash: sha256.Sum256([]byte("leaf1"))}
	tree, err := BuildTree([]Leaf{l0, l1})
	if err != nil {
		f.Fatal(err)
	}
	root := tree.Root()
	p0, err := tree.ProofFor(0)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(root[:], byte(LeafVersion0), byte(pqc.AlgHybridSecp256k1MLDSA44), uint32(0), l0.PubKeyHash[:], p0.Siblings[0][:], ScriptPubKey(root))
	f.Add(root[:], byte(LeafVersion0), byte(pqc.AlgSLHDSASHA2128s), uint32(43200), l1.PubKeyHash[:], make([]byte, 32*(MaxTreeDepth+1)), []byte{0x51, 0x21, 0x00})
	f.Add([]byte{}, byte(0x01), byte(0x04), uint32(1), []byte{}, []byte{}, []byte{})

	f.Fuzz(func(t *testing.T, rootBytes []byte, leafVer, algByte byte, relLock uint32, pkHashBytes, siblingsBlob, scriptBytes []byte) {
		if len(siblingsBlob) > 32*(MaxTreeDepth+4) || len(scriptBytes) > 256 {
			return
		}
		// ScriptPubKey parser round-trip invariant.
		if parsedRoot, err := ParseScriptPubKey(scriptBytes); err == nil {
			if !bytes.Equal(ScriptPubKey(parsedRoot), scriptBytes) {
				t.Fatalf("ScriptPubKey round-trip mismatch")
			}
		}

		var root, pkHash [32]byte
		copy(root[:], rootBytes)
		copy(pkHash[:], pkHashBytes)
		leaf := Leaf{
			Version:            leafVer,
			AlgID:              pqc.AlgorithmID(algByte),
			RelativeLockBlocks: relLock,
			PubKeyHash:         pkHash,
		}
		nSibs := len(siblingsBlob) / 32
		sibs := make([][32]byte, nSibs)
		for i := 0; i < nSibs; i++ {
			copy(sibs[i][:], siblingsBlob[i*32:(i+1)*32])
		}
		proof := Proof{Siblings: sibs}
		err := VerifyInclusion(root, leaf, proof)
		if nSibs > MaxTreeDepth {
			if !errors.Is(err, ErrTreeTooDeep) {
				t.Fatalf("nSibs=%d: got err=%v, want ErrTreeTooDeep", nSibs, err)
			}
			return
		}
		if err != nil {
			return
		}
		if leaf.Validate() != nil {
			t.Fatalf("VerifyInclusion accepted invalid leaf %+v", leaf)
		}
		// VerifySpend must always reject relative lock violation before crypto work.
		if relLock > 0 {
			sp := &SpendProof{Leaf: leaf, Proof: proof}
			if err := VerifySpend(root, sp, [32]byte{}, address.Regtest, relLock-1); !errors.Is(err, ErrRelativeLockActive) {
				t.Fatalf("observed=%d < relLock=%d: got err=%v, want ErrRelativeLockActive", relLock-1, relLock, err)
			}
		}
	})
}
