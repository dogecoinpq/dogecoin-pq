package txv3

import (
	"bytes"
	"errors"
	"io"
	"math"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

func TestDeserializeFullPreallocDoS(t *testing.T) {
	// 9-byte packet claiming 50,000 inputs: ver=3, marker=0x00, flag=0x02, inCount=0xfd 50 c3 (50000).
	hugeInputs := []byte{0x03, 0x00, 0x00, 0x00, 0x00, 0x02, 0xfd, 0x50, 0xc3}
	if _, err := DeserializeFull(hugeInputs); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("hugeInputs: got err=%v, want io.ErrUnexpectedEOF", err)
	}

	// Valid 1-input header followed by outCount=50000 with no output bytes.
	var hugeOutputs bytes.Buffer
	hugeOutputs.Write([]byte{0x03, 0x00, 0x00, 0x00, 0x00, 0x02, 0x01})
	hugeOutputs.Write(make([]byte, 32))           // PrevTxID
	hugeOutputs.Write([]byte{0, 0, 0, 0})         // PrevVout
	hugeOutputs.WriteByte(0)                      // empty ScriptSig
	hugeOutputs.Write([]byte{0xff, 0xff, 0xff, 0xff}) // Sequence
	hugeOutputs.Write([]byte{0xfd, 0x50, 0xc3})   // outCount = 50000
	if _, err := DeserializeFull(hugeOutputs.Bytes()); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("hugeOutputs: got err=%v, want io.ErrUnexpectedEOF", err)
	}

	// Truncated P2PQH witness claiming a full SLH-DSA-128s signature without payload bytes.
	var truncWitness bytes.Buffer
	truncWitness.Write([]byte{0x03, 0x00, 0x00, 0x00, 0x00, 0x02, 0x01})
	truncWitness.Write(make([]byte, 32))
	truncWitness.Write([]byte{0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff})
	truncWitness.Write([]byte{0x01, 0x01, 0, 0, 0, 0, 0, 0, 0, 0x00}) // 1 output, 1 koinu, empty script
	truncWitness.Write([]byte{WitnessP2PQH, byte(pqc.AlgSLHDSASHA2128s), byte(SigHashAll), 32})
	truncWitness.Write(make([]byte, 32))          // 32-byte SLH-DSA pubkey
	truncWitness.Write([]byte{0xfd, 0xb0, 0x1e})  // 7856-byte sig length, 0 bytes remaining
	if _, err := DeserializeFull(truncWitness.Bytes()); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncWitness: got err=%v, want io.ErrUnexpectedEOF", err)
	}

	// Verify bounded allocations for the 9-byte amplification payload.
	allocs := testing.AllocsPerRun(50, func() {
		_, _ = DeserializeFull(hugeInputs)
	})
	if allocs > 5 {
		t.Fatalf("hugeInputs allocated %.1f times per call, want <= 5", allocs)
	}
}

func FuzzDeserializeFull(f *testing.F) {
	// Seed 1: valid minimal non-coinbase Tx v3 with empty witness.
	regular := &Tx{
		Version: Version3,
		Inputs: []TxIn{{
			PrevTxID: [32]byte{0x11},
			PrevVout: 0,
			Sequence: 0xffffffff,
		}},
		Outputs: []TxOut{{
			ValueKoinu:   100_000_000,
			ScriptPubKey: []byte{0x6a, 0x04, 'd', 'o', 'g', 'e'},
		}},
		Witnesses: []PQWitnessEntry{{Type: WitnessEmpty}},
		LockTime:  500_000,
	}
	if raw, err := regular.SerializeFull(); err == nil {
		f.Add(raw)
	}

	// Seed 2: valid coinbase Tx v3 with 0xFE nonce witness and dpqw commitment output.
	var nonce, root [32]byte
	nonce[0] = 0x42
	root[0] = 0x99
	cb := &Tx{
		Version: Version3,
		Inputs: []TxIn{{
			PrevVout:  math.MaxUint32,
			ScriptSig: []byte{0x01, 0x01},
			Sequence:  0xffffffff,
		}},
		Outputs: []TxOut{{
			ValueKoinu:   10_000 * 100_000_000,
			ScriptPubKey: BuildCoinbaseCommitmentScript(root, nonce),
		}},
		Witnesses: []PQWitnessEntry{{Type: WitnessCoinbaseNonce, Nonce: nonce}},
	}
	if raw, err := cb.SerializeFull(); err == nil {
		f.Add(raw)
	}

	// Seed 3: valid P2PQH witness shape (ML-DSA-44 exact lengths).
	spec, _ := pqc.SpecOf(pqc.AlgMLDSA44)
	spk, _ := P2PQHScriptPubKey(pqc.AlgMLDSA44, [32]byte{0xaa})
	pqTx := &Tx{
		Version: Version3,
		Inputs: []TxIn{{
			PrevTxID: [32]byte{0x22},
			PrevVout: 1,
			Sequence: 0xfffffffe,
		}},
		Outputs: []TxOut{{
			ValueKoinu:   50_000_000,
			ScriptPubKey: spk,
		}},
		Witnesses: []PQWitnessEntry{{
			Type:        WitnessP2PQH,
			AlgID:       pqc.AlgMLDSA44,
			SigHashType: SigHashAll,
			PubKey:      make([]byte, spec.PubKeyBytes),
			Signature:   make([]byte, spec.SigBytes),
		}},
	}
	if raw, err := pqTx.SerializeFull(); err == nil {
		f.Add(raw)
	}

	// Seed 4: adversarial pre-allocation & non-minimal CompactSize payloads.
	f.Add([]byte{0x03, 0x00, 0x00, 0x00, 0x00, 0x02, 0xfd, 0x50, 0xc3})
	f.Add([]byte{0x03, 0x00, 0x00, 0x00, 0x00, 0x02, 0xfd, 0x01, 0x00})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 128*1024 {
			return
		}
		tx, err := DeserializeFull(raw)
		if err != nil {
			return
		}
		// Canonical wire round-trip invariant: every accepted full encoding must re-encode identically.
		reencoded, err := tx.SerializeFull()
		if err != nil {
			t.Fatalf("SerializeFull failed on deserialized tx: %v", err)
		}
		if !bytes.Equal(raw, reencoded) {
			t.Fatalf("non-canonical Tx v3 accepted: len(raw)=%d len(reencoded)=%d", len(raw), len(reencoded))
		}
		if _, err := tx.TxID(); err != nil {
			t.Fatalf("TxID failed on deserialized tx: %v", err)
		}
		if _, err := tx.WTxID(); err != nil {
			t.Fatalf("WTxID failed on deserialized tx: %v", err)
		}
		w, base, full, err := tx.Weight()
		if err != nil {
			t.Fatalf("Weight failed on deserialized tx: %v", err)
		}
		if full != len(raw) || base <= 0 || w != 4*base+(full-base) {
			t.Fatalf("unexpected weight invariants: w=%d base=%d full=%d raw=%d", w, base, full, len(raw))
		}
		if _, err := tx.PQSigOps(); err != nil {
			t.Fatalf("PQSigOps failed on deserialized tx: %v", err)
		}
		_ = tx.CheckStandardLimits()
		_ = ValidateBlockV3([]*Tx{tx})
	})
}
