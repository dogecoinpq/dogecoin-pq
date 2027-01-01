package txv3

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

func TestCompactSizeCanonicalAndRejections(t *testing.T) {
	validValues := []struct {
		val     uint64
		wantLen int
	}{
		{0, 1},
		{1, 1},
		{0xfc, 1},
		{0xfd, 3},
		{0xffff, 3},
		{0x10000, 5},
		{0xffffffff, 5},
		{0x100000000, 9},
		{math.MaxUint64, 9},
	}
	for _, tc := range validValues {
		var buf bytes.Buffer
		writeCompactSize(&buf, tc.val)
		if buf.Len() != tc.wantLen {
			t.Fatalf("writeCompactSize(0x%x) len = %d, want %d", tc.val, buf.Len(), tc.wantLen)
		}
		r := bytes.NewReader(buf.Bytes())
		got, err := readCompactSize(r)
		if err != nil {
			t.Fatalf("readCompactSize(0x%x): %v", tc.val, err)
		}
		if got != tc.val {
			t.Fatalf("readCompactSize round-trip = 0x%x, want 0x%x", got, tc.val)
		}
		if r.Len() != 0 {
			t.Fatalf("readCompactSize(0x%x) left %d unread bytes", tc.val, r.Len())
		}
	}

	nonMinimal := []struct {
		name string
		raw  []byte
	}{
		{"0xfd_zero", []byte{0xfd, 0x00, 0x00}},
		{"0xfd_0xfc", []byte{0xfd, 0xfc, 0x00}},
		{"0xfe_zero", []byte{0xfe, 0x00, 0x00, 0x00, 0x00}},
		{"0xfe_0xfd", []byte{0xfe, 0xfd, 0x00, 0x00, 0x00}},
		{"0xfe_0xffff", []byte{0xfe, 0xff, 0xff, 0x00, 0x00}},
		{"0xff_zero", []byte{0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
		{"0xff_0xffffffff", []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00}},
	}
	for _, tc := range nonMinimal {
		t.Run("non_minimal/"+tc.name, func(t *testing.T) {
			if _, err := readCompactSize(bytes.NewReader(tc.raw)); !errors.Is(err, ErrNonMinimalCompact) {
				t.Fatalf("readCompactSize(%x) err = %v, want ErrNonMinimalCompact", tc.raw, err)
			}
		})
	}

	truncated := [][]byte{
		{},
		{0xfd},
		{0xfd, 0xff},
		{0xfe, 0x01, 0x02, 0x03},
		{0xff, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07},
	}
	for i, raw := range truncated {
		if _, err := readCompactSize(bytes.NewReader(raw)); !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("truncated[%d] (%x) err = %v, want EOF/UnexpectedEOF", i, raw, err)
		}
	}
}

func TestSigHashTypeSigningContextAndScriptPubKeyEdges(t *testing.T) {
	allowed := map[SigHashType]bool{
		SigHashAll:                true,
		SigHashSingle:             true,
		SigHashAllAnyoneCanPay:    true,
		SigHashSingleAnyoneCanPay: true,
	}
	for b := 0; b <= 0xff; b++ {
		st := SigHashType(b)
		if got := st.Valid(); got != allowed[st] {
			t.Fatalf("SigHashType(0x%02x).Valid() = %v, want %v", b, got, allowed[st])
		}
	}

	for _, tc := range []struct {
		net  address.Network
		want string
	}{
		{address.Mainnet, "dogecoin-pq:tx:v3:mainnet"},
		{address.Testnet, "dogecoin-pq:tx:v3:testnet"},
		{address.Regtest, "dogecoin-pq:tx:v3:regtest"},
	} {
		got, err := SigningContext(tc.net)
		if err != nil || got != tc.want {
			t.Fatalf("SigningContext(%q) = (%q, %v), want (%q, nil)", tc.net, got, err, tc.want)
		}
	}
	for _, badNet := range []address.Network{"", "signet", "MAINNET"} {
		if _, err := SigningContext(badNet); !errors.Is(err, address.ErrInvalidAddress) {
			t.Fatalf("SigningContext(%q) err = %v, want ErrInvalidAddress", badNet, err)
		}
	}

	if _, err := P2PQHScriptPubKey(pqc.AlgFNDSA512, [32]byte{}); !errors.Is(err, pqc.ErrUnsupportedAlgorithm) {
		t.Fatalf("P2PQHScriptPubKey(reserved) err = %v, want ErrUnsupportedAlgorithm", err)
	}
	if _, _, err := ScriptPubKeyFromAddress("not-a-valid-bech32m-address"); err == nil {
		t.Fatal("ScriptPubKeyFromAddress accepted invalid address")
	}

	validSPK, err := P2PQHScriptPubKey(pqc.AlgMLDSA44, [32]byte{0xab})
	if err != nil {
		t.Fatalf("P2PQHScriptPubKey: %v", err)
	}
	badScripts := []struct {
		name string
		spk  []byte
	}{
		{"short", validSPK[:35]},
		{"long", append(bytes.Clone(validSPK), 0x00)},
		{"bad_op0", func() []byte { b := bytes.Clone(validSPK); b[0] = 0x51; return b }()},
		{"bad_pushlen", func() []byte { b := bytes.Clone(validSPK); b[1] = 0x20; return b }()},
		{"bad_ver", func() []byte { b := bytes.Clone(validSPK); b[2] = 0x01; return b }()},
		{"reserved_alg", func() []byte { b := bytes.Clone(validSPK); b[3] = byte(pqc.AlgFNDSA512); return b }()},
	}
	for _, tc := range badScripts {
		if _, _, ok := ParseP2PQHScriptPubKey(tc.spk); ok {
			t.Fatalf("ParseP2PQHScriptPubKey(%s) = ok, want false", tc.name)
		}
	}
}

func TestTxStructureEncodeAndDecodeBoundaries(t *testing.T) {
	spec44, err := pqc.SpecOf(pqc.AlgMLDSA44)
	if err != nil {
		t.Fatalf("SpecOf: %v", err)
	}
	validSPK, err := P2PQHScriptPubKey(pqc.AlgMLDSA44, [32]byte{0x11})
	if err != nil {
		t.Fatalf("P2PQHScriptPubKey: %v", err)
	}

	validP2PQHWitness := PQWitnessEntry{
		Type:        WitnessP2PQH,
		AlgID:       pqc.AlgMLDSA44,
		SigHashType: SigHashAll,
		PubKey:      make([]byte, spec44.PubKeyBytes),
		Signature:   make([]byte, spec44.SigBytes),
	}
	baseTx := func() *Tx {
		return &Tx{
			Version:   Version3,
			Inputs:    []TxIn{{PrevTxID: [32]byte{0x01}, PrevVout: 0, Sequence: 0xffffffff}},
			Outputs:   []TxOut{{ValueKoinu: 1000, ScriptPubKey: bytes.Clone(validSPK)}},
			Witnesses: []PQWitnessEntry{validP2PQHWitness},
			LockTime:  7,
		}
	}

	// Structure validation errors on SerializeStripped / SerializeFull / TxID / WTxID / Weight
	t.Run("structure_validation", func(t *testing.T) {
		badVer := baseTx()
		badVer.Version = 2
		if _, err := badVer.SerializeStripped(); !errors.Is(err, ErrInvalidVersion) {
			t.Fatalf("bad version stripped err = %v", err)
		}
		if _, err := badVer.TxID(); !errors.Is(err, ErrInvalidVersion) {
			t.Fatalf("bad version TxID err = %v", err)
		}
		if _, err := badVer.WTxID(); !errors.Is(err, ErrInvalidVersion) {
			t.Fatalf("bad version WTxID err = %v", err)
		}
		if _, _, _, err := badVer.Weight(); !errors.Is(err, ErrInvalidVersion) {
			t.Fatalf("bad version Weight err = %v", err)
		}

		noIn := baseTx()
		noIn.Inputs = nil
		if _, err := noIn.SerializeStripped(); !errors.Is(err, ErrEmptyTx) {
			t.Fatalf("no inputs err = %v", err)
		}

		noOut := baseTx()
		noOut.Outputs = nil
		if _, err := noOut.SerializeStripped(); !errors.Is(err, ErrEmptyTx) {
			t.Fatalf("no outputs err = %v", err)
		}

		tooManyOut := baseTx()
		tooManyOut.Outputs = make([]TxOut, maxDecodedItems+1)
		if _, err := tooManyOut.SerializeStripped(); !errors.Is(err, ErrLimitsExceeded) {
			t.Fatalf("too many outputs err = %v", err)
		}

		bigScriptSig := baseTx()
		bigScriptSig.Inputs[0].ScriptSig = make([]byte, maxDecodedScriptLen+1)
		bigScriptSig.Witnesses[0] = PQWitnessEntry{Type: WitnessEmpty}
		if _, err := bigScriptSig.SerializeStripped(); !errors.Is(err, ErrLimitsExceeded) {
			t.Fatalf("oversized scriptSig err = %v", err)
		}

		bigSPK := baseTx()
		bigSPK.Outputs[0].ScriptPubKey = make([]byte, maxDecodedScriptLen+1)
		if _, err := bigSPK.SerializeStripped(); !errors.Is(err, ErrLimitsExceeded) {
			t.Fatalf("oversized scriptPubKey err = %v", err)
		}

		negOut := baseTx()
		negOut.Outputs[0].ValueKoinu = -1
		if _, err := negOut.SerializeStripped(); !errors.Is(err, ErrInvalidWitnessEntry) {
			t.Fatalf("negative output stripped err = %v", err)
		}
		if _, err := negOut.SerializeFull(); !errors.Is(err, ErrInvalidWitnessEntry) {
			t.Fatalf("negative output full err = %v", err)
		}

		mismatchW := baseTx()
		mismatchW.Witnesses = nil
		if _, err := mismatchW.SerializeFull(); !errors.Is(err, ErrWitnessCountMismatch) {
			t.Fatalf("witness count mismatch err = %v", err)
		}
		if _, _, _, err := mismatchW.Weight(); !errors.Is(err, ErrWitnessCountMismatch) {
			t.Fatalf("weight witness mismatch err = %v", err)
		}

		badAlgOps := baseTx()
		badAlgOps.Witnesses[0].AlgID = 0xff
		if _, err := badAlgOps.PQSigOps(); !errors.Is(err, pqc.ErrUnsupportedAlgorithm) {
			t.Fatalf("PQSigOps bad alg err = %v", err)
		}
	})

	// Witness encoding rejection paths
	t.Run("encode_witness_rejections", func(t *testing.T) {
		cbWithP2PQH := &Tx{
			Version:   Version3,
			Inputs:    []TxIn{{PrevTxID: [32]byte{}, PrevVout: math.MaxUint32, Sequence: 0xffffffff}},
			Outputs:   []TxOut{{ValueKoinu: 1000, ScriptPubKey: validSPK}},
			Witnesses: []PQWitnessEntry{validP2PQHWitness},
		}
		if _, err := cbWithP2PQH.SerializeFull(); !errors.Is(err, ErrInvalidWitnessEntry) {
			t.Fatalf("coinbase with P2PQH witness err = %v", err)
		}

		badAlg := baseTx()
		badAlg.Witnesses[0].AlgID = 0xfe
		if _, err := badAlg.SerializeFull(); !errors.Is(err, pqc.ErrUnsupportedAlgorithm) {
			t.Fatalf("encode bad alg err = %v", err)
		}

		badSH := baseTx()
		badSH.Witnesses[0].SigHashType = 0x02 // SIGHASH_NONE disallowed
		if _, err := badSH.SerializeFull(); !errors.Is(err, ErrInvalidSigHashType) {
			t.Fatalf("encode bad sighash err = %v", err)
		}

		badPKLen := baseTx()
		badPKLen.Witnesses[0].PubKey = make([]byte, spec44.PubKeyBytes-1)
		if _, err := badPKLen.SerializeFull(); !errors.Is(err, ErrInvalidWitnessEntry) {
			t.Fatalf("encode bad pk len err = %v", err)
		}

		badSigLen := baseTx()
		badSigLen.Witnesses[0].Signature = make([]byte, spec44.SigBytes+1)
		if _, err := badSigLen.SerializeFull(); !errors.Is(err, ErrInvalidWitnessEntry) {
			t.Fatalf("encode bad sig len err = %v", err)
		}
	})

	// Wire deserialization rejection paths
	t.Run("deserialize_full_rejections", func(t *testing.T) {
		fullValid, err := baseTx().SerializeFull()
		if err != nil {
			t.Fatalf("SerializeFull: %v", err)
		}

		// Every truncation prefix of a valid v3 tx must fail cleanly.
		for _, cut := range []int{0, 2, 4, 5, 6, 7, 38, 42, 43, 47, 48, 56, 57, 93, 94, 95, 96, 100, len(fullValid) - 5, len(fullValid) - 1} {
			if _, err := DeserializeFull(fullValid[:cut]); err == nil {
				t.Fatalf("DeserializeFull(fullValid[:%d]) succeeded, want error", cut)
			}
		}

		// Wrong version
		wrongVer := bytes.Clone(fullValid)
		binary.LittleEndian.PutUint32(wrongVer[:4], 2)
		if _, err := DeserializeFull(wrongVer); !errors.Is(err, ErrInvalidVersion) {
			t.Fatalf("wrong version err = %v", err)
		}

		// Wrong marker
		wrongMarker := bytes.Clone(fullValid)
		wrongMarker[4] = 0x01
		if _, err := DeserializeFull(wrongMarker); !errors.Is(err, ErrInvalidMarkerFlag) {
			t.Fatalf("wrong marker err = %v", err)
		}

		// Input count == 0
		zeroIn := []byte{3, 0, 0, 0, Marker, FlagPQWitness, 0x00}
		if _, err := DeserializeFull(zeroIn); !errors.Is(err, ErrEmptyTx) {
			t.Fatalf("zero inputs err = %v", err)
		}

		// Input count > maxDecodedItems
		var hugeIn bytes.Buffer
		_ = binary.Write(&hugeIn, binary.LittleEndian, Version3)
		hugeIn.Write([]byte{Marker, FlagPQWitness})
		writeCompactSize(&hugeIn, maxDecodedItems+1)
		if _, err := DeserializeFull(hugeIn.Bytes()); !errors.Is(err, ErrEmptyTx) {
			t.Fatalf("huge input count err = %v", err)
		}

		// Oversized scriptSig in wire stream
		var bigSS bytes.Buffer
		_ = binary.Write(&bigSS, binary.LittleEndian, Version3)
		bigSS.Write([]byte{Marker, FlagPQWitness, 1})
		bigSS.Write(make([]byte, 36)) // prevtxid + prevvout
		writeCompactSize(&bigSS, maxDecodedScriptLen+1)
		if _, err := DeserializeFull(bigSS.Bytes()); !errors.Is(err, ErrInvalidWitnessEntry) {
			t.Fatalf("oversized scriptSig wire err = %v", err)
		}

		// Output count == 0
		var zeroOut bytes.Buffer
		_ = binary.Write(&zeroOut, binary.LittleEndian, Version3)
		zeroOut.Write([]byte{Marker, FlagPQWitness, 1})
		zeroOut.Write(make([]byte, 36))
		zeroOut.WriteByte(0)           // empty scriptSig
		zeroOut.Write(make([]byte, 4)) // sequence
		zeroOut.WriteByte(0)           // 0 outputs
		if _, err := DeserializeFull(zeroOut.Bytes()); !errors.Is(err, ErrEmptyTx) {
			t.Fatalf("zero outputs err = %v", err)
		}

		// Negative output value in wire stream
		negWire := bytes.Clone(fullValid)
		// header(6) + inCount(1) + in(32+4+1+4=41) + outCount(1) = offset 49
		binary.LittleEndian.PutUint64(negWire[49:57], ^uint64(0)) // -1
		if _, err := DeserializeFull(negWire); !errors.Is(err, ErrInvalidWitnessEntry) {
			t.Fatalf("negative output wire err = %v", err)
		}

		// Oversized scriptPubKey in wire stream
		var bigOutSPK bytes.Buffer
		bigOutSPK.Write(fullValid[:57]) // up to output value
		writeCompactSize(&bigOutSPK, maxDecodedScriptLen+1)
		if _, err := DeserializeFull(bigOutSPK.Bytes()); !errors.Is(err, ErrInvalidWitnessEntry) {
			t.Fatalf("oversized scriptPubKey wire err = %v", err)
		}

		// Wire-level witness entry errors: start of witness is offset 94
		// header(6) + inCount(1) + in(41) + outCount(1) + out(8+1+36=45) = 94
		const witnessOff = 94
		if fullValid[witnessOff] != WitnessP2PQH {
			t.Fatalf("fixture sanity: expected WitnessP2PQH at offset %d, got 0x%02x", witnessOff, fullValid[witnessOff])
		}

		// Reserved witness type on wire
		resType := bytes.Clone(fullValid)
		resType[witnessOff] = 0x77
		if _, err := DeserializeFull(resType); !errors.Is(err, ErrReservedWitnessType) {
			t.Fatalf("wire reserved witness type err = %v", err)
		}

		// Non-coinbase carrying 0xFE nonce on wire
		var nonCBNonce bytes.Buffer
		nonCBNonce.Write(fullValid[:witnessOff])
		nonCBNonce.WriteByte(WitnessCoinbaseNonce)
		nonCBNonce.Write(make([]byte, 32))
		nonCBNonce.Write(make([]byte, 4))
		if _, err := DeserializeFull(nonCBNonce.Bytes()); !errors.Is(err, ErrCoinbaseNonceMisuse) {
			t.Fatalf("wire non-coinbase 0xFE err = %v", err)
		}

		// Coinbase carrying 0x01 P2PQH witness on wire
		cbRaw := bytes.Clone(fullValid)
		// Input 0 PrevTxID is at offset 7..39, PrevVout at 39..43
		clear(cbRaw[7:39])
		binary.LittleEndian.PutUint32(cbRaw[39:43], math.MaxUint32)
		if _, err := DeserializeFull(cbRaw); !errors.Is(err, ErrInvalidWitnessEntry) {
			t.Fatalf("wire coinbase 0x01 err = %v", err)
		}

		// Unsupported algorithm in wire witness
		badAlgWire := bytes.Clone(fullValid)
		badAlgWire[witnessOff+1] = byte(pqc.AlgFNDSA512)
		if _, err := DeserializeFull(badAlgWire); !errors.Is(err, pqc.ErrUnsupportedAlgorithm) {
			t.Fatalf("wire bad alg err = %v", err)
		}

		// Unsupported sighash in wire witness
		badSHWire := bytes.Clone(fullValid)
		badSHWire[witnessOff+2] = 0x02
		if _, err := DeserializeFull(badSHWire); !errors.Is(err, ErrInvalidSigHashType) {
			t.Fatalf("wire bad sighash err = %v", err)
		}

		// Wrong pubkey length in wire witness
		var badPKLenWire bytes.Buffer
		badPKLenWire.Write(fullValid[:witnessOff+3])
		writeCompactSize(&badPKLenWire, uint64(spec44.PubKeyBytes-1))
		badPKLenWire.Write(make([]byte, spec44.PubKeyBytes-1))
		if _, err := DeserializeFull(badPKLenWire.Bytes()); !errors.Is(err, ErrInvalidWitnessEntry) {
			t.Fatalf("wire bad pk len err = %v", err)
		}

		// Wrong signature length in wire witness
		var badSigLenWire bytes.Buffer
		badSigLenWire.Write(fullValid[:witnessOff+3])
		writeCompactSize(&badSigLenWire, uint64(spec44.PubKeyBytes))
		badSigLenWire.Write(make([]byte, spec44.PubKeyBytes))
		writeCompactSize(&badSigLenWire, uint64(spec44.SigBytes-1))
		badSigLenWire.Write(make([]byte, spec44.SigBytes-1))
		if _, err := DeserializeFull(badSigLenWire.Bytes()); !errors.Is(err, ErrInvalidWitnessEntry) {
			t.Fatalf("wire bad sig len err = %v", err)
		}

		// Non-empty scriptSig paired with WitnessP2PQH on wire
		var nonEmptySSWire bytes.Buffer
		nonEmptySSWire.Write(fullValid[:43]) // up to scriptSig len byte
		nonEmptySSWire.WriteByte(1)          // scriptSig len = 1
		nonEmptySSWire.WriteByte(0x51)       // OP_1
		nonEmptySSWire.Write(fullValid[44:]) // sequence + outputs + witness + locktime
		if _, err := DeserializeFull(nonEmptySSWire.Bytes()); !errors.Is(err, ErrNonEmptyScriptSig) {
			t.Fatalf("wire non-empty scriptSig with P2PQH err = %v", err)
		}
	})
}

func TestCheckStandardLimitsRelayPolicyBoundaries(t *testing.T) {
	validSPK, err := P2PQHScriptPubKey(pqc.AlgHybridSecp256k1MLDSA44, [32]byte{0x22})
	if err != nil {
		t.Fatalf("P2PQHScriptPubKey: %v", err)
	}
	specHybrid, err := pqc.SpecOf(pqc.AlgHybridSecp256k1MLDSA44)
	if err != nil {
		t.Fatalf("SpecOf(Hybrid): %v", err)
	}

	// Verify exact PQSigOps accounting across all active algorithms in one tx.
	wantOps := 0
	mixedInputs := make([]TxIn, 0, len(pqc.Supported())+1)
	mixedWitnesses := make([]PQWitnessEntry, 0, len(pqc.Supported())+1)
	for i, alg := range pqc.Supported() {
		spec, err := pqc.SpecOf(alg)
		if err != nil {
			t.Fatalf("SpecOf(0x%02x): %v", byte(alg), err)
		}
		wantOps += spec.SigOpsWeight
		mixedInputs = append(mixedInputs, TxIn{PrevTxID: [32]byte{byte(i + 1)}, PrevVout: uint32(i), Sequence: 0xffffffff})
		mixedWitnesses = append(mixedWitnesses, PQWitnessEntry{
			Type:        WitnessP2PQH,
			AlgID:       alg,
			SigHashType: SigHashAll,
			PubKey:      make([]byte, spec.PubKeyBytes),
			Signature:   make([]byte, spec.SigBytes),
		})
	}
	mixedInputs = append(mixedInputs, TxIn{PrevTxID: [32]byte{0xff}, PrevVout: 0, Sequence: 0xffffffff})
	mixedWitnesses = append(mixedWitnesses, PQWitnessEntry{Type: WitnessEmpty})
	mixedTx := &Tx{
		Version:   Version3,
		Inputs:    mixedInputs,
		Outputs:   []TxOut{{ValueKoinu: 1000, ScriptPubKey: validSPK}},
		Witnesses: mixedWitnesses,
	}
	gotOps, err := mixedTx.PQSigOps()
	if err != nil {
		t.Fatalf("mixedTx.PQSigOps: %v", err)
	}
	if gotOps != wantOps {
		t.Fatalf("mixedTx.PQSigOps() = %d, want %d", gotOps, wantOps)
	}

	// 1. Tightest active-algorithm standard weight boundary (Hybrid 0x11: ~4,002 WU / input):
	// 99 Hybrid inputs stay below MaxStandardTxWeight (400,000) and MaxTxPQSigOps (200);
	// 100 Hybrid inputs cross MaxStandardTxWeight and must be rejected.
	buildHybridTx := func(n int) *Tx {
		inputs := make([]TxIn, n)
		witnesses := make([]PQWitnessEntry, n)
		for i := 0; i < n; i++ {
			inputs[i] = TxIn{PrevTxID: [32]byte{byte(i + 1)}, PrevVout: uint32(i), Sequence: 0xffffffff}
			witnesses[i] = PQWitnessEntry{
				Type:        WitnessP2PQH,
				AlgID:       pqc.AlgHybridSecp256k1MLDSA44,
				SigHashType: SigHashAll,
				PubKey:      make([]byte, specHybrid.PubKeyBytes),
				Signature:   make([]byte, specHybrid.SigBytes),
			}
		}
		return &Tx{
			Version:   Version3,
			Inputs:    inputs,
			Outputs:   []TxOut{{ValueKoinu: 1000, ScriptPubKey: validSPK}},
			Witnesses: witnesses,
		}
	}

	tx99 := buildHybridTx(99)
	w99, _, _, err := tx99.Weight()
	if err != nil {
		t.Fatalf("tx99.Weight: %v", err)
	}
	if w99 > MaxStandardTxWeight {
		t.Fatalf("tx99 weight %d > MaxStandardTxWeight %d", w99, MaxStandardTxWeight)
	}
	if err := tx99.CheckStandardLimits(); err != nil {
		t.Fatalf("99-input Hybrid tx rejected: %v", err)
	}

	tx100 := buildHybridTx(100)
	w100, _, _, err := tx100.Weight()
	if err != nil {
		t.Fatalf("tx100.Weight: %v", err)
	}
	if w100 <= MaxStandardTxWeight {
		t.Fatalf("tx100 weight %d <= MaxStandardTxWeight %d", w100, MaxStandardTxWeight)
	}
	if err := tx100.CheckStandardLimits(); !errors.Is(err, ErrLimitsExceeded) {
		t.Fatalf("100-input Hybrid tx err = %v, want ErrLimitsExceeded", err)
	}

	// 2. Isolate MaxStandardTxWeight (=400,000) with 0 PQ SigOps using WitnessEmpty outputs:
	// 11 outputs of 10,000 bytes each => >110,000 base bytes => >440,000 WU (>400,000).
	overWeightTx := &Tx{
		Version:   Version3,
		Inputs:    []TxIn{{PrevTxID: [32]byte{1}, PrevVout: 0, Sequence: 0xffffffff}},
		Outputs:   make([]TxOut, 11),
		Witnesses: []PQWitnessEntry{{Type: WitnessEmpty}},
	}
	for i := range overWeightTx.Outputs {
		overWeightTx.Outputs[i] = TxOut{ValueKoinu: 1000, ScriptPubKey: make([]byte, maxDecodedScriptLen)}
	}
	if err := overWeightTx.CheckStandardLimits(); !errors.Is(err, ErrLimitsExceeded) {
		t.Fatalf("over MaxStandardTxWeight err = %v, want ErrLimitsExceeded", err)
	}

	// 3. Invalid tx surfaces structure error through CheckStandardLimits.
	invalidTx := &Tx{Version: 2}
	if err := invalidTx.CheckStandardLimits(); !errors.Is(err, ErrInvalidVersion) {
		t.Fatalf("invalid tx CheckStandardLimits err = %v, want ErrInvalidVersion", err)
	}
}

func TestSigHashModesIsolationHybridSingleComponentTamperAndNegativePaths(t *testing.T) {
	kpHybrid, err := pqc.GenerateKey(pqc.AlgHybridSecp256k1MLDSA44)
	if err != nil {
		t.Fatalf("GenerateKey(hybrid): %v", err)
	}
	kpML44, err := pqc.GenerateKey(pqc.AlgMLDSA44)
	if err != nil {
		t.Fatalf("GenerateKey(mldsa44): %v", err)
	}
	hHybrid, _ := address.PubKeyHash(kpHybrid.Algorithm, kpHybrid.PublicKey)
	hML44, _ := address.PubKeyHash(kpML44.Algorithm, kpML44.PublicKey)
	spkHybrid, _ := P2PQHScriptPubKey(kpHybrid.Algorithm, hHybrid)
	spkML44, _ := P2PQHScriptPubKey(kpML44.Algorithm, hML44)
	legacySPK := []byte{0x76, 0xa9, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 0x88, 0xac}

	// 1. SIGHASH_SINGLE|ANYONECANPAY (0x83): commits to own input & same-index output only.
	t.Run("sighash_single_anyonecanpay", func(t *testing.T) {
		prevouts := []TxOut{
			{ValueKoinu: 1000, ScriptPubKey: spkHybrid},
			{ValueKoinu: 2000, ScriptPubKey: spkML44},
		}
		tx := &Tx{
			Version: Version3,
			Inputs: []TxIn{
				{PrevTxID: [32]byte{0x01}, PrevVout: 0, Sequence: 0xffffffff},
				{PrevTxID: [32]byte{0x02}, PrevVout: 1, Sequence: 0xfffffffe},
			},
			Outputs: []TxOut{
				{ValueKoinu: 900, ScriptPubKey: spkHybrid},
				{ValueKoinu: 1900, ScriptPubKey: spkML44},
			},
			LockTime: 55,
		}
		if err := SignP2PQHInput(tx, prevouts, 0, address.Testnet, SigHashSingleAnyoneCanPay, kpHybrid); err != nil {
			t.Fatalf("SignP2PQHInput(0x83): %v", err)
		}
		if err := VerifyP2PQHInput(tx, prevouts, 0, address.Testnet); err != nil {
			t.Fatalf("VerifyP2PQHInput(0x83): %v", err)
		}

		// Changing unrelated input 1 and unrelated output 1 must keep input 0 valid.
		tx.Inputs[1].PrevTxID = [32]byte{0x99}
		tx.Inputs[1].Sequence = 12345
		prevouts[1].ValueKoinu = 9999
		tx.Outputs[1].ValueKoinu = 8888
		if err := VerifyP2PQHInput(tx, prevouts, 0, address.Testnet); err != nil {
			t.Fatalf("0x83 signature invalidated by unrelated input/output: %v", err)
		}

		// Changing same-index output 0 MUST invalidate input 0.
		tx.Outputs[0].ValueKoinu++
		if err := VerifyP2PQHInput(tx, prevouts, 0, address.Testnet); !errors.Is(err, ErrSignatureVerifyFail) {
			t.Fatalf("0x83 tampered matching output err = %v, want ErrSignatureVerifyFail", err)
		}
		tx.Outputs[0].ValueKoinu--

		// Hybrid 0x11 single-component tamper check (ECDSA half vs ML-DSA-44 half).
		ecdsaTampered := *tx
		ecdsaTampered.Witnesses = []PQWitnessEntry{tx.Witnesses[0], tx.Witnesses[1]}
		ecdsaTampered.Witnesses[0].Signature = bytes.Clone(tx.Witnesses[0].Signature)
		ecdsaTampered.Witnesses[0].Signature[0] ^= 0x01 // inside 64B secp256k1 ECDSA half
		if err := VerifyP2PQHInput(&ecdsaTampered, prevouts, 0, address.Testnet); !errors.Is(err, ErrSignatureVerifyFail) {
			t.Fatalf("hybrid ECDSA-only tamper err = %v, want ErrSignatureVerifyFail", err)
		}

		mldsaTampered := *tx
		mldsaTampered.Witnesses = []PQWitnessEntry{tx.Witnesses[0], tx.Witnesses[1]}
		mldsaTampered.Witnesses[0].Signature = bytes.Clone(tx.Witnesses[0].Signature)
		mldsaTampered.Witnesses[0].Signature[len(mldsaTampered.Witnesses[0].Signature)-1] ^= 0x01 // inside ML-DSA-44 half
		if err := VerifyP2PQHInput(&mldsaTampered, prevouts, 0, address.Testnet); !errors.Is(err, ErrSignatureVerifyFail) {
			t.Fatalf("hybrid ML-DSA-only tamper err = %v, want ErrSignatureVerifyFail", err)
		}
	})

	// 2. Mixed legacy + P2PQH VerifyAllP2PQHInputs
	t.Run("mixed_legacy_and_p2pqh", func(t *testing.T) {
		prevouts := []TxOut{
			{ValueKoinu: 500, ScriptPubKey: legacySPK},
			{ValueKoinu: 1500, ScriptPubKey: spkML44},
		}
		tx := &Tx{
			Version: Version3,
			Inputs: []TxIn{
				{PrevTxID: [32]byte{0x10}, PrevVout: 0, ScriptSig: []byte{0x01, 0x02}, Sequence: 0xffffffff},
				{PrevTxID: [32]byte{0x20}, PrevVout: 0, Sequence: 0xffffffff},
			},
			Outputs: []TxOut{{ValueKoinu: 1900, ScriptPubKey: spkML44}},
		}
		if err := SignP2PQHInput(tx, prevouts, 1, address.Regtest, SigHashAll, kpML44); err != nil {
			t.Fatalf("SignP2PQHInput mixed: %v", err)
		}
		if err := VerifyAllP2PQHInputs(tx, prevouts, address.Regtest); err != nil {
			t.Fatalf("VerifyAllP2PQHInputs mixed valid: %v", err)
		}

		// Legacy input carrying non-empty witness must be rejected.
		tx.Witnesses[0] = PQWitnessEntry{Type: WitnessP2PQH}
		if err := VerifyAllP2PQHInputs(tx, prevouts, address.Regtest); !errors.Is(err, ErrInvalidWitnessEntry) {
			t.Fatalf("legacy input with 0x01 witness err = %v, want ErrInvalidWitnessEntry", err)
		}
	})

	// 3. Exhaustive guard rails on PrecomputeHashes, PQSigHash, SignP2PQHInputs, VerifyP2PQHInput, VerifyAllP2PQHInputs
	t.Run("api_guard_rails", func(t *testing.T) {
		cbTx := &Tx{
			Version:   Version3,
			Inputs:    []TxIn{{PrevTxID: [32]byte{}, PrevVout: math.MaxUint32, Sequence: 0xffffffff}},
			Outputs:   []TxOut{{ValueKoinu: 1000, ScriptPubKey: spkML44}},
			Witnesses: []PQWitnessEntry{{Type: WitnessCoinbaseNonce}},
		}
		validPrevouts := []TxOut{{ValueKoinu: 1000, ScriptPubKey: spkML44}}
		tx := &Tx{
			Version: Version3,
			Inputs:  []TxIn{{PrevTxID: [32]byte{0xaa}, PrevVout: 0, Sequence: 0xffffffff}},
			Outputs: []TxOut{{ValueKoinu: 900, ScriptPubKey: spkML44}},
		}

		if _, err := PrecomputeHashes(nil, validPrevouts); !errors.Is(err, ErrEmptyTx) {
			t.Fatalf("PrecomputeHashes(nil) err = %v", err)
		}
		if _, err := PrecomputeHashes(tx, nil); !errors.Is(err, ErrInvalidWitnessEntry) {
			t.Fatalf("PrecomputeHashes(prevout mismatch) err = %v", err)
		}
		if _, err := PrecomputeHashes(tx, []TxOut{{ValueKoinu: -1, ScriptPubKey: spkML44}}); !errors.Is(err, ErrInvalidWitnessEntry) {
			t.Fatalf("PrecomputeHashes(negative prevout) err = %v", err)
		}
		negOutTx := *tx
		negOutTx.Outputs = []TxOut{{ValueKoinu: -5, ScriptPubKey: spkML44}}
		if _, err := PrecomputeHashes(&negOutTx, validPrevouts); !errors.Is(err, ErrInvalidWitnessEntry) {
			t.Fatalf("PrecomputeHashes(negative output) err = %v", err)
		}

		if _, err := PQSigHash(nil, validPrevouts, 0, SigHashAll, pqc.AlgMLDSA44); !errors.Is(err, ErrEmptyTx) {
			t.Fatalf("PQSigHash(nil) err = %v", err)
		}
		nonV3 := *tx
		nonV3.Version = 2
		if _, err := PQSigHash(&nonV3, validPrevouts, 0, SigHashAll, pqc.AlgMLDSA44); !errors.Is(err, ErrInvalidVersion) {
			t.Fatalf("PQSigHash(v2) err = %v", err)
		}
		if _, err := PQSigHash(tx, validPrevouts, 0, 0x02, pqc.AlgMLDSA44); !errors.Is(err, ErrInvalidSigHashType) {
			t.Fatalf("PQSigHash(bad sighash) err = %v", err)
		}
		if _, err := PQSigHash(tx, validPrevouts, 0, SigHashAll, 0xff); !errors.Is(err, pqc.ErrUnsupportedAlgorithm) {
			t.Fatalf("PQSigHash(bad alg) err = %v", err)
		}
		if _, err := PQSigHash(tx, validPrevouts, -1, SigHashAll, pqc.AlgMLDSA44); !errors.Is(err, ErrInvalidWitnessEntry) {
			t.Fatalf("PQSigHash(neg idx) err = %v", err)
		}

		// SignP2PQHInputs guards
		if err := SignP2PQHInputs(nil, validPrevouts, address.Regtest, nil); !errors.Is(err, ErrEmptyTx) {
			t.Fatalf("SignP2PQHInputs(nil) err = %v", err)
		}
		if err := SignP2PQHInputs(&nonV3, validPrevouts, address.Regtest, nil); !errors.Is(err, ErrInvalidVersion) {
			t.Fatalf("SignP2PQHInputs(v2) err = %v", err)
		}
		if err := SignP2PQHInputs(cbTx, validPrevouts, address.Regtest, nil); !errors.Is(err, ErrInvalidWitnessEntry) {
			t.Fatalf("SignP2PQHInputs(coinbase) err = %v", err)
		}
		if err := SignP2PQHInputs(tx, validPrevouts, address.Regtest, nil); err != nil {
			t.Fatalf("SignP2PQHInputs(empty reqs) err = %v, want nil", err)
		}
		if err := SignP2PQHInputs(tx, validPrevouts, address.Regtest, []InputSignRequest{
			{InputIndex: 0, SigHashType: SigHashAll, KeyPair: kpML44},
			{InputIndex: 0, SigHashType: SigHashAll, KeyPair: kpML44},
		}); !errors.Is(err, ErrInvalidWitnessEntry) {
			t.Fatalf("SignP2PQHInputs(dup idx) err = %v", err)
		}
		if err := SignP2PQHInput(tx, validPrevouts, 0, address.Regtest, SigHashAll, nil); !errors.Is(err, pqc.ErrInvalidKeySize) {
			t.Fatalf("SignP2PQHInput(nil kp) err = %v", err)
		}
		if err := SignP2PQHInput(tx, validPrevouts, 0, address.Regtest, SigHashAll, kpHybrid); !errors.Is(err, ErrPubKeyHashMismatch) {
			t.Fatalf("SignP2PQHInput(alg mismatch) err = %v", err)
		}
		if err := SignP2PQHInput(tx, []TxOut{{ValueKoinu: 1000, ScriptPubKey: legacySPK}}, 0, address.Regtest, SigHashAll, kpML44); !errors.Is(err, ErrInvalidScriptPubKey) {
			t.Fatalf("SignP2PQHInput(non-P2PQH spk) err = %v", err)
		}
		if err := SignP2PQHInput(tx, validPrevouts, 0, address.Network("bad"), SigHashAll, kpML44); !errors.Is(err, address.ErrInvalidAddress) {
			t.Fatalf("SignP2PQHInput(bad net) err = %v", err)
		}
		if err := SignP2PQHInput(cbTx, validPrevouts, 0, address.Regtest, SigHashAll, kpML44); !errors.Is(err, ErrInvalidWitnessEntry) {
			t.Fatalf("SignP2PQHInput(coinbase) err = %v", err)
		}

		// VerifyP2PQHInput / VerifyAllP2PQHInputs guards
		if err := VerifyP2PQHInput(nil, validPrevouts, 0, address.Regtest); !errors.Is(err, ErrEmptyTx) {
			t.Fatalf("VerifyP2PQHInput(nil) err = %v", err)
		}
		if err := VerifyP2PQHInput(&nonV3, validPrevouts, 0, address.Regtest); !errors.Is(err, ErrInvalidVersion) {
			t.Fatalf("VerifyP2PQHInput(v2) err = %v", err)
		}
		if err := VerifyP2PQHInput(cbTx, validPrevouts, 0, address.Regtest); !errors.Is(err, ErrCoinbaseNonceMisuse) {
			t.Fatalf("VerifyP2PQHInput(coinbase) err = %v", err)
		}
		if err := VerifyP2PQHInput(tx, validPrevouts, 0, address.Regtest); !errors.Is(err, ErrWitnessCountMismatch) {
			t.Fatalf("VerifyP2PQHInput(no witnesses) err = %v", err)
		}

		if err := SignP2PQHInput(tx, validPrevouts, 0, address.Regtest, SigHashAll, kpML44); err != nil {
			t.Fatalf("SignP2PQHInput valid: %v", err)
		}
		if err := VerifyP2PQHInput(tx, validPrevouts, 1, address.Regtest); !errors.Is(err, ErrInvalidWitnessEntry) {
			t.Fatalf("VerifyP2PQHInput(idx oob) err = %v", err)
		}
		if err := VerifyP2PQHInput(tx, validPrevouts, 0, address.Network("bad")); !errors.Is(err, address.ErrInvalidAddress) {
			t.Fatalf("VerifyP2PQHInput(bad net) err = %v", err)
		}
		if err := VerifyP2PQHInput(tx, []TxOut{{ValueKoinu: 1000, ScriptPubKey: legacySPK}}, 0, address.Regtest); !errors.Is(err, ErrInvalidScriptPubKey) {
			t.Fatalf("VerifyP2PQHInput(legacy spk) err = %v", err)
		}

		// Witness type / alg / length / pubkey hash mismatch checks
		wrongType := *tx
		wrongType.Witnesses = []PQWitnessEntry{{Type: WitnessEmpty}}
		if err := VerifyP2PQHInput(&wrongType, validPrevouts, 0, address.Regtest); !errors.Is(err, ErrInvalidWitnessEntry) {
			t.Fatalf("VerifyP2PQHInput(WitnessEmpty) err = %v", err)
		}

		wrongAlg := *tx
		wrongAlg.Witnesses = []PQWitnessEntry{tx.Witnesses[0]}
		wrongAlg.Witnesses[0].AlgID = pqc.AlgMLDSA65
		if err := VerifyP2PQHInput(&wrongAlg, validPrevouts, 0, address.Regtest); !errors.Is(err, ErrInvalidWitnessEntry) {
			t.Fatalf("VerifyP2PQHInput(alg mismatch) err = %v", err)
		}

		wrongLen := *tx
		wrongLen.Witnesses = []PQWitnessEntry{tx.Witnesses[0]}
		wrongLen.Witnesses[0].Signature = tx.Witnesses[0].Signature[:10]
		if err := VerifyP2PQHInput(&wrongLen, validPrevouts, 0, address.Regtest); !errors.Is(err, ErrInvalidWitnessEntry) {
			t.Fatalf("VerifyP2PQHInput(short sig) err = %v", err)
		}

		wrongPK := *tx
		wrongPK.Witnesses = []PQWitnessEntry{tx.Witnesses[0]}
		wrongPK.Witnesses[0].PubKey = bytes.Clone(tx.Witnesses[0].PubKey)
		wrongPK.Witnesses[0].PubKey[0] ^= 0xff
		if err := VerifyP2PQHInput(&wrongPK, validPrevouts, 0, address.Regtest); !errors.Is(err, ErrPubKeyHashMismatch) {
			t.Fatalf("VerifyP2PQHInput(wrong pk hash) err = %v", err)
		}

		// VerifyAllP2PQHInputs guards
		if err := VerifyAllP2PQHInputs(nil, validPrevouts, address.Regtest); !errors.Is(err, ErrEmptyTx) {
			t.Fatalf("VerifyAllP2PQHInputs(nil) err = %v", err)
		}
		if err := VerifyAllP2PQHInputs(&nonV3, validPrevouts, address.Regtest); !errors.Is(err, ErrInvalidVersion) {
			t.Fatalf("VerifyAllP2PQHInputs(v2) err = %v", err)
		}
		if err := VerifyAllP2PQHInputs(cbTx, validPrevouts, address.Regtest); !errors.Is(err, ErrCoinbaseNonceMisuse) {
			t.Fatalf("VerifyAllP2PQHInputs(coinbase) err = %v", err)
		}
		noWit := *tx
		noWit.Witnesses = nil
		if err := VerifyAllP2PQHInputs(&noWit, validPrevouts, address.Regtest); !errors.Is(err, ErrWitnessCountMismatch) {
			t.Fatalf("VerifyAllP2PQHInputs(no witnesses) err = %v", err)
		}
	})
}

func TestValidateBlockV3AndMerkleRootEdgeCases(t *testing.T) {
	// Empty & single-leaf witness Merkle root
	if got := ComputeWitnessMerkleRoot(nil); got != ([32]byte{}) {
		t.Fatalf("ComputeWitnessMerkleRoot(nil) = %x, want zero", got)
	}
	nonZero := [32]byte{0xaa}
	if got := ComputeWitnessMerkleRoot([][32]byte{nonZero}); got != ([32]byte{}) {
		t.Fatalf("ComputeWitnessMerkleRoot(single coinbase) = %x, want zero", got)
	}
	// Odd leaf count (3 leaves) duplicates last leaf cleanly and differs from 2 leaves.
	r2 := ComputeWitnessMerkleRoot([][32]byte{{}, {0x01}})
	r3 := ComputeWitnessMerkleRoot([][32]byte{{}, {0x01}, {0x02}})
	if r2 == r3 || r3 == ([32]byte{}) {
		t.Fatalf("unexpected odd-leaf witness merkle root: r2=%x r3=%x", r2, r3)
	}

	validSPK, _ := P2PQHScriptPubKey(pqc.AlgMLDSA44, [32]byte{0x33})
	spend := &Tx{
		Version:   Version3,
		Inputs:    []TxIn{{PrevTxID: [32]byte{0x05}, PrevVout: 0, Sequence: 0xffffffff}},
		Outputs:   []TxOut{{ValueKoinu: 500, ScriptPubKey: validSPK}},
		Witnesses: []PQWitnessEntry{{Type: WitnessEmpty}},
	}
	spendWTxID, err := spend.WTxID()
	if err != nil {
		t.Fatalf("spend.WTxID: %v", err)
	}
	nonce := [32]byte{0x77}
	commitScript := BuildCoinbaseCommitmentScript(ComputeWitnessMerkleRoot([][32]byte{{}, spendWTxID}), nonce)
	makeCB := func(outScript []byte) *Tx {
		return &Tx{
			Version: Version3,
			Inputs: []TxIn{{
				PrevTxID:  [32]byte{},
				PrevVout:  math.MaxUint32,
				ScriptSig: []byte{0x01, 0x01},
				Sequence:  0xffffffff,
			}},
			Outputs: []TxOut{
				{ValueKoinu: 1_000_000_000_000, ScriptPubKey: validSPK},
				{ValueKoinu: 0, ScriptPubKey: outScript},
			},
			Witnesses: []PQWitnessEntry{{Type: WitnessCoinbaseNonce, Nonce: nonce}},
		}
	}

	// Fewer than 2 transactions
	if err := ValidateBlockV3(nil); !errors.Is(err, ErrInvalidCommitment) {
		t.Fatalf("ValidateBlockV3(nil) err = %v", err)
	}
	if err := ValidateBlockV3([]*Tx{makeCB(commitScript)}); !errors.Is(err, ErrInvalidCommitment) {
		t.Fatalf("ValidateBlockV3(coinbase only) err = %v", err)
	}

	// Nil or non-coinbase at index 0
	if err := ValidateBlockV3([]*Tx{nil, spend}); !errors.Is(err, ErrInvalidCommitment) {
		t.Fatalf("ValidateBlockV3(nil cb) err = %v", err)
	}
	if err := ValidateBlockV3([]*Tx{spend, spend}); !errors.Is(err, ErrInvalidCommitment) {
		t.Fatalf("ValidateBlockV3(non-cb at 0) err = %v", err)
	}

	// Nil tx or duplicate coinbase at index > 0
	if err := ValidateBlockV3([]*Tx{makeCB(commitScript), nil}); !errors.Is(err, ErrInvalidCommitment) {
		t.Fatalf("ValidateBlockV3(nil tx1) err = %v", err)
	}
	if err := ValidateBlockV3([]*Tx{makeCB(commitScript), makeCB(commitScript)}); !errors.Is(err, ErrInvalidCommitment) {
		t.Fatalf("ValidateBlockV3(dup cb) err = %v", err)
	}

	// Missing dpqw commitment output
	if err := ValidateBlockV3([]*Tx{makeCB(validSPK), spend}); !errors.Is(err, ErrInvalidCommitment) {
		t.Fatalf("ValidateBlockV3(missing dpqw) err = %v", err)
	}

	// Oversized dpqw commitment output (trailing byte after 38B script)
	if err := ValidateBlockV3([]*Tx{makeCB(append(bytes.Clone(commitScript), 0x00)), spend}); !errors.Is(err, ErrInvalidCommitment) {
		t.Fatalf("ValidateBlockV3(oversized dpqw) err = %v", err)
	}
}
