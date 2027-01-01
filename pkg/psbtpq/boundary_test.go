package psbtpq

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"strings"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/hd"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
	"github.com/dogecoinpq/dogecoin-pq/pkg/txv3"
)

func TestCompactSizeNetworkHelpersAndPrimitiveGuards(t *testing.T) {
	// 1. CompactSize round-trip across all 4 wire width bands + compactSizeLen parity.
	for _, tc := range []struct {
		val     uint64
		wantLen int
	}{
		{0, 1},
		{0xfc, 1},
		{0xfd, 3},
		{0xffff, 3},
		{0x10000, 5},
		{0xffffffff, 5},
		{0x100000000, 9},
		{math.MaxUint64, 9},
	} {
		if gotLen := compactSizeLen(tc.val); gotLen != tc.wantLen {
			t.Fatalf("compactSizeLen(0x%x) = %d, want %d", tc.val, gotLen, tc.wantLen)
		}
		var buf bytes.Buffer
		writeCompactSize(&buf, tc.val)
		if buf.Len() != tc.wantLen {
			t.Fatalf("writeCompactSize(0x%x) len = %d, want %d", tc.val, buf.Len(), tc.wantLen)
		}
		r := bytes.NewReader(buf.Bytes())
		got, err := readCompactSize(r)
		if err != nil || got != tc.val || r.Len() != 0 {
			t.Fatalf("readCompactSize(0x%x) = (0x%x, %v, rem=%d)", tc.val, got, err, r.Len())
		}
	}

	// Non-minimal CompactSize encodings must be rejected.
	for _, raw := range [][]byte{
		{0xfd, 0x00, 0x00},
		{0xfd, 0xfc, 0x00},
		{0xfe, 0x00, 0x00, 0x00, 0x00},
		{0xfe, 0xff, 0xff, 0x00, 0x00},
		{0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
		{0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00},
	} {
		if _, err := readCompactSize(bytes.NewReader(raw)); !errors.Is(err, ErrNonMinimalCompact) {
			t.Fatalf("readCompactSize(%x) err = %v, want ErrNonMinimalCompact", raw, err)
		}
	}

	// Truncated CompactSize streams must fail cleanly.
	for _, raw := range [][]byte{{}, {0xfd, 0x01}, {0xfe, 0x01, 0x02}, {0xff, 0x01, 0x02, 0x03}} {
		if _, err := readCompactSize(bytes.NewReader(raw)); !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("readCompactSize truncated (%x) err = %v", raw, err)
		}
	}

	// 2. Network codecs
	for _, tc := range []struct {
		net address.Network
		id  byte
	}{
		{address.Mainnet, netIDMainnet},
		{address.Testnet, netIDTestnet},
		{address.Regtest, netIDRegtest},
	} {
		b, err := encodeNetwork(tc.net)
		if err != nil || b != tc.id {
			t.Fatalf("encodeNetwork(%q) = (0x%02x, %v)", tc.net, b, err)
		}
		got, err := decodeNetwork(tc.id)
		if err != nil || got != tc.net {
			t.Fatalf("decodeNetwork(0x%02x) = (%q, %v)", tc.id, got, err)
		}
	}
	if _, err := encodeNetwork("signet"); !errors.Is(err, ErrInvalidNetwork) {
		t.Fatalf("encodeNetwork(invalid) err = %v", err)
	}
	if _, err := decodeNetwork(0x99); !errors.Is(err, ErrInvalidNetwork) {
		t.Fatalf("decodeNetwork(0x99) err = %v", err)
	}

	// 3. describeSigHashScope (all valid + unknown)
	for _, tc := range []struct {
		mode                        txv3.SigHashType
		allIn, allOut, isRestricted bool
		substr                      string
	}{
		{txv3.SigHashAll, true, true, false, "SIGHASH_ALL"},
		{txv3.SigHashSingle, true, false, true, "SIGHASH_SINGLE"},
		{txv3.SigHashAllAnyoneCanPay, false, true, true, "ANYONECANPAY"},
		{txv3.SigHashSingleAnyoneCanPay, false, false, true, "SIGHASH_SINGLE|ANYONECANPAY"},
		{txv3.SigHashType(0x02), false, false, true, "UNKNOWN_SIGHASH"},
	} {
		ai, ao, r, label := describeSigHashScope(tc.mode)
		if ai != tc.allIn || ao != tc.allOut || r != tc.isRestricted || !strings.Contains(label, tc.substr) {
			t.Fatalf("describeSigHashScope(0x%02x) = (%v,%v,%v,%q)", byte(tc.mode), ai, ao, r, label)
		}
	}

	// 4. addUint64, readBoolByte, witnessEntriesEqual, KeyOrigin.Equal
	if _, err := addUint64(math.MaxUint64, 1); !errors.Is(err, ErrValueOverflow) {
		t.Fatalf("addUint64 overflow err = %v", err)
	}
	if v, err := readBoolByte(bytes.NewReader([]byte{0x00})); err != nil || v {
		t.Fatalf("readBoolByte(0x00) = (%v, %v)", v, err)
	}
	if v, err := readBoolByte(bytes.NewReader([]byte{0x01})); err != nil || !v {
		t.Fatalf("readBoolByte(0x01) = (%v, %v)", v, err)
	}
	if _, err := readBoolByte(bytes.NewReader([]byte{0x02})); !errors.Is(err, ErrInvalidOrigin) {
		t.Fatalf("readBoolByte(0x02) err = %v", err)
	}
	if _, err := readBoolByte(bytes.NewReader(nil)); !errors.Is(err, io.EOF) {
		t.Fatalf("readBoolByte(empty) err = %v", err)
	}

	w1 := &txv3.PQWitnessEntry{Type: txv3.WitnessP2PQH, AlgID: pqc.AlgMLDSA44, SigHashType: txv3.SigHashAll, PubKey: []byte{1}, Signature: []byte{2}}
	w2 := cloneWitnessEntry(w1)
	if !witnessEntriesEqual(nil, nil) || witnessEntriesEqual(w1, nil) || witnessEntriesEqual(nil, w1) {
		t.Fatal("witnessEntriesEqual nil handling failed")
	}
	if !witnessEntriesEqual(w1, w2) {
		t.Fatal("witnessEntriesEqual identical entries returned false")
	}
	w2.Signature[0] ^= 0xff
	if witnessEntriesEqual(w1, w2) {
		t.Fatal("witnessEntriesEqual mutated signature returned true")
	}

	o1 := &KeyOrigin{MasterFingerprint: [4]byte{1, 2, 3, 4}, Algorithm: pqc.AlgMLDSA44, Path: []uint32{HardenedOffset | 44}}
	o2 := cloneOrigin(o1)
	if !(*KeyOrigin)(nil).Equal(nil) || o1.Equal(nil) || (*KeyOrigin)(nil).Equal(o1) {
		t.Fatal("KeyOrigin.Equal nil handling failed")
	}
	if !o1.Equal(o2) {
		t.Fatal("KeyOrigin.Equal identical returned false")
	}
	o2.Path[0] = HardenedOffset | 45
	if o1.Equal(o2) {
		t.Fatal("KeyOrigin.Equal differing path returned true")
	}
}

func TestKeyOriginFingerprintAndHDPathBoundaries(t *testing.T) {
	kp, err := pqc.GenerateKey(pqc.AlgMLDSA44)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	// KeyOrigin.Validate edge cases
	if err := (KeyOrigin{Algorithm: pqc.AlgFNDSA512, Path: []uint32{HardenedOffset}}).Validate(); !errors.Is(err, ErrInvalidOrigin) {
		t.Fatalf("reserved alg origin err = %v", err)
	}
	if err := (KeyOrigin{Algorithm: pqc.AlgMLDSA44, Path: nil}).Validate(); !errors.Is(err, ErrInvalidOrigin) {
		t.Fatalf("empty path origin err = %v", err)
	}
	if err := (KeyOrigin{Algorithm: pqc.AlgMLDSA44, Path: make([]uint32, MaxPathDepth+1)}).Validate(); !errors.Is(err, ErrInvalidOrigin) {
		t.Fatalf("too deep origin err = %v", err)
	}
	if err := (KeyOrigin{Algorithm: pqc.AlgMLDSA44, Path: []uint32{HardenedOffset | 44, 3}}).Validate(); !errors.Is(err, ErrNonHardenedPath) {
		t.Fatalf("non-hardened origin err = %v", err)
	}

	// AccountFingerprint edge cases
	fpMain, err := AccountFingerprint(address.Mainnet, kp.Algorithm, 0, kp.PublicKey)
	if err != nil {
		t.Fatalf("AccountFingerprint(mainnet): %v", err)
	}
	fpTest, err := AccountFingerprint(address.Testnet, kp.Algorithm, 0, kp.PublicKey)
	if err != nil {
		t.Fatalf("AccountFingerprint(testnet): %v", err)
	}
	if fpMain == fpTest {
		t.Fatal("AccountFingerprint did not domain-separate network")
	}
	if _, err := AccountFingerprint("badnet", kp.Algorithm, 0, kp.PublicKey); !errors.Is(err, ErrInvalidNetwork) {
		t.Fatalf("AccountFingerprint(badnet) err = %v", err)
	}
	if _, err := AccountFingerprint(address.Mainnet, pqc.AlgFNDSA512, 0, kp.PublicKey); !errors.Is(err, pqc.ErrUnsupportedAlgorithm) {
		t.Fatalf("AccountFingerprint(bad alg) err = %v", err)
	}
	if _, err := AccountFingerprint(address.Mainnet, kp.Algorithm, 0, kp.PublicKey[:10]); !errors.Is(err, pqc.ErrInvalidKeySize) {
		t.Fatalf("AccountFingerprint(short pk) err = %v", err)
	}
	if _, err := AccountFingerprint(address.Mainnet, kp.Algorithm, MaxRepresentableHDIndex+1, kp.PublicKey); !errors.Is(err, ErrNonRepresentablePath) {
		t.Fatalf("AccountFingerprint(account overflow) err = %v", err)
	}

	// OriginFromHDPath / ToHDPath edge cases
	if _, err := OriginFromHDPath(fpMain, hd.Path{Network: "bad", Algorithm: kp.Algorithm}); !errors.Is(err, ErrInvalidHDMapping) {
		t.Fatalf("OriginFromHDPath(bad path) err = %v", err)
	}
	if _, err := OriginFromHDPath(fpMain, hd.Path{Network: address.Regtest, Algorithm: kp.Algorithm, Account: HardenedOffset}); !errors.Is(err, ErrNonRepresentablePath) {
		t.Fatalf("OriginFromHDPath(account overflow) err = %v", err)
	}
	if _, err := OriginFromHDPath(fpMain, hd.Path{Network: address.Regtest, Algorithm: kp.Algorithm, Index: HardenedOffset}); !errors.Is(err, ErrNonRepresentablePath) {
		t.Fatalf("OriginFromHDPath(index overflow) err = %v", err)
	}

	badPrefix := KeyOrigin{
		MasterFingerprint: fpMain,
		Algorithm:         kp.Algorithm,
		Path:              []uint32{HardenedOffset | 84, HardenedOffset | 3, HardenedOffset | 0, HardenedOffset | 0, HardenedOffset | 0},
	}
	if _, err := badPrefix.ToHDPath(address.Regtest); !errors.Is(err, ErrInvalidHDMapping) {
		t.Fatalf("ToHDPath(bad purpose) err = %v", err)
	}
	validEmergency := KeyOrigin{
		MasterFingerprint: fpMain,
		Algorithm:         kp.Algorithm,
		Path:              []uint32{HardenedOffset | 44, HardenedOffset | 3, HardenedOffset | 0, HardenedOffset | hd.ChangeEmergency, HardenedOffset | 0},
	}
	if p, err := validEmergency.ToHDPath(address.Regtest); err != nil || p.Change != hd.ChangeEmergency {
		t.Fatalf("ToHDPath(ChangeEmergency) = (%+v, %v)", p, err)
	}
	badChange := KeyOrigin{
		MasterFingerprint: fpMain,
		Algorithm:         kp.Algorithm,
		Path:              []uint32{HardenedOffset | 44, HardenedOffset | 3, HardenedOffset | 0, HardenedOffset | (hd.ChangeEmergency + 1), HardenedOffset | 0},
	}
	if _, err := badChange.ToHDPath(address.Regtest); !errors.Is(err, ErrInvalidHDMapping) {
		t.Fatalf("ToHDPath(bad change>ChangeEmergency) err = %v", err)
	}
}

func TestEnvelopeNewMutatorsAndVerifyOutputChangeGuards(t *testing.T) {
	kp44, err := pqc.GenerateKey(pqc.AlgMLDSA44)
	if err != nil {
		t.Fatalf("GenerateKey(44): %v", err)
	}
	kp65, err := pqc.GenerateKey(pqc.AlgMLDSA65)
	if err != nil {
		t.Fatalf("GenerateKey(65): %v", err)
	}
	spk44 := mustP2PQHScript(t, kp44)
	spk65 := mustP2PQHScript(t, kp65)
	legacySPK := makeLegacyP2PKHScript(0x42)

	baseTx := func() *txv3.Tx {
		return &txv3.Tx{
			Version: txv3.Version3,
			Inputs:  []txv3.TxIn{{PrevTxID: [32]byte{1}, PrevVout: 0, Sequence: 0xffffffff}},
			Outputs: []txv3.TxOut{{ValueKoinu: 900, ScriptPubKey: bytes.Clone(spk44)}},
		}
	}
	basePrev := func() []txv3.TxOut {
		return []txv3.TxOut{{ValueKoinu: 1000, ScriptPubKey: bytes.Clone(spk44)}}
	}

	// New() rejection paths
	t.Run("new_guards", func(t *testing.T) {
		if _, err := New("badnet", baseTx(), basePrev()); !errors.Is(err, ErrInvalidNetwork) {
			t.Fatalf("badnet err = %v", err)
		}
		if _, err := New(address.Regtest, nil, basePrev()); !errors.Is(err, txv3.ErrEmptyTx) {
			t.Fatalf("nil tx err = %v", err)
		}
		txV2 := baseTx()
		txV2.Version = 2
		if _, err := New(address.Regtest, txV2, basePrev()); !errors.Is(err, txv3.ErrInvalidVersion) {
			t.Fatalf("v2 tx err = %v", err)
		}
		cbTx := baseTx()
		cbTx.Inputs[0] = txv3.TxIn{PrevTxID: [32]byte{}, PrevVout: math.MaxUint32}
		if _, err := New(address.Regtest, cbTx, basePrev()); !errors.Is(err, txv3.ErrInvalidWitnessEntry) {
			t.Fatalf("coinbase tx err = %v", err)
		}
		emptyIn := baseTx()
		emptyIn.Inputs = nil
		if _, err := New(address.Regtest, emptyIn, nil); !errors.Is(err, txv3.ErrEmptyTx) {
			t.Fatalf("empty inputs err = %v", err)
		}
		tooManyIn := baseTx()
		tooManyIn.Inputs = make([]txv3.TxIn, MaxInputs+1)
		if _, err := New(address.Regtest, tooManyIn, make([]txv3.TxOut, MaxInputs+1)); !errors.Is(err, ErrBoundsExceeded) {
			t.Fatalf("too many inputs err = %v", err)
		}
		if _, err := New(address.Regtest, baseTx(), nil); !errors.Is(err, txv3.ErrInvalidWitnessEntry) {
			t.Fatalf("prevout len mismatch err = %v", err)
		}
		if _, err := New(address.Regtest, baseTx(), []txv3.TxOut{{ValueKoinu: -1, ScriptPubKey: spk44}}); !errors.Is(err, txv3.ErrInvalidWitnessEntry) {
			t.Fatalf("negative prevout err = %v", err)
		}
		if _, err := New(address.Regtest, baseTx(), []txv3.TxOut{{ValueKoinu: 1000, ScriptPubKey: make([]byte, MaxScriptLen+1)}}); !errors.Is(err, ErrBoundsExceeded) {
			t.Fatalf("oversized prevout spk err = %v", err)
		}
		bigSS := baseTx()
		bigSS.Inputs[0].ScriptSig = make([]byte, MaxScriptLen+1)
		if _, err := New(address.Regtest, bigSS, []txv3.TxOut{{ValueKoinu: 1000, ScriptPubKey: legacySPK}}); !errors.Is(err, ErrBoundsExceeded) {
			t.Fatalf("oversized scriptSig err = %v", err)
		}
		reservedSPK := bytes.Clone(spk44)
		reservedSPK[3] = byte(pqc.AlgFNDSA512)
		if _, err := New(address.Regtest, baseTx(), []txv3.TxOut{{ValueKoinu: 1000, ScriptPubKey: reservedSPK}}); !errors.Is(err, txv3.ErrInvalidScriptPubKey) {
			t.Fatalf("reserved alg prevout err = %v", err)
		}
		nonEmptyP2PQH := baseTx()
		nonEmptyP2PQH.Inputs[0].ScriptSig = []byte{0x51}
		if _, err := New(address.Regtest, nonEmptyP2PQH, basePrev()); !errors.Is(err, txv3.ErrNonEmptyScriptSig) {
			t.Fatalf("non-empty scriptSig on P2PQH err = %v", err)
		}
		negOut := baseTx()
		negOut.Outputs[0].ValueKoinu = -1
		if _, err := New(address.Regtest, negOut, basePrev()); !errors.Is(err, txv3.ErrInvalidWitnessEntry) {
			t.Fatalf("negative output err = %v", err)
		}
		bigOutSPK := baseTx()
		bigOutSPK.Outputs[0].ScriptPubKey = make([]byte, MaxScriptLen+1)
		if _, err := New(address.Regtest, bigOutSPK, basePrev()); !errors.Is(err, ErrBoundsExceeded) {
			t.Fatalf("oversized output spk err = %v", err)
		}
		negFee := baseTx()
		negFee.Outputs[0].ValueKoinu = 1001
		if _, err := New(address.Regtest, negFee, basePrev()); !errors.Is(err, ErrNegativeFee) {
			t.Fatalf("negative fee err = %v", err)
		}
		// Input value overflow across 3 inputs of math.MaxInt64
		ovTx := &txv3.Tx{
			Version: txv3.Version3,
			Inputs: []txv3.TxIn{
				{PrevTxID: [32]byte{1}, PrevVout: 0},
				{PrevTxID: [32]byte{2}, PrevVout: 0},
				{PrevTxID: [32]byte{3}, PrevVout: 0},
			},
			Outputs: []txv3.TxOut{{ValueKoinu: 100, ScriptPubKey: spk44}},
		}
		ovPrev := []txv3.TxOut{
			{ValueKoinu: math.MaxInt64, ScriptPubKey: spk44},
			{ValueKoinu: math.MaxInt64, ScriptPubKey: spk44},
			{ValueKoinu: math.MaxInt64, ScriptPubKey: spk44},
		}
		if _, err := New(address.Regtest, ovTx, ovPrev); !errors.Is(err, ErrValueOverflow) {
			t.Fatalf("input overflow err = %v", err)
		}
	})

	// Mutator & signer guards
	t.Run("mutators_and_verify_guards", func(t *testing.T) {
		tx := &txv3.Tx{
			Version: txv3.Version3,
			Inputs: []txv3.TxIn{
				{PrevTxID: [32]byte{1}, PrevVout: 0, Sequence: 0xffffffff},
				{PrevTxID: [32]byte{2}, PrevVout: 0, ScriptSig: []byte{0x01}, Sequence: 0xffffffff},
				{PrevTxID: [32]byte{3}, PrevVout: 0, Sequence: 0xffffffff},
			},
			Outputs: []txv3.TxOut{
				{ValueKoinu: 1000, ScriptPubKey: spk44},
				{ValueKoinu: 500, ScriptPubKey: legacySPK},
			},
		}
		prevs := []txv3.TxOut{
			{ValueKoinu: 1000, ScriptPubKey: spk44},
			{ValueKoinu: 500, ScriptPubKey: legacySPK},
			{ValueKoinu: 500, ScriptPubKey: spk65},
		}
		env, err := New(address.Regtest, tx, prevs)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		orig44 := KeyOrigin{MasterFingerprint: [4]byte{1, 2, 3, 4}, Algorithm: pqc.AlgMLDSA44, Path: []uint32{HardenedOffset | 44}}
		orig65 := KeyOrigin{MasterFingerprint: [4]byte{1, 2, 3, 4}, Algorithm: pqc.AlgMLDSA65, Path: []uint32{HardenedOffset | 44}}

		// SetInputSigHash guards
		if err := env.SetInputSigHash(-1, txv3.SigHashAll); !errors.Is(err, ErrOutOfRange) {
			t.Fatalf("SetInputSigHash(-1) err = %v", err)
		}
		if err := env.SetInputSigHash(0, 0x02); !errors.Is(err, txv3.ErrInvalidSigHashType) {
			t.Fatalf("SetInputSigHash(0x02) err = %v", err)
		}
		if err := env.SetInputSigHash(1, txv3.SigHashAll); !errors.Is(err, ErrNonP2PQHInput) {
			t.Fatalf("SetInputSigHash(legacy) err = %v", err)
		}
		if err := env.SetInputSigHash(2, txv3.SigHashSingle); !errors.Is(err, txv3.ErrMissingSingleOutput) {
			t.Fatalf("SetInputSigHash(single oob) err = %v", err)
		}

		// SetInputOrigin guards
		if err := env.SetInputOrigin(99, orig44); !errors.Is(err, ErrOutOfRange) {
			t.Fatalf("SetInputOrigin(oob) err = %v", err)
		}
		if err := env.SetInputOrigin(1, orig44); !errors.Is(err, ErrNonP2PQHInput) {
			t.Fatalf("SetInputOrigin(legacy) err = %v", err)
		}
		if err := env.SetInputOrigin(0, orig65); !errors.Is(err, ErrInvalidOrigin) {
			t.Fatalf("SetInputOrigin(alg mismatch) err = %v", err)
		}

		// SetOutputChangeOrigin & VerifyOutputChange guards
		if err := env.SetOutputChangeOrigin(-1, orig44); !errors.Is(err, ErrOutOfRange) {
			t.Fatalf("SetOutputChangeOrigin(-1) err = %v", err)
		}
		if err := env.SetOutputChangeOrigin(0, KeyOrigin{Algorithm: pqc.AlgMLDSA44}); !errors.Is(err, ErrInvalidOrigin) {
			t.Fatalf("SetOutputChangeOrigin(invalid) err = %v", err)
		}
		if err := env.SetOutputChangeOrigin(1, orig44); !errors.Is(err, ErrNonP2PQHOutput) {
			t.Fatalf("SetOutputChangeOrigin(legacy) err = %v", err)
		}
		if err := env.SetOutputChangeOrigin(0, orig65); !errors.Is(err, ErrInvalidOrigin) {
			t.Fatalf("SetOutputChangeOrigin(alg mismatch) err = %v", err)
		}
		if err := env.VerifyOutputChange(-1, kp44.PublicKey); !errors.Is(err, ErrOutOfRange) {
			t.Fatalf("VerifyOutputChange(-1) err = %v", err)
		}
		if err := env.VerifyOutputChange(0, kp44.PublicKey); !errors.Is(err, ErrChangeNotDeclared) {
			t.Fatalf("VerifyOutputChange(undeclared) err = %v", err)
		}
		if err := env.SetOutputChangeOrigin(0, orig44); err != nil {
			t.Fatalf("SetOutputChangeOrigin(valid): %v", err)
		}
		if err := env.VerifyOutputChange(0, kp44.PublicKey[:10]); !errors.Is(err, pqc.ErrInvalidKeySize) {
			t.Fatalf("VerifyOutputChange(short pk) err = %v", err)
		}

		// SignInput & SignMatching guards
		if err := env.SignInput(-1, kp44); !errors.Is(err, ErrOutOfRange) {
			t.Fatalf("SignInput(-1) err = %v", err)
		}
		if err := env.SignInput(0, nil); !errors.Is(err, pqc.ErrInvalidKeySize) {
			t.Fatalf("SignInput(nil) err = %v", err)
		}
		if n, err := env.SignMatching(); err != nil || n != 0 {
			t.Fatalf("SignMatching(empty) = (%d, %v)", n, err)
		}
		if _, err := env.SignMatching(nil); !errors.Is(err, pqc.ErrInvalidKeySize) {
			t.Fatalf("SignMatching(nil kp) err = %v", err)
		}
		if _, err := env.SignMatching(&pqc.KeyPair{Algorithm: pqc.AlgFNDSA512}); !errors.Is(err, pqc.ErrUnsupportedAlgorithm) {
			t.Fatalf("SignMatching(bad alg) err = %v", err)
		}
		if _, err := env.SignMatching(&pqc.KeyPair{Algorithm: pqc.AlgMLDSA44, PublicKey: []byte{1}}); !errors.Is(err, pqc.ErrInvalidKeySize) {
			t.Fatalf("SignMatching(short kp) err = %v", err)
		}
		unrelatedKP, _ := pqc.GenerateKey(pqc.AlgMLDSA44)
		if n, err := env.SignMatching(unrelatedKP); err != nil || n != 0 {
			t.Fatalf("SignMatching(unrelated) = (%d, %v)", n, err)
		}

		// Sign input 0, then verify SetInputSigHash rejects ErrAlreadySigned
		if err := env.SignInput(0, kp44); err != nil {
			t.Fatalf("SignInput(0): %v", err)
		}
		if err := env.SetInputSigHash(0, txv3.SigHashSingle); !errors.Is(err, ErrAlreadySigned) {
			t.Fatalf("SetInputSigHash(signed) err = %v", err)
		}

		// Finalize rejects incomplete P2PQH signatures (input 2 unsigned)
		if _, err := env.Finalize(); !errors.Is(err, ErrIncompleteSignatures) {
			t.Fatalf("Finalize(incomplete) err = %v", err)
		}
		if err := env.SignInput(2, kp65); err != nil {
			t.Fatalf("SignInput(2): %v", err)
		}
		// Finalize rejects non-P2PQH input carrying a PartialSig
		badLegacy := env.Clone()
		badLegacy.Inputs[1].PartialSig = cloneWitnessEntry(env.Inputs[0].PartialSig)
		if _, err := badLegacy.Finalize(); !errors.Is(err, ErrInvalidPartialSig) {
			t.Fatalf("Finalize(legacy partial sig) err = %v", err)
		}
		// Valid finalize succeeds
		if _, err := env.Finalize(); err != nil {
			t.Fatalf("Finalize(valid): %v", err)
		}
	})
}

func TestCombineSecurityAndConflictMatrix(t *testing.T) {
	kp0, err := pqc.GenerateKey(pqc.AlgMLDSA44)
	if err != nil {
		t.Fatalf("GenerateKey(0): %v", err)
	}
	kp1, err := pqc.GenerateKey(pqc.AlgHybridSecp256k1MLDSA44)
	if err != nil {
		t.Fatalf("GenerateKey(1): %v", err)
	}
	spk0 := mustP2PQHScript(t, kp0)
	spk1 := mustP2PQHScript(t, kp1)

	tx := &txv3.Tx{
		Version: txv3.Version3,
		Inputs: []txv3.TxIn{
			{PrevTxID: [32]byte{1}, PrevVout: 0, Sequence: 0xffffffff},
			{PrevTxID: [32]byte{2}, PrevVout: 1, Sequence: 0xffffffff},
		},
		Outputs: []txv3.TxOut{
			{ValueKoinu: 900, ScriptPubKey: spk0},
			{ValueKoinu: 900, ScriptPubKey: spk1},
		},
	}
	prevs := []txv3.TxOut{
		{ValueKoinu: 1000, ScriptPubKey: spk0},
		{ValueKoinu: 1000, ScriptPubKey: spk1},
	}
	envA, err := New(address.Regtest, tx, prevs)
	if err != nil {
		t.Fatalf("New A: %v", err)
	}
	envB := envA.Clone()

	origIn0 := KeyOrigin{MasterFingerprint: [4]byte{0xaa}, Algorithm: kp0.Algorithm, Path: []uint32{HardenedOffset | 44, HardenedOffset | 3, HardenedOffset | 0}}
	origIn1 := KeyOrigin{MasterFingerprint: [4]byte{0xbb}, Algorithm: kp1.Algorithm, Path: []uint32{HardenedOffset | 44, HardenedOffset | 3, HardenedOffset | 1}}
	origOut0 := KeyOrigin{MasterFingerprint: [4]byte{0xaa}, Algorithm: kp0.Algorithm, Path: []uint32{HardenedOffset | 44, HardenedOffset | 3, HardenedOffset | 1, HardenedOffset | 0}}

	if err := envA.SetInputOrigin(0, origIn0); err != nil {
		t.Fatalf("envA.SetInputOrigin: %v", err)
	}
	if err := envA.SignInput(0, kp0); err != nil {
		t.Fatalf("envA.SignInput: %v", err)
	}
	if err := envB.SetInputOrigin(1, origIn1); err != nil {
		t.Fatalf("envB.SetInputOrigin: %v", err)
	}
	if err := envB.SetOutputChangeOrigin(0, origOut0); err != nil {
		t.Fatalf("envB.SetOutputChangeOrigin: %v", err)
	}
	if err := envB.SignInput(1, kp1); err != nil {
		t.Fatalf("envB.SignInput: %v", err)
	}

	// Merge disjoint origins, change origins, and partial signatures + idempotent self-merge.
	merged, err := Combine(envA, envB, envA)
	if err != nil {
		t.Fatalf("Combine valid: %v", err)
	}
	if !merged.Inputs[0].Origin.Equal(&origIn0) || !merged.Inputs[1].Origin.Equal(&origIn1) || !merged.Outputs[0].ChangeOrigin.Equal(&origOut0) {
		t.Fatal("Combine lost origin or change origin metadata")
	}
	if envA.Inputs[1].PartialSig != nil || envB.Inputs[0].PartialSig != nil {
		t.Fatal("Combine mutated input envelopes")
	}
	if _, err := merged.Finalize(); err != nil {
		t.Fatalf("merged.Finalize: %v", err)
	}

	// Rejection matrix
	if _, err := Combine(); !errors.Is(err, ErrEnvelopeMismatch) {
		t.Fatalf("Combine() err = %v", err)
	}
	if _, err := Combine(envA, nil); !errors.Is(err, ErrEnvelopeMismatch) {
		t.Fatalf("Combine(nil) err = %v", err)
	}

	envMain, _ := New(address.Mainnet, tx, prevs)
	if _, err := Combine(envA, envMain); !errors.Is(err, ErrEnvelopeMismatch) {
		t.Fatalf("Combine(different network) err = %v", err)
	}

	txDiff := envA.UnsignedTx()
	txDiff.LockTime = 999
	envDiffID, _ := New(address.Regtest, txDiff, prevs)
	if _, err := Combine(envA, envDiffID); !errors.Is(err, ErrEnvelopeMismatch) {
		t.Fatalf("Combine(different EnvelopeID) err = %v", err)
	}

	envDiffSH := envA.Clone()
	if err := envDiffSH.SetInputSigHash(1, txv3.SigHashSingle); err != nil {
		t.Fatalf("SetInputSigHash: %v", err)
	}
	if _, err := Combine(envA, envDiffSH); !errors.Is(err, ErrEnvelopeMismatch) {
		t.Fatalf("Combine(different sighash) err = %v", err)
	}

	// Conflicting input origin
	envConflictInOrig := envA.Clone()
	envConflictInOrig.Inputs[0].Origin.Path[2] = HardenedOffset | 99
	if _, err := Combine(envA, envConflictInOrig); !errors.Is(err, ErrConflictingOrigin) {
		t.Fatalf("Combine(conflicting input origin) err = %v", err)
	}

	// Conflicting output change origin
	envConflictOutOrig := envB.Clone()
	envConflictOutOrig.Outputs[0].ChangeOrigin.Path[3] = HardenedOffset | 99
	if _, err := Combine(envB, envConflictOutOrig); !errors.Is(err, ErrConflictingOrigin) {
		t.Fatalf("Combine(conflicting output change origin) err = %v", err)
	}

	// Tampered partial sig in base or secondary envelope must fail verification during Combine
	envTamperedSig := envA.Clone()
	envTamperedSig.Inputs[0].PartialSig.Signature[0] ^= 0x01
	if _, err := Combine(envTamperedSig, envB); !errors.Is(err, ErrInvalidPartialSig) {
		t.Fatalf("Combine(tampered base sig) err = %v", err)
	}
	if _, err := Combine(envB, envTamperedSig); !errors.Is(err, ErrInvalidPartialSig) {
		t.Fatalf("Combine(tampered other sig) err = %v", err)
	}
}

func TestMarshalUnmarshalWireAndBase64Rejections(t *testing.T) {
	kp, err := pqc.GenerateKey(pqc.AlgMLDSA44)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	spk := mustP2PQHScript(t, kp)
	legacySPK := makeLegacyP2PKHScript(0x77)

	tx := &txv3.Tx{
		Version: txv3.Version3,
		Inputs: []txv3.TxIn{
			{PrevTxID: [32]byte{0x11}, PrevVout: 0, Sequence: 0xffffffff},
			{PrevTxID: [32]byte{0x22}, PrevVout: 1, ScriptSig: []byte{0x01, 0x02}, Sequence: 0xffffffff},
		},
		Outputs: []txv3.TxOut{{ValueKoinu: 1900, ScriptPubKey: spk}},
	}
	prevs := []txv3.TxOut{
		{ValueKoinu: 1000, ScriptPubKey: spk},
		{ValueKoinu: 1000, ScriptPubKey: legacySPK},
	}
	env, err := New(address.Testnet, tx, prevs)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	orig := KeyOrigin{MasterFingerprint: [4]byte{1, 2, 3, 4}, Algorithm: kp.Algorithm, Path: []uint32{HardenedOffset | 44}}
	if err := env.SetInputOrigin(0, orig); err != nil {
		t.Fatalf("SetInputOrigin: %v", err)
	}
	if err := env.SetOutputChangeOrigin(0, orig); err != nil {
		t.Fatalf("SetOutputChangeOrigin: %v", err)
	}
	if err := env.SignInput(0, kp); err != nil {
		t.Fatalf("SignInput: %v", err)
	}

	raw, err := env.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}

	// Base64 round-trip & negative guards
	b64, err := env.MarshalBase64()
	if err != nil {
		t.Fatalf("MarshalBase64: %v", err)
	}
	if _, err := UnmarshalBase64(b64); err != nil {
		t.Fatalf("UnmarshalBase64(valid): %v", err)
	}
	if _, err := UnmarshalBase64("%%%not-base64%%%"); err == nil {
		t.Fatal("UnmarshalBase64 accepted invalid base64")
	}
	if _, err := UnmarshalBase64(strings.Repeat("A", base64.StdEncoding.EncodedLen(MaxEnvelopeBytes)+4)); !errors.Is(err, ErrBoundsExceeded) {
		t.Fatalf("UnmarshalBase64(oversized) err = %v", err)
	}

	// MarshalBinary guards on mutated internal fields
	t.Run("marshal_guards", func(t *testing.T) {
		badNet := env.Clone()
		badNet.Network = "invalid"
		if _, err := badNet.MarshalBinary(); !errors.Is(err, ErrInvalidNetwork) {
			t.Fatalf("bad network err = %v", err)
		}
		if _, err := badNet.MarshalBase64(); !errors.Is(err, ErrInvalidNetwork) {
			t.Fatalf("bad network base64 err = %v", err)
		}

		noIn := env.Clone()
		noIn.Inputs = nil
		if _, err := noIn.MarshalBinary(); !errors.Is(err, ErrBoundsExceeded) {
			t.Fatalf("no inputs err = %v", err)
		}

		negPrev := env.Clone()
		negPrev.Inputs[0].Prevout.ValueKoinu = -1
		if _, err := negPrev.MarshalBinary(); !errors.Is(err, txv3.ErrInvalidWitnessEntry) {
			t.Fatalf("neg prevout err = %v", err)
		}

		bigPrevSPK := env.Clone()
		bigPrevSPK.Inputs[0].Prevout.ScriptPubKey = make([]byte, MaxScriptLen+1)
		if _, err := bigPrevSPK.MarshalBinary(); !errors.Is(err, ErrBoundsExceeded) {
			t.Fatalf("oversized prevout spk err = %v", err)
		}

		badSH := env.Clone()
		badSH.Inputs[0].SigHashType = 0x02
		if _, err := badSH.MarshalBinary(); !errors.Is(err, txv3.ErrInvalidSigHashType) {
			t.Fatalf("bad sighash err = %v", err)
		}

		badOrig := env.Clone()
		badOrig.Inputs[0].Origin.Path = []uint32{1} // non-hardened
		if _, err := badOrig.MarshalBinary(); !errors.Is(err, ErrNonHardenedPath) {
			t.Fatalf("non-hardened input origin err = %v", err)
		}

		badOutOrig := env.Clone()
		badOutOrig.Outputs[0].ChangeOrigin.Path = nil
		if _, err := badOutOrig.MarshalBinary(); !errors.Is(err, ErrInvalidOrigin) {
			t.Fatalf("empty output origin err = %v", err)
		}

		badPSAlg := env.Clone()
		badPSAlg.Inputs[0].PartialSig.AlgID = pqc.AlgFNDSA512
		if _, err := badPSAlg.MarshalBinary(); !errors.Is(err, pqc.ErrUnsupportedAlgorithm) {
			t.Fatalf("bad partial sig alg err = %v", err)
		}

		badPSLen := env.Clone()
		badPSLen.Inputs[0].PartialSig.Signature = badPSLen.Inputs[0].PartialSig.Signature[:5]
		if _, err := badPSLen.MarshalBinary(); !errors.Is(err, ErrInvalidPartialSig) {
			t.Fatalf("bad partial sig len err = %v", err)
		}
	})

	// UnmarshalBinary wire-level attack cases
	t.Run("unmarshal_wire_rejections", func(t *testing.T) {
		if _, err := UnmarshalBinary(make([]byte, MaxEnvelopeBytes+1)); !errors.Is(err, ErrBoundsExceeded) {
			t.Fatalf("oversized raw err = %v", err)
		}
		if _, err := UnmarshalBinary([]byte("DPQ")); !errors.Is(err, ErrInvalidMagic) {
			t.Fatalf("short magic err = %v", err)
		}
		badMagic := bytes.Clone(raw)
		badMagic[0] = 'X'
		if _, err := UnmarshalBinary(badMagic); !errors.Is(err, ErrInvalidMagic) {
			t.Fatalf("bad magic err = %v", err)
		}
		badVer := bytes.Clone(raw)
		badVer[4] = 0x02
		if _, err := UnmarshalBinary(badVer); !errors.Is(err, ErrUnsupportedVersion) {
			t.Fatalf("bad ver err = %v", err)
		}
		badNet := bytes.Clone(raw)
		badNet[5] = 0x09
		if _, err := UnmarshalBinary(badNet); !errors.Is(err, ErrInvalidNetwork) {
			t.Fatalf("bad net err = %v", err)
		}
		if _, err := UnmarshalBinary(append(bytes.Clone(raw), 0x00)); !errors.Is(err, ErrTrailingBytes) {
			t.Fatalf("trailing byte err = %v", err)
		}

		// Truncation sweep across header, stripped tx, prevouts, origin, partial sig, and footer.
		for _, cut := range []int{0, 6, 7, 12, 40, 120, 160, 200, len(raw) - 20, len(raw) - 1} {
			if _, err := UnmarshalBinary(raw[:cut]); err == nil {
				t.Fatalf("UnmarshalBinary(raw[:%d]) succeeded, want error", cut)
			}
		}

		// Zero txLen
		zeroTx := []byte{'D', 'P', 'Q', 'P', FormatVersion, netIDRegtest, 0x00}
		if _, err := UnmarshalBinary(zeroTx); !errors.Is(err, txv3.ErrEmptyTx) {
			t.Fatalf("zero txLen err = %v", err)
		}

		// Malformed stripped TxV3 inside deserializeStrippedTxV3
		if _, err := deserializeStrippedTxV3([]byte{2, 0, 0, 0}); !errors.Is(err, txv3.ErrInvalidVersion) {
			t.Fatalf("stripped v2 err = %v", err)
		}
		if _, err := deserializeStrippedTxV3([]byte{3, 0, 0, 0, 0}); !errors.Is(err, ErrBoundsExceeded) {
			t.Fatalf("stripped 0 inputs err = %v", err)
		}
		strippedValid, err := tx.SerializeStripped()
		if err != nil {
			t.Fatalf("SerializeStripped: %v", err)
		}
		if _, err := deserializeStrippedTxV3(append(bytes.Clone(strippedValid), 0x00)); !errors.Is(err, ErrTrailingBytes) {
			t.Fatalf("stripped trailing err = %v", err)
		}
		// Negative output inside stripped tx
		var negStripped bytes.Buffer
		_ = binary.Write(&negStripped, binary.LittleEndian, txv3.Version3)
		negStripped.WriteByte(1)             // 1 in
		negStripped.Write(make([]byte, 36))  // prevtxid+vout
		negStripped.WriteByte(0)             // scriptSig len
		negStripped.Write(make([]byte, 4))   // seq
		negStripped.WriteByte(1)             // 1 out
		_ = binary.Write(&negStripped, binary.LittleEndian, int64(-1))
		negStripped.WriteByte(0)
		negStripped.Write(make([]byte, 4))
		if _, err := deserializeStrippedTxV3(negStripped.Bytes()); !errors.Is(err, txv3.ErrInvalidWitnessEntry) {
			t.Fatalf("stripped negative output err = %v", err)
		}

		// Malformed KeyOrigin bytes via readKeyOrigin
		if _, err := readKeyOrigin(bytes.NewReader([]byte{1, 2, 3, 4, byte(pqc.AlgMLDSA44), 0})); !errors.Is(err, ErrInvalidOrigin) {
			t.Fatalf("readKeyOrigin(depth=0) err = %v", err)
		}
		if _, err := readKeyOrigin(bytes.NewReader([]byte{1, 2, 3, 4, byte(pqc.AlgMLDSA44), MaxPathDepth + 1})); !errors.Is(err, ErrInvalidOrigin) {
			t.Fatalf("readKeyOrigin(depth>max) err = %v", err)
		}
		var nonHardenedRaw bytes.Buffer
		nonHardenedRaw.Write([]byte{1, 2, 3, 4, byte(pqc.AlgMLDSA44), 1})
		_ = binary.Write(&nonHardenedRaw, binary.LittleEndian, uint32(7))
		if _, err := readKeyOrigin(bytes.NewReader(nonHardenedRaw.Bytes())); !errors.Is(err, ErrNonHardenedPath) {
			t.Fatalf("readKeyOrigin(non-hardened) err = %v", err)
		}

		// Non-P2PQH input with non-default sighash on wire must be rejected.
		nonDefaultLegacy := env.Clone()
		nonDefaultLegacy.Inputs[1].SigHashType = txv3.SigHashSingle
		rawLegacyBadSH, err := nonDefaultLegacy.MarshalBinary()
		if err != nil {
			t.Fatalf("MarshalBinary(legacy bad sh): %v", err)
		}
		if _, err := UnmarshalBinary(rawLegacyBadSH); !errors.Is(err, ErrNonP2PQHInput) {
			t.Fatalf("UnmarshalBinary(legacy non-ALL sighash) err = %v", err)
		}
	})
}
