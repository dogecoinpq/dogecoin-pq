package psbtpq

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/hd"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
	"github.com/dogecoinpq/dogecoin-pq/pkg/recovery"
	"github.com/dogecoinpq/dogecoin-pq/pkg/txv3"
)

func mustP2PQHScript(t *testing.T, kp *pqc.KeyPair) []byte {
	t.Helper()
	h, err := address.PubKeyHash(kp.Algorithm, kp.PublicKey)
	if err != nil {
		t.Fatalf("PubKeyHash: %v", err)
	}
	spk, err := txv3.P2PQHScriptPubKey(kp.Algorithm, h)
	if err != nil {
		t.Fatalf("P2PQHScriptPubKey: %v", err)
	}
	return spk
}

func makeLegacyP2PKHScript(tag byte) []byte {
	spk := make([]byte, 25)
	spk[0] = 0x76 // OP_DUP
	spk[1] = 0xa9 // OP_HASH160
	spk[2] = 0x14 // 20 bytes
	for i := 3; i < 23; i++ {
		spk[i] = tag
	}
	spk[23] = 0x88 // OP_EQUALVERIFY
	spk[24] = 0xac // OP_CHECKSIG
	return spk
}

func TestAirGappedLifecycleAllAlgorithms(t *testing.T) {
	for _, alg := range pqc.Supported() {
		spec, _ := pqc.SpecOf(alg)
		t.Run(spec.Name, func(t *testing.T) {
			inKey, err := pqc.GenerateKey(alg)
			if err != nil {
				t.Fatalf("GenerateKey(in): %v", err)
			}
			destKey, err := pqc.GenerateKey(alg)
			if err != nil {
				t.Fatalf("GenerateKey(dest): %v", err)
			}
			changeKey, err := pqc.GenerateKey(alg)
			if err != nil {
				t.Fatalf("GenerateKey(change): %v", err)
			}

			tx := &txv3.Tx{
				Version: txv3.Version3,
				Inputs: []txv3.TxIn{
					{PrevTxID: [32]byte{0x11}, PrevVout: 0, Sequence: 0xffffffff},
				},
				Outputs: []txv3.TxOut{
					{ValueKoinu: 70_000_000_000, ScriptPubKey: mustP2PQHScript(t, destKey)},
					{ValueKoinu: 29_900_000_000, ScriptPubKey: mustP2PQHScript(t, changeKey)},
				},
				LockTime: 123456,
			}
			prevouts := []txv3.TxOut{
				{ValueKoinu: 100_000_000_000, ScriptPubKey: mustP2PQHScript(t, inKey)},
			}

			env, err := New(address.Regtest, tx, prevouts)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			if err := env.SetInputOrigin(0, KeyOrigin{
				MasterFingerprint: [4]byte{0xde, 0xad, 0xbe, 0xef},
				Algorithm:         alg,
				Path:              []uint32{HardenedOffset | 44, HardenedOffset | 3, HardenedOffset | 0, HardenedOffset | 0, HardenedOffset | 0},
			}); err != nil {
				t.Fatalf("SetInputOrigin: %v", err)
			}
			if err := env.SetOutputChangeOrigin(1, KeyOrigin{
				MasterFingerprint: [4]byte{0xde, 0xad, 0xbe, 0xef},
				Algorithm:         alg,
				Path:              []uint32{HardenedOffset | 44, HardenedOffset | 3, HardenedOffset | 0, HardenedOffset | 1, HardenedOffset | 0},
			}); err != nil {
				t.Fatalf("SetOutputChangeOrigin: %v", err)
			}

			unsignedID, err := env.EnvelopeID()
			if err != nil {
				t.Fatalf("EnvelopeID: %v", err)
			}

			// Transfer unsigned envelope over air-gap (base64 + binary round-trip).
			b64, err := env.MarshalBase64()
			if err != nil {
				t.Fatalf("MarshalBase64: %v", err)
			}
			signerEnv, err := UnmarshalBase64(b64)
			if err != nil {
				t.Fatalf("UnmarshalBase64: %v", err)
			}

			// Hardware signer inspects exact fee conservatively before change verification.
			sum, err := signerEnv.Inspect()
			if err != nil {
				t.Fatalf("Inspect: %v", err)
			}
			if sum.EnvelopeID != unsignedID || sum.TotalInputKoinu != 100_000_000_000 ||
				sum.TotalOutputKoinu != 99_900_000_000 || sum.FeeKoinu != 100_000_000 ||
				sum.VerifiedChangeKoinu != 0 ||
				sum.UnverifiedDeclaredChangeKoinu != 29_900_000_000 ||
				sum.ExternalOutputKoinu != 99_900_000_000 ||
				sum.AllP2PQHInputsSigned || sum.UnsignedCount != 1 ||
				sum.LegacyVerificationOutstanding || sum.Outputs[1].ChangeVerified {
				t.Fatalf("unexpected conservative unsigned summary: %+v", sum)
			}
			wantDestAddr, _ := address.EncodeP2PQH(address.Regtest, alg, destKey.PublicKey)
			wantChangeAddr, _ := address.EncodeP2PQH(address.Regtest, alg, changeKey.PublicKey)
			if sum.Outputs[0].Address != wantDestAddr || sum.Outputs[1].Address != wantChangeAddr {
				t.Fatalf("summary addresses mismatch: got (%q, %q), want (%q, %q)",
					sum.Outputs[0].Address, sum.Outputs[1].Address, wantDestAddr, wantChangeAddr)
			}
			if err := signerEnv.VerifyOutputChange(1, changeKey.PublicKey); err != nil {
				t.Fatalf("VerifyOutputChange(valid): %v", err)
			}
			if err := signerEnv.VerifyOutputChange(1, destKey.PublicKey); !errors.Is(err, ErrChangeMismatch) {
				t.Fatalf("expected ErrChangeMismatch for wrong pubkey, got %v", err)
			}
			verifiedSum, err := signerEnv.InspectVerified(map[int][]byte{1: changeKey.PublicKey})
			if err != nil {
				t.Fatalf("InspectVerified: %v", err)
			}
			if verifiedSum.VerifiedChangeKoinu != 29_900_000_000 ||
				verifiedSum.UnverifiedDeclaredChangeKoinu != 0 ||
				verifiedSum.ExternalOutputKoinu != 70_000_000_000 ||
				!verifiedSum.Outputs[1].ChangeVerified {
				t.Fatalf("unexpected verified summary: %+v", verifiedSum)
			}
			if _, err := signerEnv.InspectVerified(map[int][]byte{1: destKey.PublicKey}); !errors.Is(err, ErrChangeMismatch) {
				t.Fatalf("expected ErrChangeMismatch from InspectVerified(wrong key), got %v", err)
			}

			// Air-gapped signer signs input 0.
			if err := signerEnv.SignInput(0, inKey); err != nil {
				t.Fatalf("SignInput: %v", err)
			}
			signedID, err := signerEnv.EnvelopeID()
			if err != nil || signedID != unsignedID {
				t.Fatalf("EnvelopeID changed after signing: %x != %x (%v)", signedID, unsignedID, err)
			}

			// Return signed envelope over air-gap.
			signedWire, err := signerEnv.MarshalBinary()
			if err != nil {
				t.Fatalf("MarshalBinary(signed): %v", err)
			}
			hostEnv, err := UnmarshalBinary(signedWire)
			if err != nil {
				t.Fatalf("UnmarshalBinary(signed): %v", err)
			}
			hostSum, err := hostEnv.Inspect()
			if err != nil || !hostSum.AllP2PQHInputsSigned || hostSum.SignedCount != 1 || hostSum.UnsignedCount != 0 || hostSum.LegacyVerificationOutstanding {
				t.Fatalf("unexpected signed summary: %+v (%v)", hostSum, err)
			}

			finalTx, err := hostEnv.Finalize()
			if err != nil {
				t.Fatalf("Finalize: %v", err)
			}
			fullBytes, err := finalTx.SerializeFull()
			if err != nil {
				t.Fatalf("SerializeFull: %v", err)
			}
			if len(fullBytes) != hostSum.EstimatedWireBytes {
				t.Fatalf("EstimatedWireBytes=%d != actual SerializeFull len=%d", hostSum.EstimatedWireBytes, len(fullBytes))
			}
			decoded, err := txv3.DeserializeFull(fullBytes)
			if err != nil {
				t.Fatalf("DeserializeFull: %v", err)
			}
			if err := txv3.VerifyAllP2PQHInputs(decoded, prevouts, address.Regtest); err != nil {
				t.Fatalf("VerifyAllP2PQHInputs: %v", err)
			}
		})
	}
}

func TestMultiPartyCombineAndMixedLegacyInput(t *testing.T) {
	hybridKey, err := pqc.GenerateKey(pqc.AlgHybridSecp256k1MLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	mldsaKey, err := pqc.GenerateKey(pqc.AlgMLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	destKey, err := pqc.GenerateKey(pqc.AlgHybridSecp256k1MLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	legacyScriptSig := []byte{0x47, 0x30, 0x44, 0x02, 0x20} // placeholder non-empty legacy scriptSig
	legacyPrevSpk := makeLegacyP2PKHScript(0xab)
	legacyChangeSpk := makeLegacyP2PKHScript(0xcd)

	tx := &txv3.Tx{
		Version: txv3.Version3,
		Inputs: []txv3.TxIn{
			{PrevTxID: [32]byte{0x01}, PrevVout: 0, Sequence: 0xffffffff},
			{PrevTxID: [32]byte{0x02}, PrevVout: 1, Sequence: 0xfffffffe},
			{PrevTxID: [32]byte{0x03}, PrevVout: 2, ScriptSig: legacyScriptSig, Sequence: 0xffffffff},
		},
		Outputs: []txv3.TxOut{
			{ValueKoinu: 180_000_000_000, ScriptPubKey: mustP2PQHScript(t, destKey)},
			{ValueKoinu: 19_500_000_000, ScriptPubKey: legacyChangeSpk},
		},
		LockTime: 900000,
	}
	prevouts := []txv3.TxOut{
		{ValueKoinu: 100_000_000_000, ScriptPubKey: mustP2PQHScript(t, hybridKey)},
		{ValueKoinu: 80_000_000_000, ScriptPubKey: mustP2PQHScript(t, mldsaKey)},
		{ValueKoinu: 20_000_000_000, ScriptPubKey: legacyPrevSpk},
	}

	base, err := New(address.Mainnet, tx, prevouts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := base.SetInputSigHash(1, txv3.SigHashSingleAnyoneCanPay); err != nil {
		t.Fatalf("SetInputSigHash: %v", err)
	}

	// Signer A receives unsigned copy, signs only input 0 (Hybrid 0x11).
	envA := base.Clone()
	if err := envA.SetInputOrigin(0, KeyOrigin{
		MasterFingerprint: [4]byte{1, 2, 3, 4},
		Algorithm:         pqc.AlgHybridSecp256k1MLDSA44,
		Path:              []uint32{HardenedOffset | 44, HardenedOffset | 3, HardenedOffset | 0},
	}); err != nil {
		t.Fatal(err)
	}
	nA, err := envA.SignMatching(hybridKey)
	if err != nil || nA != 1 {
		t.Fatalf("SignMatching(A): n=%d err=%v", nA, err)
	}

	// Signer B receives unsigned copy, signs only input 1 (ML-DSA-44).
	envB := base.Clone()
	if err := envB.SetInputOrigin(1, KeyOrigin{
		MasterFingerprint: [4]byte{5, 6, 7, 8},
		Algorithm:         pqc.AlgMLDSA44,
		Path:              []uint32{HardenedOffset | 44, HardenedOffset | 3, HardenedOffset | 1},
	}); err != nil {
		t.Fatal(err)
	}
	nB, err := envB.SignMatching(mldsaKey)
	if err != nil || nB != 1 {
		t.Fatalf("SignMatching(B): n=%d err=%v", nB, err)
	}

	// Neither partial envelope alone can finalize.
	if _, err := envA.Finalize(); !errors.Is(err, ErrIncompleteSignatures) {
		t.Fatalf("expected ErrIncompleteSignatures on envA, got %v", err)
	}
	if _, err := envB.Finalize(); !errors.Is(err, ErrIncompleteSignatures) {
		t.Fatalf("expected ErrIncompleteSignatures on envB, got %v", err)
	}

	// Round-trip both partial envelopes over wire before combining.
	rawA, err := envA.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	rawB, err := envB.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	decA, err := UnmarshalBinary(rawA)
	if err != nil {
		t.Fatal(err)
	}
	decB, err := UnmarshalBinary(rawB)
	if err != nil {
		t.Fatal(err)
	}

	combined, err := Combine(decA, decB)
	if err != nil {
		t.Fatalf("Combine: %v", err)
	}
	// Idempotent combine with duplicate identical signatures must succeed.
	combinedAgain, err := Combine(combined, decA, decB)
	if err != nil {
		t.Fatalf("Combine(idempotent): %v", err)
	}

	sum, err := combinedAgain.Inspect()
	if err != nil {
		t.Fatal(err)
	}
	if !sum.AllP2PQHInputsSigned || sum.P2PQHInputCount != 2 || sum.LegacyInputCount != 1 ||
		!sum.LegacyVerificationOutstanding || sum.SignedCount != 2 || sum.FeeKoinu != 500_000_000 {
		t.Fatalf("unexpected combined summary: %+v", sum)
	}
	if !sum.Inputs[2].IsLegacyOrOther || !sum.Outputs[1].IsLegacyOrOther {
		t.Fatalf("expected legacy flags on input 2 and output 1: %+v %+v", sum.Inputs[2], sum.Outputs[1])
	}

	finalTx, err := combinedAgain.Finalize()
	if err != nil {
		t.Fatalf("Finalize: %v", err)
	}
	if finalTx.Witnesses[2].Type != txv3.WitnessEmpty {
		t.Fatalf("expected WitnessEmpty on legacy input 2, got 0x%02x", finalTx.Witnesses[2].Type)
	}
	if !bytes.Equal(finalTx.Inputs[2].ScriptSig, legacyScriptSig) {
		t.Fatal("legacy input scriptSig was altered during Finalize")
	}
	if err := txv3.VerifyAllP2PQHInputs(finalTx, prevouts, address.Mainnet); err != nil {
		t.Fatalf("VerifyAllP2PQHInputs: %v", err)
	}
}

func TestNegativeValidationAndTamperRejection(t *testing.T) {
	kp, err := pqc.GenerateKey(pqc.AlgHybridSecp256k1MLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	otherKp, err := pqc.GenerateKey(pqc.AlgHybridSecp256k1MLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	spk := mustP2PQHScript(t, kp)
	destSpk := mustP2PQHScript(t, otherKp)

	mkTx := func(outVal int64) *txv3.Tx {
		return &txv3.Tx{
			Version: txv3.Version3,
			Inputs:  []txv3.TxIn{{PrevTxID: [32]byte{0x42}, PrevVout: 0, Sequence: 0xffffffff}},
			Outputs: []txv3.TxOut{{ValueKoinu: outVal, ScriptPubKey: bytes.Clone(destSpk)}},
		}
	}
	prevs := []txv3.TxOut{{ValueKoinu: 10_000, ScriptPubKey: bytes.Clone(spk)}}

	// 1. Negative fee / value overflow / negative value / non-v3 / coinbase / non-empty scriptSig.
	if _, err := New(address.Mainnet, mkTx(10_001), prevs); !errors.Is(err, ErrNegativeFee) {
		t.Fatalf("expected ErrNegativeFee, got %v", err)
	}
	if _, err := New(address.Mainnet, mkTx(-1), prevs); err == nil {
		t.Fatal("expected error for negative output")
	}
	badPrevs := []txv3.TxOut{{ValueKoinu: -5, ScriptPubKey: spk}}
	if _, err := New(address.Mainnet, mkTx(0), badPrevs); err == nil {
		t.Fatal("expected error for negative prevout")
	}
	overflowTx := &txv3.Tx{
		Version: txv3.Version3,
		Inputs: []txv3.TxIn{
			{PrevTxID: [32]byte{1}, PrevVout: 0},
			{PrevTxID: [32]byte{2}, PrevVout: 0},
			{PrevTxID: [32]byte{3}, PrevVout: 0},
		},
		Outputs: []txv3.TxOut{{ValueKoinu: 1, ScriptPubKey: destSpk}},
	}
	overflowPrevs := []txv3.TxOut{
		{ValueKoinu: math.MaxInt64, ScriptPubKey: spk},
		{ValueKoinu: math.MaxInt64, ScriptPubKey: spk},
		{ValueKoinu: 5, ScriptPubKey: spk},
	}
	if _, err := New(address.Mainnet, overflowTx, overflowPrevs); !errors.Is(err, ErrValueOverflow) {
		t.Fatalf("expected ErrValueOverflow, got %v", err)
	}
	v2Tx := mkTx(9_000)
	v2Tx.Version = 2
	if _, err := New(address.Mainnet, v2Tx, prevs); !errors.Is(err, txv3.ErrInvalidVersion) {
		t.Fatalf("expected ErrInvalidVersion, got %v", err)
	}
	cbTx := &txv3.Tx{
		Version: txv3.Version3,
		Inputs:  []txv3.TxIn{{PrevTxID: [32]byte{}, PrevVout: math.MaxUint32}},
		Outputs: []txv3.TxOut{{ValueKoinu: 1000, ScriptPubKey: destSpk}},
	}
	if _, err := New(address.Mainnet, cbTx, prevs); err == nil {
		t.Fatal("expected error for coinbase tx")
	}
	dirtyScriptSigTx := mkTx(9_000)
	dirtyScriptSigTx.Inputs[0].ScriptSig = []byte{0x01}
	if _, err := New(address.Mainnet, dirtyScriptSigTx, prevs); !errors.Is(err, txv3.ErrNonEmptyScriptSig) {
		t.Fatalf("expected ErrNonEmptyScriptSig, got %v", err)
	}
	reservedSpk := bytes.Clone(spk)
	reservedSpk[3] = byte(pqc.AlgFNDSA512) // reserved 0x04
	if _, err := New(address.Mainnet, mkTx(9_000), []txv3.TxOut{{ValueKoinu: 10_000, ScriptPubKey: reservedSpk}}); !errors.Is(err, txv3.ErrInvalidScriptPubKey) {
		t.Fatalf("expected ErrInvalidScriptPubKey for reserved alg, got %v", err)
	}

	// 2. Caller mutation isolation after New.
	srcTx := mkTx(9_000)
	srcPrevs := []txv3.TxOut{{ValueKoinu: 10_000, ScriptPubKey: bytes.Clone(spk)}}
	env, err := New(address.Mainnet, srcTx, srcPrevs)
	if err != nil {
		t.Fatal(err)
	}
	origID, _ := env.EnvelopeID()
	srcTx.Outputs[0].ValueKoinu = 1
	srcPrevs[0].ValueKoinu = 999_999
	afterID, _ := env.EnvelopeID()
	if origID != afterID {
		t.Fatal("caller mutation corrupted envelope state")
	}

	// 3. Derivation path & origin negative checks.
	if err := env.SetInputOrigin(0, KeyOrigin{
		Algorithm: pqc.AlgHybridSecp256k1MLDSA44,
		Path:      []uint32{HardenedOffset | 44, 3}, // non-hardened!
	}); !errors.Is(err, ErrNonHardenedPath) {
		t.Fatalf("expected ErrNonHardenedPath, got %v", err)
	}
	if err := env.SetInputOrigin(0, KeyOrigin{
		Algorithm: pqc.AlgMLDSA44, // mismatch against Hybrid 0x11 prevout
		Path:      []uint32{HardenedOffset | 44},
	}); !errors.Is(err, ErrInvalidOrigin) {
		t.Fatalf("expected ErrInvalidOrigin for alg mismatch, got %v", err)
	}
	if err := env.VerifyOutputChange(0, otherKp.PublicKey); !errors.Is(err, ErrChangeNotDeclared) {
		t.Fatalf("expected ErrChangeNotDeclared, got %v", err)
	}

	// 4. Sign with wrong key must fail atomically.
	if err := env.SignInput(0, otherKp); !errors.Is(err, txv3.ErrPubKeyHashMismatch) {
		t.Fatalf("expected ErrPubKeyHashMismatch for wrong key, got %v", err)
	}
	if env.Inputs[0].PartialSig != nil {
		t.Fatal("failed SignInput mutated PartialSig")
	}

	// Sign validly and test sighash lock & binary tamper detection.
	if err := env.SignInput(0, kp); err != nil {
		t.Fatal(err)
	}
	if err := env.SetInputSigHash(0, txv3.SigHashAllAnyoneCanPay); !errors.Is(err, ErrAlreadySigned) {
		t.Fatalf("expected ErrAlreadySigned, got %v", err)
	}

	wire, err := env.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}

	// 5. Wire tamper tests.
	badMagic := bytes.Clone(wire)
	badMagic[0] ^= 0xff
	if _, err := UnmarshalBinary(badMagic); !errors.Is(err, ErrInvalidMagic) {
		t.Fatalf("expected ErrInvalidMagic, got %v", err)
	}
	badVer := bytes.Clone(wire)
	badVer[4] = 0x02
	if _, err := UnmarshalBinary(badVer); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("expected ErrUnsupportedVersion, got %v", err)
	}
	badNet := bytes.Clone(wire)
	badNet[5] = 0x99
	if _, err := UnmarshalBinary(badNet); !errors.Is(err, ErrInvalidNetwork) {
		t.Fatalf("expected ErrInvalidNetwork, got %v", err)
	}
	// Cross-network replay: flipping network byte from mainnet (0x00) to testnet (0x01) must fail sig verify!
	replayNet := bytes.Clone(wire)
	replayNet[5] = netIDTestnet
	if _, err := UnmarshalBinary(replayNet); !errors.Is(err, ErrInvalidPartialSig) {
		t.Fatalf("expected ErrInvalidPartialSig on cross-network replay, got %v", err)
	}
	// Trailing byte rejected.
	if _, err := UnmarshalBinary(append(bytes.Clone(wire), 0x00)); !errors.Is(err, ErrTrailingBytes) {
		t.Fatalf("expected ErrTrailingBytes, got %v", err)
	}
	// Truncated payload rejected.
	if _, err := UnmarshalBinary(wire[:len(wire)-1]); err == nil {
		t.Fatal("expected error for truncated envelope")
	}
	// Oversized payload rejected.
	if _, err := UnmarshalBinary(make([]byte, MaxEnvelopeBytes+1)); !errors.Is(err, ErrBoundsExceeded) {
		t.Fatalf("expected ErrBoundsExceeded, got %v", err)
	}
	// Flip 1 bit inside the ML-DSA-44 signature tail (last few bytes before output records).
	tamperedMLDSA := bytes.Clone(wire)
	tamperedMLDSA[len(tamperedMLDSA)-3] ^= 0x01
	if _, err := UnmarshalBinary(tamperedMLDSA); !errors.Is(err, ErrInvalidPartialSig) {
		t.Fatalf("expected ErrInvalidPartialSig for tampered ML-DSA component, got %v", err)
	}
	// Flip 1 bit inside the Hybrid 0x11 ECDSA component (start of signature payload).
	sigPos := bytes.Index(wire, env.Inputs[0].PartialSig.Signature[:32])
	if sigPos < 0 {
		t.Fatal("could not locate signature bytes in wire")
	}
	tamperedECDSA := bytes.Clone(wire)
	tamperedECDSA[sigPos+4] ^= 0x01
	if _, err := UnmarshalBinary(tamperedECDSA); !errors.Is(err, ErrInvalidPartialSig) {
		t.Fatalf("expected ErrInvalidPartialSig for tampered Hybrid ECDSA component, got %v", err)
	}
	// Tampering prevout amount by 1 koinu invalidates partial signature on decode.
	tamperedAmt := bytes.Clone(wire)
	// Locate 10_000 (0x2710) little-endian right after unsigned_tx.
	stripped, _ := env.UnsignedTx().SerializeStripped()
	prevValOffset := 6 + compactSizeLen(uint64(len(stripped))) + len(stripped)
	tamperedAmt[prevValOffset] ^= 0x01 // changes 10000 -> 10001
	if _, err := UnmarshalBinary(tamperedAmt); !errors.Is(err, ErrInvalidPartialSig) {
		t.Fatalf("expected ErrInvalidPartialSig when prevout amount is tampered, got %v", err)
	}

	// 6. Combine mismatch & conflict checks.
	otherNetEnv, err := New(address.Testnet, mkTx(9_000), prevs)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Combine(env, otherNetEnv); !errors.Is(err, ErrEnvelopeMismatch) {
		t.Fatalf("expected ErrEnvelopeMismatch across networks, got %v", err)
	}
	diffPrevEnv, err := New(address.Mainnet, mkTx(9_000), []txv3.TxOut{{ValueKoinu: 10_001, ScriptPubKey: spk}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Combine(env, diffPrevEnv); !errors.Is(err, ErrEnvelopeMismatch) {
		t.Fatalf("expected ErrEnvelopeMismatch for different prevout amount, got %v", err)
	}
	diffSigHashEnv, err := New(address.Mainnet, mkTx(9_000), prevs)
	if err != nil {
		t.Fatal(err)
	}
	if err := diffSigHashEnv.SetInputSigHash(0, txv3.SigHashAllAnyoneCanPay); err != nil {
		t.Fatal(err)
	}
	if _, err := Combine(env, diffSigHashEnv); !errors.Is(err, ErrEnvelopeMismatch) {
		t.Fatalf("expected ErrEnvelopeMismatch for different sighash, got %v", err)
	}
	originA := env.Clone()
	originB := env.Clone()
	_ = originA.SetInputOrigin(0, KeyOrigin{MasterFingerprint: [4]byte{1, 1, 1, 1}, Algorithm: pqc.AlgHybridSecp256k1MLDSA44, Path: []uint32{HardenedOffset | 44}})
	_ = originB.SetInputOrigin(0, KeyOrigin{MasterFingerprint: [4]byte{2, 2, 2, 2}, Algorithm: pqc.AlgHybridSecp256k1MLDSA44, Path: []uint32{HardenedOffset | 44}})
	if _, err := Combine(originA, originB); !errors.Is(err, ErrConflictingOrigin) {
		t.Fatalf("expected ErrConflictingOrigin, got %v", err)
	}
}

func TestDeterministicVectors(t *testing.T) {
	type jsonOrigin struct {
		MasterFingerprintHex string   `json:"master_fingerprint_hex"`
		AlgID                byte     `json:"alg_id"`
		Path                 []uint32 `json:"path"`
	}
	type vectorFile struct {
		Schema  string `json:"schema"`
		Network string `json:"network"`
		Inputs  []struct {
			PrevTxIDWireHex        string      `json:"prev_txid_wire_hex"`
			PrevVout               uint32      `json:"prev_vout"`
			Sequence               uint32      `json:"sequence"`
			PrevoutValueKoinu      int64       `json:"prevout_value_koinu"`
			PrevoutScriptPubKeyHex string      `json:"prevout_script_pubkey_hex"`
			SigHashType            byte        `json:"sighash_type"`
			Origin                 *jsonOrigin `json:"origin"`
		} `json:"inputs"`
		Outputs []struct {
			ValueKoinu      int64       `json:"value_koinu"`
			ScriptPubKeyHex string      `json:"script_pubkey_hex"`
			ChangeOrigin    *jsonOrigin `json:"change_origin"`
		} `json:"outputs"`
		LockTime uint32 `json:"locktime"`
		Expected struct {
			EnvelopeIDHex       string `json:"envelope_id_hex"`
			UnsignedWireBytes   int    `json:"unsigned_wire_bytes"`
			UnsignedWireHex     string `json:"unsigned_wire_hex"`
			UnsignedBase64      string `json:"unsigned_base64"`
			TotalInputKoinu                 uint64 `json:"total_input_koinu"`
			TotalOutputKoinu                uint64 `json:"total_output_koinu"`
			FeeKoinu                        uint64 `json:"fee_koinu"`
			UnverifiedDeclaredChangeKoinu   uint64 `json:"unverified_declared_change_koinu"`
			ConservativeExternalOutputKoinu uint64 `json:"conservative_external_output_koinu"`
		} `json:"expected"`
	}

	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "psbt_pq_v1.json"))
	if err != nil {
		t.Fatalf("read vectors/psbt_pq_v1.json: %v", err)
	}
	var vf vectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parse vectors/psbt_pq_v1.json: %v", err)
	}

	tx := &txv3.Tx{
		Version:  txv3.Version3,
		Inputs:   make([]txv3.TxIn, len(vf.Inputs)),
		Outputs:  make([]txv3.TxOut, len(vf.Outputs)),
		LockTime: vf.LockTime,
	}
	prevouts := make([]txv3.TxOut, len(vf.Inputs))
	for i, in := range vf.Inputs {
		idBytes, err := hex.DecodeString(in.PrevTxIDWireHex)
		if err != nil || len(idBytes) != 32 {
			t.Fatalf("bad input %d prev_txid", i)
		}
		spk, err := hex.DecodeString(in.PrevoutScriptPubKeyHex)
		if err != nil {
			t.Fatalf("bad input %d prevout_spk", i)
		}
		var prevID [32]byte
		copy(prevID[:], idBytes)
		tx.Inputs[i] = txv3.TxIn{PrevTxID: prevID, PrevVout: in.PrevVout, Sequence: in.Sequence}
		prevouts[i] = txv3.TxOut{ValueKoinu: in.PrevoutValueKoinu, ScriptPubKey: spk}
	}
	for i, out := range vf.Outputs {
		spk, err := hex.DecodeString(out.ScriptPubKeyHex)
		if err != nil {
			t.Fatalf("bad output %d spk", i)
		}
		tx.Outputs[i] = txv3.TxOut{ValueKoinu: out.ValueKoinu, ScriptPubKey: spk}
	}

	env, err := New(address.Network(vf.Network), tx, prevouts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	parseOrigin := func(jo *jsonOrigin) KeyOrigin {
		fpBytes, err := hex.DecodeString(jo.MasterFingerprintHex)
		if err != nil || len(fpBytes) != 4 {
			t.Fatalf("bad fingerprint %q", jo.MasterFingerprintHex)
		}
		var fp [4]byte
		copy(fp[:], fpBytes)
		return KeyOrigin{MasterFingerprint: fp, Algorithm: pqc.AlgorithmID(jo.AlgID), Path: jo.Path}
	}
	for i, in := range vf.Inputs {
		if err := env.SetInputSigHash(i, txv3.SigHashType(in.SigHashType)); err != nil {
			t.Fatalf("SetInputSigHash(%d): %v", i, err)
		}
		if in.Origin != nil {
			if err := env.SetInputOrigin(i, parseOrigin(in.Origin)); err != nil {
				t.Fatalf("SetInputOrigin(%d): %v", i, err)
			}
		}
	}
	for i, out := range vf.Outputs {
		if out.ChangeOrigin != nil {
			if err := env.SetOutputChangeOrigin(i, parseOrigin(out.ChangeOrigin)); err != nil {
				t.Fatalf("SetOutputChangeOrigin(%d): %v", i, err)
			}
		}
	}

	envID, err := env.EnvelopeID()
	if err != nil {
		t.Fatalf("EnvelopeID: %v", err)
	}
	if hex.EncodeToString(envID[:]) != vf.Expected.EnvelopeIDHex {
		t.Fatalf("EnvelopeID=%x, want %s", envID, vf.Expected.EnvelopeIDHex)
	}

	wire, err := env.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	if len(wire) != vf.Expected.UnsignedWireBytes {
		t.Fatalf("wire bytes=%d, want %d", len(wire), vf.Expected.UnsignedWireBytes)
	}
	if hex.EncodeToString(wire) != vf.Expected.UnsignedWireHex {
		t.Fatalf("wire hex mismatch:\n got: %x\nwant: %s", wire, vf.Expected.UnsignedWireHex)
	}
	b64, err := env.MarshalBase64()
	if err != nil {
		t.Fatalf("MarshalBase64: %v", err)
	}
	if b64 != vf.Expected.UnsignedBase64 {
		t.Fatalf("base64 mismatch:\n got: %s\nwant: %s", b64, vf.Expected.UnsignedBase64)
	}

	// Decode from vector hex and verify Inspect summary matches byte-for-byte.
	decoded, err := UnmarshalBase64(vf.Expected.UnsignedBase64)
	if err != nil {
		t.Fatalf("UnmarshalBase64: %v", err)
	}
	sum, err := decoded.Inspect()
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if sum.TotalInputKoinu != vf.Expected.TotalInputKoinu ||
		sum.TotalOutputKoinu != vf.Expected.TotalOutputKoinu ||
		sum.FeeKoinu != vf.Expected.FeeKoinu ||
		sum.VerifiedChangeKoinu != 0 ||
		sum.UnverifiedDeclaredChangeKoinu != vf.Expected.UnverifiedDeclaredChangeKoinu ||
		sum.ExternalOutputKoinu != vf.Expected.ConservativeExternalOutputKoinu {
		t.Fatalf("summary mismatch: %+v", sum)
	}
}

func TestDIP0005OriginMappingAndRecoveryInterop(t *testing.T) {
	// 1. Boundary & negative checks for DIP-PQ-0005 <-> DIP-PQ-0006 origin mapping.
	fp := [4]byte{0xaa, 0xbb, 0xcc, 0xdd}
	maxPath := hd.Path{
		Network:   address.Regtest,
		Algorithm: pqc.AlgHybridSecp256k1MLDSA44,
		Account:   MaxRepresentableHDIndex,
		Change:    hd.ChangeEmergency,
		Index:     MaxRepresentableHDIndex,
	}
	origMax, err := OriginFromHDPath(fp, maxPath)
	if err != nil {
		t.Fatalf("OriginFromHDPath(max representable): %v", err)
	}
	gotMax, err := origMax.ToHDPath(address.Regtest)
	if err != nil || gotMax != maxPath {
		t.Fatalf("ToHDPath(max) = (%+v, %v), want %+v", gotMax, err, maxPath)
	}

	// Non-representable values (>= 0x80000000) MUST be rejected.
	for _, bad := range []hd.Path{
		{Network: address.Regtest, Algorithm: pqc.AlgMLDSA44, Account: HardenedOffset, Change: 0, Index: 0},
		{Network: address.Regtest, Algorithm: pqc.AlgMLDSA44, Account: 0, Change: 0, Index: HardenedOffset},
		{Network: address.Regtest, Algorithm: pqc.AlgMLDSA44, Account: math.MaxUint32, Change: 0, Index: 0},
	} {
		if _, err := OriginFromHDPath(fp, bad); !errors.Is(err, ErrNonRepresentablePath) {
			t.Fatalf("OriginFromHDPath(%+v) err = %v, want ErrNonRepresentablePath", bad, err)
		}
	}
	// Non-canonical prefix / depth / change role MUST be rejected by ToHDPath.
	for _, badOrig := range []KeyOrigin{
		{MasterFingerprint: fp, Algorithm: pqc.AlgMLDSA44, Path: []uint32{HardenedOffset | 49, HardenedOffset | 3, HardenedOffset | 0, HardenedOffset | 0, HardenedOffset | 0}},
		{MasterFingerprint: fp, Algorithm: pqc.AlgMLDSA44, Path: []uint32{HardenedOffset | 44, HardenedOffset | 3, HardenedOffset | 0, HardenedOffset | 0}},
		{MasterFingerprint: fp, Algorithm: pqc.AlgMLDSA44, Path: []uint32{HardenedOffset | 44, HardenedOffset | 3, HardenedOffset | 0, HardenedOffset | 3, HardenedOffset | 0}},
	} {
		if _, err := badOrig.ToHDPath(address.Regtest); !errors.Is(err, ErrInvalidHDMapping) {
			t.Fatalf("ToHDPath(%+v) err = %v, want ErrInvalidHDMapping", badOrig, err)
		}
	}

	// 2. End-to-end interoperability with pkg/recovery encrypted snapshot restore:
	//    generate account -> compute public AccountFingerprint -> retire original wallet ->
	//    watch-only host constructs PSBT-PQ with OriginFromHDPath ->
	//    air-gapped signer restores wallet, decodes origins via ToHDPath, verifies change,
	//    signs, and finalizes offline.
	plan := recovery.Plan{
		Network:   address.Regtest,
		Profile:   recovery.P2PQH,
		Algorithm: pqc.AlgHybridSecp256k1MLDSA44,
		Account:   7,
		Counts:    [3]uint32{3, 2, 0},
	}
	w, snapshot, recKey, err := recovery.Generate(plan)
	if err != nil {
		t.Fatalf("recovery.Generate: %v", err)
	}
	defer clear(recKey)

	_, slot0KP, err := w.P2PQHKey(hd.ChangeExternal, 0)
	if err != nil {
		t.Fatal(err)
	}
	acctFP, err := AccountFingerprint(plan.Network, plan.Algorithm, plan.Account, slot0KP.PublicKey)
	clear(slot0KP.PrivateKey)
	if err != nil {
		t.Fatalf("AccountFingerprint: %v", err)
	}

	inAddr, inKP0, err := w.P2PQHKey(hd.ChangeExternal, 2)
	if err != nil {
		t.Fatal(err)
	}
	clear(inKP0.PrivateKey)
	chgAddr, chgKP0, err := w.P2PQHKey(hd.ChangeInternal, 1)
	if err != nil {
		t.Fatal(err)
	}
	clear(chgKP0.PrivateKey)
	w.Close() // Retire original wallet completely before watch-only construction.

	destKP, err := pqc.GenerateKey(pqc.AlgHybridSecp256k1MLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	clear(destKP.PrivateKey)

	inSpk, _, err := txv3.ScriptPubKeyFromAddress(inAddr)
	if err != nil {
		t.Fatal(err)
	}
	chgSpk, _, err := txv3.ScriptPubKeyFromAddress(chgAddr)
	if err != nil {
		t.Fatal(err)
	}
	destSpk := mustP2PQHScript(t, destKP)

	tx := &txv3.Tx{
		Version: txv3.Version3,
		Inputs:  []txv3.TxIn{{PrevTxID: [32]byte{0x77}, PrevVout: 0, Sequence: 0xffffffff}},
		Outputs: []txv3.TxOut{
			{ValueKoinu: 120_000_000_000, ScriptPubKey: destSpk},
			{ValueKoinu: 79_900_000_000, ScriptPubKey: chgSpk},
		},
	}
	prevouts := []txv3.TxOut{{ValueKoinu: 200_000_000_000, ScriptPubKey: inSpk}}

	env, err := New(address.Regtest, tx, prevouts)
	if err != nil {
		t.Fatal(err)
	}
	inOrigin, err := OriginFromHDPath(acctFP, hd.Path{Network: address.Regtest, Algorithm: plan.Algorithm, Account: 7, Change: hd.ChangeExternal, Index: 2})
	if err != nil {
		t.Fatal(err)
	}
	chgOrigin, err := OriginFromHDPath(acctFP, hd.Path{Network: address.Regtest, Algorithm: plan.Algorithm, Account: 7, Change: hd.ChangeInternal, Index: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := env.SetInputOrigin(0, inOrigin); err != nil {
		t.Fatal(err)
	}
	if err := env.SetOutputChangeOrigin(1, chgOrigin); err != nil {
		t.Fatal(err)
	}

	wire, err := env.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}

	// Air-gapped signer restores wallet independently and derives solely from decoded KeyOrigin paths.
	restored, err := recovery.Restore(snapshot, recKey, address.Regtest)
	if err != nil {
		t.Fatalf("recovery.Restore: %v", err)
	}
	defer restored.Close()

	_, rSlot0, err := restored.P2PQHKey(hd.ChangeExternal, 0)
	if err != nil {
		t.Fatal(err)
	}
	restoredFP, err := AccountFingerprint(restored.Plan().Network, restored.Plan().Algorithm, restored.Plan().Account, rSlot0.PublicKey)
	clear(rSlot0.PrivateKey)
	if err != nil || restoredFP != acctFP {
		t.Fatalf("restored AccountFingerprint=%x != %x (%v)", restoredFP, acctFP, err)
	}

	signerEnv, err := UnmarshalBinary(wire)
	if err != nil {
		t.Fatal(err)
	}
	// Conservative display before verifying change output:
	unverifiedSum, err := signerEnv.Inspect()
	if err != nil {
		t.Fatal(err)
	}
	if unverifiedSum.ExternalOutputKoinu != 199_900_000_000 || unverifiedSum.VerifiedChangeKoinu != 0 || unverifiedSum.UnverifiedDeclaredChangeKoinu != 79_900_000_000 {
		t.Fatalf("unverified display was not conservative: %+v", unverifiedSum)
	}

	// Decode origin paths back into DIP-PQ-0005 hd.Path without any external hint.
	decInPath, err := signerEnv.Inputs[0].Origin.ToHDPath(signerEnv.Network)
	if err != nil {
		t.Fatalf("ToHDPath(input): %v", err)
	}
	decChgPath, err := signerEnv.Outputs[1].ChangeOrigin.ToHDPath(signerEnv.Network)
	if err != nil {
		t.Fatalf("ToHDPath(change): %v", err)
	}
	if decInPath.Account != 7 || decInPath.Change != hd.ChangeExternal || decInPath.Index != 2 ||
		decChgPath.Account != 7 || decChgPath.Change != hd.ChangeInternal || decChgPath.Index != 1 {
		t.Fatalf("unexpected decoded HD paths: in=%+v chg=%+v", decInPath, decChgPath)
	}

	_, derivedChgKP, err := restored.P2PQHKey(decChgPath.Change, decChgPath.Index)
	if err != nil {
		t.Fatal(err)
	}
	clear(derivedChgKP.PrivateKey)

	verifiedSum, err := signerEnv.InspectVerified(map[int][]byte{1: derivedChgKP.PublicKey})
	if err != nil {
		t.Fatalf("InspectVerified: %v", err)
	}
	if verifiedSum.ExternalOutputKoinu != 120_000_000_000 || verifiedSum.VerifiedChangeKoinu != 79_900_000_000 ||
		verifiedSum.UnverifiedDeclaredChangeKoinu != 0 || verifiedSum.FeeKoinu != 100_000_000 {
		t.Fatalf("unexpected verified display summary: %+v", verifiedSum)
	}

	_, derivedInKP, err := restored.P2PQHKey(decInPath.Change, decInPath.Index)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(derivedInKP.PrivateKey)
	if err := signerEnv.SignInput(0, derivedInKP); err != nil {
		t.Fatalf("SignInput(restored): %v", err)
	}
	finalTx, err := signerEnv.Finalize()
	if err != nil {
		t.Fatalf("Finalize: %v", err)
	}
	if err := txv3.VerifyAllP2PQHInputs(finalTx, prevouts, address.Regtest); err != nil {
		t.Fatalf("VerifyAllP2PQHInputs: %v", err)
	}
}

func TestSigHashScopeDisplayAllFourModes(t *testing.T) {
	keys := make([]*pqc.KeyPair, 4)
	prevouts := make([]txv3.TxOut, 4)
	inputs := make([]txv3.TxIn, 4)
	outputs := make([]txv3.TxOut, 4)
	for i := range keys {
		kp, err := pqc.GenerateKey(pqc.AlgMLDSA44)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { clear(kp.PrivateKey) })
		keys[i] = kp
		spk := mustP2PQHScript(t, kp)
		prevouts[i] = txv3.TxOut{ValueKoinu: 10_000_000_000, ScriptPubKey: spk}
		inputs[i] = txv3.TxIn{PrevTxID: [32]byte{byte(i + 1)}, PrevVout: uint32(i), Sequence: 0xffffffff}
		outputs[i] = txv3.TxOut{ValueKoinu: 4_500_000_000, ScriptPubKey: spk}
	}

	// 1. Single-mode envelopes for each of the 4 allowed DIP-PQ-0003 sighash modes.
	cases := []struct {
		name           string
		mode           txv3.SigHashType
		wantAllIn      bool
		wantAllOut     bool
		wantRestricted bool
		wantFeeBound   bool
	}{
		{"sighash_all", txv3.SigHashAll, true, true, false, true},
		{"sighash_single", txv3.SigHashSingle, true, false, true, false},
		{"sighash_all_acp", txv3.SigHashAllAnyoneCanPay, false, true, true, false},
		{"sighash_single_acp", txv3.SigHashSingleAnyoneCanPay, false, false, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tx := &txv3.Tx{
				Version: txv3.Version3,
				Inputs:  inputs[:1],
				Outputs: outputs[:2],
			}
			env, err := New(address.Regtest, tx, prevouts[:1])
			if err != nil {
				t.Fatal(err)
			}
			if err := env.SetInputSigHash(0, tc.mode); err != nil {
				t.Fatal(err)
			}
			sum, err := env.Inspect()
			if err != nil {
				t.Fatal(err)
			}
			in := sum.Inputs[0]
			if in.CommitsAllInputs != tc.wantAllIn ||
				in.CommitsAllOutputs != tc.wantAllOut ||
				in.RestrictedSigHashScope != tc.wantRestricted ||
				sum.HasRestrictedSigHash != tc.wantRestricted ||
				sum.EnvelopeFeeBoundByAllP2PQH != tc.wantFeeBound ||
				in.SigHashScopeLabel == "" {
				t.Fatalf("mode 0x%02x display mismatch: summary=%+v input=%+v", byte(tc.mode), sum, in)
			}
			if err := env.SignInput(0, keys[0]); err != nil {
				t.Fatalf("SignInput(0x%02x): %v", byte(tc.mode), err)
			}
			finalTx, err := env.Finalize()
			if err != nil {
				t.Fatalf("Finalize(0x%02x): %v", byte(tc.mode), err)
			}
			if err := txv3.VerifyAllP2PQHInputs(finalTx, prevouts[:1], address.Regtest); err != nil {
				t.Fatalf("VerifyAllP2PQHInputs(0x%02x): %v", byte(tc.mode), err)
			}
		})
	}

	// 2. Mixed 4-input envelope combining all 4 modes at once:
	//    HasRestrictedSigHash MUST be true and EnvelopeFeeBoundByAllP2PQH MUST be false.
	mixedTx := &txv3.Tx{Version: txv3.Version3, Inputs: inputs, Outputs: outputs}
	mixedEnv, err := New(address.Regtest, mixedTx, prevouts)
	if err != nil {
		t.Fatal(err)
	}
	modes := []txv3.SigHashType{
		txv3.SigHashAll,
		txv3.SigHashSingle,
		txv3.SigHashAllAnyoneCanPay,
		txv3.SigHashSingleAnyoneCanPay,
	}
	for i, mode := range modes {
		if err := mixedEnv.SetInputSigHash(i, mode); err != nil {
			t.Fatal(err)
		}
	}
	mixedSum, err := mixedEnv.Inspect()
	if err != nil {
		t.Fatal(err)
	}
	if !mixedSum.HasRestrictedSigHash || mixedSum.EnvelopeFeeBoundByAllP2PQH {
		t.Fatalf("mixed 4-mode envelope must flag restricted sighash: %+v", mixedSum)
	}
	if mixedSum.Inputs[0].RestrictedSigHashScope ||
		!mixedSum.Inputs[1].RestrictedSigHashScope ||
		!mixedSum.Inputs[2].RestrictedSigHashScope ||
		!mixedSum.Inputs[3].RestrictedSigHashScope {
		t.Fatalf("unexpected per-input restricted flags: %+v", mixedSum.Inputs)
	}
	n, err := mixedEnv.SignMatching(keys...)
	if err != nil || n != 4 {
		t.Fatalf("SignMatching(4 modes): n=%d err=%v", n, err)
	}
	wire, err := mixedEnv.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	dec, err := UnmarshalBinary(wire)
	if err != nil {
		t.Fatal(err)
	}
	finalMixed, err := dec.Finalize()
	if err != nil {
		t.Fatal(err)
	}
	if err := txv3.VerifyAllP2PQHInputs(finalMixed, prevouts, address.Regtest); err != nil {
		t.Fatal(err)
	}

	// 3. Direct mutation of exported InputRecord.SigHashType must still be rejected by Inspect.
	mutBadMode := mixedEnv.Clone()
	mutBadMode.Inputs[0].SigHashType = txv3.SigHashType(0x99)
	if _, err := mutBadMode.Inspect(); !errors.Is(err, txv3.ErrInvalidSigHashType) {
		t.Fatalf("expected ErrInvalidSigHashType on direct invalid sighash mutation, got %v", err)
	}
	singleMissingTx := &txv3.Tx{Version: txv3.Version3, Inputs: inputs[:2], Outputs: outputs[:1]}
	mutSingle, err := New(address.Regtest, singleMissingTx, prevouts[:2])
	if err != nil {
		t.Fatal(err)
	}
	mutSingle.Inputs[1].SigHashType = txv3.SigHashSingle
	if _, err := mutSingle.Inspect(); !errors.Is(err, txv3.ErrMissingSingleOutput) {
		t.Fatalf("expected ErrMissingSingleOutput on direct SIGHASH_SINGLE mutation, got %v", err)
	}
}
