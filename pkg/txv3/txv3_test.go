package txv3

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex.DecodeString(%q): %v", s, err)
	}
	return b
}

func TestTxV3EndToEndAllAlgorithmsAndNonMalleability(t *testing.T) {
	for _, alg := range pqc.Supported() {
		spec, err := pqc.SpecOf(alg)
		if err != nil {
			t.Fatalf("SpecOf(0x%02x): %v", byte(alg), err)
		}
		t.Run(spec.Name, func(t *testing.T) {
			kp, err := pqc.GenerateKey(alg)
			if err != nil {
				t.Fatalf("GenerateKey: %v", err)
			}
			addr, err := address.EncodeP2PQH(address.Regtest, alg, kp.PublicKey)
			if err != nil {
				t.Fatalf("EncodeP2PQH: %v", err)
			}
			spk, _, err := ScriptPubKeyFromAddress(addr)
			if err != nil {
				t.Fatalf("ScriptPubKeyFromAddress: %v", err)
			}

			var prevTxID [32]byte
			prevTxID[0] = 0x42
			prevouts := []TxOut{{ValueKoinu: 500_000_000, ScriptPubKey: spk}}
			tx := &Tx{
				Version: Version3,
				Inputs: []TxIn{{
					PrevTxID: prevTxID,
					PrevVout: 0,
					Sequence: 0xffffffff,
				}},
				Outputs: []TxOut{
					{ValueKoinu: 400_000_000, ScriptPubKey: spk},
					{ValueKoinu: 99_000_000, ScriptPubKey: spk},
				},
				LockTime: 100,
			}

			if err := SignP2PQHInput(tx, prevouts, 0, address.Regtest, SigHashAll, kp); err != nil {
				t.Fatalf("SignP2PQHInput: %v", err)
			}
			if err := tx.CheckStandardLimits(); err != nil {
				t.Fatalf("CheckStandardLimits: %v", err)
			}

			full, err := tx.SerializeFull()
			if err != nil {
				t.Fatalf("SerializeFull: %v", err)
			}
			decoded, err := DeserializeFull(full)
			if err != nil {
				t.Fatalf("DeserializeFull: %v", err)
			}
			if err := VerifyP2PQHInput(decoded, prevouts, 0, address.Regtest); err != nil {
				t.Fatalf("VerifyP2PQHInput: %v", err)
			}

			// Cross-network replay must fail
			if err := VerifyP2PQHInput(decoded, prevouts, 0, address.Mainnet); !errors.Is(err, ErrSignatureVerifyFail) {
				t.Fatalf("cross-network verify err = %v, want ErrSignatureVerifyFail", err)
			}

			// Tampered spent amount must fail (anti-fee-overpayment guarantee)
			badPrevouts := []TxOut{{ValueKoinu: 500_000_001, ScriptPubKey: spk}}
			if err := VerifyP2PQHInput(decoded, badPrevouts, 0, address.Regtest); !errors.Is(err, ErrSignatureVerifyFail) {
				t.Fatalf("tampered prevout amount err = %v, want ErrSignatureVerifyFail", err)
			}

			// TxID non-malleability: mutating PQ signature preserves TxID but changes WTxID
			txid1, err := decoded.TxID()
			if err != nil {
				t.Fatalf("TxID: %v", err)
			}
			wtxid1, err := decoded.WTxID()
			if err != nil {
				t.Fatalf("WTxID: %v", err)
			}
			decoded.Witnesses[0].Signature[0] ^= 0xff
			txid2, _ := decoded.TxID()
			wtxid2, _ := decoded.WTxID()
			if txid1 != txid2 {
				t.Fatal("TxID changed when PQ witness signature was mutated")
			}
			if wtxid1 == wtxid2 {
				t.Fatal("WTxID did not change when PQ witness signature was mutated")
			}
		})
	}
}

func TestAntiBloatAndConsensusRejectionCases(t *testing.T) {
	kp, err := pqc.GenerateKey(pqc.AlgMLDSA44)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pkHash, _ := address.PubKeyHash(kp.Algorithm, kp.PublicKey)
	spk, _ := P2PQHScriptPubKey(kp.Algorithm, pkHash)
	prevouts := []TxOut{{ValueKoinu: 1000, ScriptPubKey: spk}}

	tx := &Tx{
		Version: Version3,
		Inputs:  []TxIn{{PrevTxID: [32]byte{1}, PrevVout: 0, Sequence: 0xffffffff}},
		Outputs: []TxOut{{ValueKoinu: 900, ScriptPubKey: spk}},
	}
	if err := SignP2PQHInput(tx, prevouts, 0, address.Mainnet, SigHashAll, kp); err != nil {
		t.Fatalf("SignP2PQHInput: %v", err)
	}
	full, err := tx.SerializeFull()
	if err != nil {
		t.Fatalf("SerializeFull: %v", err)
	}

	// 1. Trailing bytes after nLockTime must fail
	if _, err := DeserializeFull(append(bytes.Clone(full), 0x00)); !errors.Is(err, ErrTrailingBytes) {
		t.Fatalf("trailing bytes err = %v, want ErrTrailingBytes", err)
	}

	// 2. Wrong flag (0x01 Bitcoin SegWit instead of 0x02 DIP-PQ-0003) must fail
	badFlag := bytes.Clone(full)
	badFlag[5] = 0x01
	if _, err := DeserializeFull(badFlag); !errors.Is(err, ErrInvalidMarkerFlag) {
		t.Fatalf("wrong flag err = %v, want ErrInvalidMarkerFlag", err)
	}

	// 3. Reserved witness entry type (0x02) must fail
	reservedTx := *tx
	reservedTx.Witnesses = []PQWitnessEntry{{Type: 0x02}}
	if _, err := reservedTx.SerializeFull(); !errors.Is(err, ErrReservedWitnessType) {
		t.Fatalf("reserved witness type err = %v, want ErrReservedWitnessType", err)
	}

	// 4. Coinbase 0xFE witness nonce on non-coinbase input must fail
	nonceMisuse := *tx
	nonceMisuse.Witnesses = []PQWitnessEntry{{Type: WitnessCoinbaseNonce, Nonce: [32]byte{7}}}
	if _, err := nonceMisuse.SerializeFull(); !errors.Is(err, ErrCoinbaseNonceMisuse) {
		t.Fatalf("coinbase nonce misuse err = %v, want ErrCoinbaseNonceMisuse", err)
	}

	// 5. Non-empty scriptSig on P2PQH input must fail verification
	nonEmptySig := *tx
	nonEmptySig.Inputs = []TxIn{{PrevTxID: [32]byte{1}, PrevVout: 0, ScriptSig: []byte{0x51}, Sequence: 0xffffffff}}
	if err := VerifyP2PQHInput(&nonEmptySig, prevouts, 0, address.Mainnet); !errors.Is(err, ErrNonEmptyScriptSig) {
		t.Fatalf("non-empty scriptSig err = %v, want ErrNonEmptyScriptSig", err)
	}

	if _, err := nonEmptySig.SerializeFull(); !errors.Is(err, ErrNonEmptyScriptSig) {
		t.Fatalf("unexpected encoder result: %v", err)
	}
	// 6. Non-minimal CompactSize (0xfd 0x01 0x00 for input count 1) must fail
	nonMin := make([]byte, 0, len(full)+2)
	nonMin = append(nonMin, full[:6]...)
	nonMin = append(nonMin, 0xfd, 0x01, 0x00)
	nonMin = append(nonMin, full[7:]...)
	if _, err := DeserializeFull(nonMin); !errors.Is(err, ErrNonMinimalCompact) {
		t.Fatalf("non-minimal CompactSize err = %v, want ErrNonMinimalCompact", err)
	}

	// 7. SIGHASH_SINGLE with missing matching output index must fail
	txTwoInOneOut := &Tx{
		Version: Version3,
		Inputs: []TxIn{
			{PrevTxID: [32]byte{1}, PrevVout: 0, Sequence: 0xffffffff},
			{PrevTxID: [32]byte{2}, PrevVout: 0, Sequence: 0xffffffff},
		},
		Outputs: []TxOut{{ValueKoinu: 500, ScriptPubKey: spk}},
	}
	twoPrevouts := []TxOut{{ValueKoinu: 1000, ScriptPubKey: spk}, {ValueKoinu: 1000, ScriptPubKey: spk}}
	if _, err := PQSigHash(txTwoInOneOut, twoPrevouts, 1, SigHashSingle, pqc.AlgMLDSA44); !errors.Is(err, ErrMissingSingleOutput) {
		t.Fatalf("missing SINGLE output err = %v, want ErrMissingSingleOutput", err)
	}
}

func TestBlockV3CoinbaseWitnessCommitmentAndBudgets(t *testing.T) {
	kp, err := pqc.GenerateKey(pqc.AlgHybridSecp256k1MLDSA44)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pkHash, _ := address.PubKeyHash(kp.Algorithm, kp.PublicKey)
	spk, _ := P2PQHScriptPubKey(kp.Algorithm, pkHash)
	prevouts := []TxOut{{ValueKoinu: 10_000_000_000, ScriptPubKey: spk}}

	spend := &Tx{
		Version: Version3,
		Inputs:  []TxIn{{PrevTxID: [32]byte{0x99}, PrevVout: 0, Sequence: 0xffffffff}},
		Outputs: []TxOut{{ValueKoinu: 9_900_000_000, ScriptPubKey: spk}},
	}
	if err := SignP2PQHInput(spend, prevouts, 0, address.Regtest, SigHashAll, kp); err != nil {
		t.Fatalf("SignP2PQHInput: %v", err)
	}
	spendWTxID, err := spend.WTxID()
	if err != nil {
		t.Fatalf("spend WTxID: %v", err)
	}

	nonce := [32]byte{0x42}
	root := ComputeWitnessMerkleRoot([][32]byte{{}, spendWTxID})
	commitScript := BuildCoinbaseCommitmentScript(root, nonce)

	coinbase := &Tx{
		Version: Version3,
		Inputs: []TxIn{{
			PrevTxID:  [32]byte{},
			PrevVout:  math.MaxUint32,
			ScriptSig: []byte{0x01, 0x01}, // block height 1
			Sequence:  0xffffffff,
		}},
		Outputs: []TxOut{
			{ValueKoinu: 1_000_000_000_000, ScriptPubKey: spk},
			{ValueKoinu: 0, ScriptPubKey: commitScript},
		},
		Witnesses: []PQWitnessEntry{{Type: WitnessCoinbaseNonce, Nonce: nonce}},
	}

	// Valid block must pass
	if err := ValidateBlockV3([]*Tx{coinbase, spend}); err != nil {
		t.Fatalf("ValidateBlockV3 valid: %v", err)
	}

	// Verify a real input separately. Reuse only its serialized size below,
	// where the block checker deliberately has no UTXO or uniqueness checks.
	if err := VerifyAllP2PQHInputs(spend, prevouts, address.Regtest); err != nil {
		t.Fatal(err)
	}
	weight, base, _, err := spend.Weight()
	if err != nil {
		t.Fatal(err)
	}
	cbWeight, cbBase, _, err := coinbase.Weight()
	if err != nil {
		t.Fatal(err)
	}
	ops, err := spend.PQSigOps()
	if err != nil || ops != 2 {
		t.Fatalf("hybrid cost = %d, %v", ops, err)
	}
	n := (MaxBlockWeight - cbWeight) / weight
	if cbBase+(n+1)*base > MaxBlockBaseBytes || (n+1)*ops > MaxBlockPQSigOps {
		t.Fatal("fixture no longer isolates the weight ceiling")
	}
	txs := []*Tx{coinbase}
	ids := [][32]byte{{}}
	for i := 0; i < n; i++ {
		txs = append(txs, spend)
		ids = append(ids, spendWTxID)
	}
	coinbase.Outputs[1].ScriptPubKey = BuildCoinbaseCommitmentScript(ComputeWitnessMerkleRoot(ids), nonce)
	if err := ValidateBlockV3(txs); err != nil {
		t.Fatal(err)
	}
	coinbase.Outputs[1].ScriptPubKey = BuildCoinbaseCommitmentScript(ComputeWitnessMerkleRoot(append(ids, spendWTxID)), nonce)
	if err := ValidateBlockV3(append(txs, spend)); !errors.Is(err, ErrLimitsExceeded) {
		t.Fatalf("overweight aggregate: %v", err)
	}
	coinbase.Outputs[1].ScriptPubKey = commitScript

	// Round-trip coinbase serialization with 0xFE nonce
	cbRaw, err := coinbase.SerializeFull()
	if err != nil {
		t.Fatalf("coinbase SerializeFull: %v", err)
	}
	cbDec, err := DeserializeFull(cbRaw)
	if err != nil {
		t.Fatalf("coinbase DeserializeFull: %v", err)
	}
	if cbDec.Witnesses[0].Type != WitnessCoinbaseNonce || cbDec.Witnesses[0].Nonce != nonce {
		t.Fatalf("coinbase nonce round-trip mismatch: %+v", cbDec.Witnesses[0])
	}

	emptyCB := *coinbase
	emptyCB.Witnesses = []PQWitnessEntry{{Type: WitnessEmpty}}
	if _, err := emptyCB.SerializeFull(); !errors.Is(err, ErrCoinbaseNonceMisuse) {
		t.Fatalf("missing nonce on encode: %v", err)
	}
	emptyRaw := append(bytes.Clone(cbRaw[:len(cbRaw)-37]), WitnessEmpty)
	emptyRaw = append(emptyRaw, cbRaw[len(cbRaw)-4:]...)
	if _, err := DeserializeFull(emptyRaw); !errors.Is(err, ErrCoinbaseNonceMisuse) {
		t.Fatalf("missing nonce on decode: %v", err)
	}
	// Tampered nonce in coinbase must fail commitment check
	badCB := *coinbase
	badCB.Witnesses = []PQWitnessEntry{{Type: WitnessCoinbaseNonce, Nonce: [32]byte{0x99}}}
	if err := ValidateBlockV3([]*Tx{&badCB, spend}); !errors.Is(err, ErrInvalidCommitment) {
		t.Fatalf("tampered nonce err = %v, want ErrInvalidCommitment", err)
	}

	// Duplicate dpqw commitment outputs must fail
	dupCB := *coinbase
	dupCB.Outputs = append(append([]TxOut(nil), coinbase.Outputs...), TxOut{ValueKoinu: 0, ScriptPubKey: commitScript})
	if err := ValidateBlockV3([]*Tx{&dupCB, spend}); !errors.Is(err, ErrInvalidCommitment) {
		t.Fatalf("duplicate dpqw err = %v, want ErrInvalidCommitment", err)
	}
}

func TestTxV3CrossLanguageVectors(t *testing.T) {
	path := filepath.Join("..", "..", "vectors", "txv3_v1.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var vf struct {
		Schema     string `json:"schema"`
		SigHashTag string `json:"sighash_tag"`
		Tx         struct {
			Version  int32  `json:"version"`
			LockTime uint32 `json:"locktime"`
			Inputs   []struct {
				PrevTxIDWireHex string `json:"prev_txid_wire_hex"`
				PrevVout        uint32 `json:"prev_vout"`
				Sequence        uint32 `json:"sequence"`
			} `json:"inputs"`
			Prevouts []struct {
				ValueKoinu      int64  `json:"value_koinu"`
				ScriptPubKeyHex string `json:"script_pubkey_hex"`
			} `json:"prevouts"`
			Outputs []struct {
				ValueKoinu      int64  `json:"value_koinu"`
				ScriptPubKeyHex string `json:"script_pubkey_hex"`
			} `json:"outputs"`
			StrippedHex string `json:"stripped_hex"`
			TxIDWireHex string `json:"txid_wire_hex"`
		} `json:"tx"`
		SigHashCases []struct {
			Name        string `json:"name"`
			InputIndex  int    `json:"input_index"`
			SigHashType byte   `json:"sighash_type"`
			AlgID       byte   `json:"alg_id"`
			DigestHex   string `json:"digest_hex"`
		} `json:"sighash_cases"`
		CoinbaseCommitment struct {
			TxWTxIDsWireHex      []string `json:"tx_wtxids_wire_hex"`
			WitnessMerkleRootHex string   `json:"witness_merkle_root_hex"`
			NonceHex             string   `json:"nonce_hex"`
			CommitmentScriptHex  string   `json:"commitment_script_hex"`
		} `json:"coinbase_commitment"`
	}
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("unmarshal vectors: %v", err)
	}
	if vf.SigHashTag != SigHashTag {
		t.Fatalf("sighash_tag = %q, want %q", vf.SigHashTag, SigHashTag)
	}

	tx := &Tx{Version: vf.Tx.Version, LockTime: vf.Tx.LockTime}
	for _, in := range vf.Tx.Inputs {
		var id [32]byte
		copy(id[:], mustDecodeHex(t, in.PrevTxIDWireHex))
		tx.Inputs = append(tx.Inputs, TxIn{PrevTxID: id, PrevVout: in.PrevVout, Sequence: in.Sequence})
	}
	var prevouts []TxOut
	for _, p := range vf.Tx.Prevouts {
		prevouts = append(prevouts, TxOut{ValueKoinu: p.ValueKoinu, ScriptPubKey: mustDecodeHex(t, p.ScriptPubKeyHex)})
	}
	for _, o := range vf.Tx.Outputs {
		tx.Outputs = append(tx.Outputs, TxOut{ValueKoinu: o.ValueKoinu, ScriptPubKey: mustDecodeHex(t, o.ScriptPubKeyHex)})
	}

	gotStripped, err := tx.SerializeStripped()
	if err != nil {
		t.Fatalf("SerializeStripped: %v", err)
	}
	if hex.EncodeToString(gotStripped) != vf.Tx.StrippedHex {
		t.Fatalf("stripped mismatch:\ngot  %x\nwant %s", gotStripped, vf.Tx.StrippedHex)
	}
	gotTxID, err := tx.TxID()
	if err != nil {
		t.Fatalf("TxID: %v", err)
	}
	if hex.EncodeToString(gotTxID[:]) != vf.Tx.TxIDWireHex {
		t.Fatalf("txid mismatch: got %x, want %s", gotTxID, vf.Tx.TxIDWireHex)
	}

	pre, err := PrecomputeHashes(tx, prevouts)
	if err != nil {
		t.Fatalf("PrecomputeHashes: %v", err)
	}
	for _, tc := range vf.SigHashCases {
		t.Run(tc.Name, func(t *testing.T) {
			got, err := pqSigHashWithPre(tx, prevouts, pre, tc.InputIndex, SigHashType(tc.SigHashType), pqc.AlgorithmID(tc.AlgID))
			if err != nil {
				t.Fatalf("PQSigHash: %v", err)
			}
			if hex.EncodeToString(got[:]) != tc.DigestHex {
				t.Fatalf("digest = %x, want %s", got, tc.DigestHex)
			}
		})
	}

	var wtxids [][32]byte
	for _, h := range vf.CoinbaseCommitment.TxWTxIDsWireHex {
		var w [32]byte
		copy(w[:], mustDecodeHex(t, h))
		wtxids = append(wtxids, w)
	}
	gotRoot := ComputeWitnessMerkleRoot(wtxids)
	if hex.EncodeToString(gotRoot[:]) != vf.CoinbaseCommitment.WitnessMerkleRootHex {
		t.Fatalf("witness root = %x, want %s", gotRoot, vf.CoinbaseCommitment.WitnessMerkleRootHex)
	}
	var nonce [32]byte
	copy(nonce[:], mustDecodeHex(t, vf.CoinbaseCommitment.NonceHex))
	gotCommit := BuildCoinbaseCommitmentScript(gotRoot, nonce)
	if hex.EncodeToString(gotCommit) != vf.CoinbaseCommitment.CommitmentScriptHex {
		t.Fatalf("commitment script = %x, want %s", gotCommit, vf.CoinbaseCommitment.CommitmentScriptHex)
	}
}

func TestMultiInputCacheReuseAndParity(t *testing.T) {
	kp0, err := pqc.GenerateKey(pqc.AlgHybridSecp256k1MLDSA44)
	if err != nil {
		t.Fatalf("GenerateKey 0: %v", err)
	}
	kp1, err := pqc.GenerateKey(pqc.AlgMLDSA44)
	if err != nil {
		t.Fatalf("GenerateKey 1: %v", err)
	}
	kp2, err := pqc.GenerateKey(pqc.AlgMLDSA65)
	if err != nil {
		t.Fatalf("GenerateKey 2: %v", err)
	}

	makeSPK := func(kp *pqc.KeyPair) []byte {
		h, err := address.PubKeyHash(kp.Algorithm, kp.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		spk, err := P2PQHScriptPubKey(kp.Algorithm, h)
		if err != nil {
			t.Fatal(err)
		}
		return spk
	}
	spk0, spk1, spk2 := makeSPK(kp0), makeSPK(kp1), makeSPK(kp2)
	prevouts := []TxOut{
		{ValueKoinu: 100_000_000, ScriptPubKey: spk0},
		{ValueKoinu: 200_000_000, ScriptPubKey: spk1},
		{ValueKoinu: 300_000_000, ScriptPubKey: spk2},
	}

	buildBaseTx := func() *Tx {
		return &Tx{
			Version: Version3,
			Inputs: []TxIn{
				{PrevTxID: [32]byte{0x01}, PrevVout: 0, Sequence: 0xffffffff},
				{PrevTxID: [32]byte{0x02}, PrevVout: 1, Sequence: 0xfffffffe},
				{PrevTxID: [32]byte{0x03}, PrevVout: 2, Sequence: 0xfffffffd},
			},
			Outputs: []TxOut{
				{ValueKoinu: 250_000_000, ScriptPubKey: spk0},
				{ValueKoinu: 250_000_000, ScriptPubKey: spk1},
				{ValueKoinu: 99_000_000, ScriptPubKey: spk2},
			},
			LockTime: 42,
		}
	}

	// Compare the public single-input path against one set of internal aggregates.
	txCached := buildBaseTx()
	pre, err := PrecomputeHashes(txCached, prevouts)
	if err != nil {
		t.Fatal(err)
	}
	// Parity check: cached SigHash MUST equal uncached PQSigHash for every input/mode
	modes := []SigHashType{SigHashAll, SigHashSingle, SigHashAllAnyoneCanPay}
	algs := []pqc.AlgorithmID{kp0.Algorithm, kp1.Algorithm, kp2.Algorithm}
	kps := []*pqc.KeyPair{kp0, kp1, kp2}
	for i := 0; i < 3; i++ {
		cachedDigest, err := pqSigHashWithPre(txCached, prevouts, pre, i, modes[i], algs[i])
		if err != nil {
			t.Fatalf("pqSigHashWithPre(%d): %v", i, err)
		}
		uncachedDigest, err := PQSigHash(txCached, prevouts, i, modes[i], algs[i])
		if err != nil {
			t.Fatalf("uncached PQSigHash(%d): %v", i, err)
		}
		if cachedDigest != uncachedDigest {
			t.Fatalf("input %d sighash parity mismatch: %x != %x", i, cachedDigest, uncachedDigest)
		}
		if err := SignP2PQHInput(txCached, prevouts, i, address.Regtest, modes[i], kps[i]); err != nil {
			t.Fatalf("SignP2PQHInput(%d): %v", i, err)
		}
	}
	if err := VerifyAllP2PQHInputs(txCached, prevouts, address.Regtest); err != nil {
		t.Fatalf("VerifyAllP2PQHInputs(txCached): %v", err)
	}

	// Path B: atomic batch SignP2PQHInputs must produce identical wire signatures (deterministic)
	txBatch := buildBaseTx()
	err = SignP2PQHInputs(txBatch, prevouts, address.Regtest, []InputSignRequest{
		{InputIndex: 0, SigHashType: modes[0], KeyPair: kp0},
		{InputIndex: 1, SigHashType: modes[1], KeyPair: kp1},
		{InputIndex: 2, SigHashType: modes[2], KeyPair: kp2},
	})
	if err != nil {
		t.Fatalf("SignP2PQHInputs: %v", err)
	}
	fullCached, err := txCached.SerializeFull()
	if err != nil {
		t.Fatalf("txCached.SerializeFull: %v", err)
	}
	fullBatch, err := txBatch.SerializeFull()
	if err != nil {
		t.Fatalf("txBatch.SerializeFull: %v", err)
	}
	if !bytes.Equal(fullCached, fullBatch) {
		t.Fatal("sequential signing and batch SignP2PQHInputs diverged")
	}
	txBatch.Outputs[0].ValueKoinu++
	if err := VerifyAllP2PQHInputs(txBatch, prevouts, address.Regtest); !errors.Is(err, ErrSignatureVerifyFail) {
		t.Fatalf("expected fresh output commitments: %v", err)
	}
	txBatch.Outputs[0].ValueKoinu--
	prevouts[0].ScriptPubKey = bytes.Clone(spk0)
	prevouts[0].ScriptPubKey[3] = 0xff
	txBatch.Witnesses[0] = PQWitnessEntry{}
	if err := VerifyAllP2PQHInputs(txBatch, prevouts, address.Regtest); !errors.Is(err, ErrInvalidScriptPubKey) {
		t.Fatalf("unknown native algorithm treated as legacy: %v", err)
	}
}

func TestSignP2PQHInputRejectsBadStateWithoutMutation(t *testing.T) {
	kp0, _ := pqc.GenerateKey(pqc.AlgMLDSA44)
	kp1, _ := pqc.GenerateKey(pqc.AlgMLDSA44)
	h0, _ := address.PubKeyHash(kp0.Algorithm, kp0.PublicKey)
	h1, _ := address.PubKeyHash(kp1.Algorithm, kp1.PublicKey)
	spk0, _ := P2PQHScriptPubKey(kp0.Algorithm, h0)
	spk1, _ := P2PQHScriptPubKey(kp1.Algorithm, h1)
	prevouts := []TxOut{
		{ValueKoinu: 1000, ScriptPubKey: spk0},
		{ValueKoinu: 2000, ScriptPubKey: spk1},
	}

	cloneTx := func(tx *Tx) *Tx {
		cp := *tx
		cp.Inputs = make([]TxIn, len(tx.Inputs))
		for i, in := range tx.Inputs {
			in.ScriptSig = bytes.Clone(in.ScriptSig)
			cp.Inputs[i] = in
		}
		cp.Outputs = make([]TxOut, len(tx.Outputs))
		for i, out := range tx.Outputs {
			out.ScriptPubKey = bytes.Clone(out.ScriptPubKey)
			cp.Outputs[i] = out
		}
		if tx.Witnesses != nil {
			cp.Witnesses = make([]PQWitnessEntry, len(tx.Witnesses))
			for i, w := range tx.Witnesses {
				w.PubKey = bytes.Clone(w.PubKey)
				w.Signature = bytes.Clone(w.Signature)
				cp.Witnesses[i] = w
			}
		}
		return &cp
	}

	// 1. Non-v3 transaction rejected without mutation
	nonV3 := &Tx{
		Version: 2,
		Inputs: []TxIn{
			{PrevTxID: [32]byte{1}, PrevVout: 0, ScriptSig: []byte{0xaa}, Sequence: 0xffffffff},
			{PrevTxID: [32]byte{2}, PrevVout: 0, Sequence: 0xffffffff},
		},
		Outputs: []TxOut{{ValueKoinu: 500, ScriptPubKey: spk0}},
	}
	before := cloneTx(nonV3)
	if err := SignP2PQHInput(nonV3, prevouts, 0, address.Mainnet, SigHashAll, kp0); !errors.Is(err, ErrInvalidVersion) {
		t.Fatalf("non-v3 SignP2PQHInput err = %v, want ErrInvalidVersion", err)
	}
	if !reflect.DeepEqual(nonV3, before) {
		t.Fatal("non-v3 error mutated transaction")
	}

	// 2. Non-empty mis-sized witness slice rejected without discarding existing work
	misSized := &Tx{
		Version: Version3,
		Inputs: []TxIn{
			{PrevTxID: [32]byte{1}, PrevVout: 0, ScriptSig: []byte{0xbb}, Sequence: 0xffffffff},
			{PrevTxID: [32]byte{2}, PrevVout: 0, Sequence: 0xffffffff},
		},
		Outputs:   []TxOut{{ValueKoinu: 500, ScriptPubKey: spk0}},
		Witnesses: []PQWitnessEntry{{Type: WitnessP2PQH, AlgID: pqc.AlgMLDSA44, PubKey: []byte{1, 2, 3}}},
	}
	before = cloneTx(misSized)
	if err := SignP2PQHInput(misSized, prevouts, 0, address.Mainnet, SigHashAll, kp0); !errors.Is(err, ErrWitnessCountMismatch) {
		t.Fatalf("mis-sized witnesses err = %v, want ErrWitnessCountMismatch", err)
	}
	if !reflect.DeepEqual(misSized, before) {
		t.Fatal("mis-sized witness error mutated transaction")
	}

	// 3. Valid pre-populated other input witness MUST be preserved on both error and success
	txTwo := &Tx{
		Version: Version3,
		Inputs: []TxIn{
			{PrevTxID: [32]byte{1}, PrevVout: 0, Sequence: 0xffffffff},
			{PrevTxID: [32]byte{2}, PrevVout: 0, Sequence: 0xffffffff},
		},
		Outputs: []TxOut{{ValueKoinu: 500, ScriptPubKey: spk0}},
	}
	if err := SignP2PQHInput(txTwo, prevouts, 0, address.Mainnet, SigHashAll, kp0); err != nil {
		t.Fatalf("sign input 0: %v", err)
	}
	after0 := cloneTx(txTwo)

	// Signing input 1 with wrong key (kp0 instead of kp1) must fail and preserve input 0 untouched
	if err := SignP2PQHInput(txTwo, prevouts, 1, address.Mainnet, SigHashAll, kp0); !errors.Is(err, ErrPubKeyHashMismatch) {
		t.Fatalf("wrong key err = %v, want ErrPubKeyHashMismatch", err)
	}
	if !reflect.DeepEqual(txTwo, after0) {
		t.Fatal("wrong key signing error mutated transaction or input 0 witness")
	}

	// Batch SignP2PQHInputs with one invalid request must fail atomically without mutating tx
	txBatchFail := cloneTx(after0)
	err := SignP2PQHInputs(txBatchFail, prevouts, address.Mainnet, []InputSignRequest{
		{InputIndex: 0, SigHashType: SigHashAll, KeyPair: kp0},
		{InputIndex: 1, SigHashType: SigHashAll, KeyPair: kp0}, // wrong key for input 1
	})
	if !errors.Is(err, ErrPubKeyHashMismatch) {
		t.Fatalf("batch wrong key err = %v, want ErrPubKeyHashMismatch", err)
	}
	if !reflect.DeepEqual(txBatchFail, after0) {
		t.Fatal("batch signing error mutated transaction")
	}
}

func TestBlockV3BudgetEdges(t *testing.T) {
	// DIP-PQ-0003 §5.2 totals, independent of individual transaction relay limits.
	for _, tc := range []struct {
		name              string
		weight, base, ops int
		over              bool
	}{
		{"below", 7999999, 999999, 3999, false},
		{"exact", 8000000, 1000000, 4000, false},
		{"weight", 8000001, 1000000, 4000, true},
		{"base", 8000000, 1000001, 4000, true},
		{"verification", 8000000, 1000000, 4001, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkBlockBudgets(tc.weight, tc.base, tc.ops)
			if tc.over && !errors.Is(err, ErrLimitsExceeded) || !tc.over && err != nil {
				t.Fatalf("budget error = %v", err)
			}
		})
	}
}
