package txv3

import (
	"bytes"
	"errors"
	"math"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

func makeSyntheticBlockTx(t *testing.T, txSeed byte, alg pqc.AlgorithmID, numInputs int, extraOutputScriptLen int) *Tx {
	t.Helper()
	spec, err := pqc.SpecOf(alg)
	if err != nil {
		t.Fatalf("SpecOf(0x%02x): %v", byte(alg), err)
	}
	inputs := make([]TxIn, numInputs)
	witnesses := make([]PQWitnessEntry, numInputs)
	pk := bytes.Repeat([]byte{txSeed ^ 0x11}, spec.PubKeyBytes)
	sig := bytes.Repeat([]byte{txSeed ^ 0x22}, spec.SigBytes)
	for i := 0; i < numInputs; i++ {
		var prev [32]byte
		prev[0] = txSeed
		prev[1] = byte(i)
		prev[2] = byte(i >> 8)
		inputs[i] = TxIn{
			PrevTxID: prev,
			PrevVout: uint32(i),
			Sequence: 0xffffffff,
		}
		witnesses[i] = PQWitnessEntry{
			Type:        WitnessP2PQH,
			AlgID:       alg,
			SigHashType: SigHashAll,
			PubKey:      pk,
			Signature:   sig,
		}
	}
	spk := bytes.Repeat([]byte{0x6a}, 36)
	outputs := []TxOut{{ValueKoinu: 100_000_000, ScriptPubKey: spk}}
	if extraOutputScriptLen > 0 {
		remaining := extraOutputScriptLen
		for remaining > 0 {
			chunk := remaining
			if chunk > maxDecodedScriptLen {
				chunk = maxDecodedScriptLen
			}
			outputs = append(outputs, TxOut{
				ValueKoinu:   0,
				ScriptPubKey: bytes.Repeat([]byte{0x6a}, chunk),
			})
			remaining -= chunk
		}
	}
	return &Tx{
		Version:   Version3,
		Inputs:    inputs,
		Outputs:   outputs,
		Witnesses: witnesses,
		LockTime:  0,
	}
}

func buildCoinbaseForBlock(t *testing.T, nonCoinbase []*Tx, nonce [32]byte, padScriptSigLen int) *Tx {
	t.Helper()
	wtxids := make([][32]byte, len(nonCoinbase)+1)
	for i, tx := range nonCoinbase {
		wtxid, err := tx.WTxID()
		if err != nil {
			t.Fatalf("tx[%d].WTxID(): %v", i, err)
		}
		wtxids[i+1] = wtxid
	}
	root := ComputeWitnessMerkleRoot(wtxids)
	commitScript := BuildCoinbaseCommitmentScript(root, nonce)

	scriptSig := []byte{0x01, 0x01}
	if padScriptSigLen > len(scriptSig) {
		scriptSig = append(scriptSig, bytes.Repeat([]byte{0x00}, padScriptSigLen-len(scriptSig))...)
	}
	return &Tx{
		Version: Version3,
		Inputs: []TxIn{{
			PrevTxID:  [32]byte{},
			PrevVout:  math.MaxUint32,
			ScriptSig: scriptSig,
			Sequence:  0xffffffff,
		}},
		Outputs: []TxOut{
			{ValueKoinu: 1_000_000_000_000, ScriptPubKey: bytes.Repeat([]byte{0x51}, 25)},
			{ValueKoinu: 0, ScriptPubKey: commitScript},
		},
		Witnesses: []PQWitnessEntry{{Type: WitnessCoinbaseNonce, Nonce: nonce}},
	}
}

func TestValidateBlockV3MixedFourAlgorithmsAndOddMerkleTree(t *testing.T) {
	algs := pqc.Supported()
	if len(algs) != 4 {
		t.Fatalf("expected 4 supported PQ algorithms, got %d", len(algs))
	}

	// Build 4 real-signed non-coinbase v3 transactions (one per algorithm),
	// creating a 5-transaction block (coinbase + 4 spends) to exercise odd-leaf
	// Merkle duplication at both level 0 (5 -> 6 -> 3) and level 1 (3 -> 4 -> 2).
	nonCoinbase := make([]*Tx, 0, len(algs))
	wtxids := make([][32]byte, 1, len(algs)+1)
	wtxids[0] = [32]byte{0xde, 0xad, 0xbe, 0xef} // Deliberately non-zero; MUST be forced to 0x00*32

	for i, alg := range algs {
		kp, err := pqc.GenerateKey(alg)
		if err != nil {
			t.Fatalf("GenerateKey(0x%02x): %v", byte(alg), err)
		}
		pkHash, err := address.PubKeyHash(alg, kp.PublicKey)
		if err != nil {
			t.Fatalf("PubKeyHash(0x%02x): %v", byte(alg), err)
		}
		spk, err := P2PQHScriptPubKey(alg, pkHash)
		if err != nil {
			t.Fatalf("P2PQHScriptPubKey(0x%02x): %v", byte(alg), err)
		}
		var prevID [32]byte
		prevID[0] = byte(0x10 + i)
		prevouts := []TxOut{{ValueKoinu: 100_000_000, ScriptPubKey: spk}}
		tx := &Tx{
			Version: Version3,
			Inputs:  []TxIn{{PrevTxID: prevID, PrevVout: uint32(i), Sequence: 0xffffffff}},
			Outputs: []TxOut{{ValueKoinu: 99_000_000, ScriptPubKey: spk}},
		}
		if err := SignP2PQHInput(tx, prevouts, 0, address.Regtest, SigHashAll, kp); err != nil {
			t.Fatalf("SignP2PQHInput(0x%02x): %v", byte(alg), err)
		}
		full, err := tx.SerializeFull()
		if err != nil {
			t.Fatalf("SerializeFull(0x%02x): %v", byte(alg), err)
		}
		decoded, err := DeserializeFull(full)
		if err != nil {
			t.Fatalf("DeserializeFull(0x%02x): %v", byte(alg), err)
		}
		if err := VerifyAllP2PQHInputs(decoded, prevouts, address.Regtest); err != nil {
			t.Fatalf("VerifyAllP2PQHInputs(0x%02x): %v", byte(alg), err)
		}
		wtxid, err := decoded.WTxID()
		if err != nil {
			t.Fatalf("WTxID(0x%02x): %v", byte(alg), err)
		}
		nonCoinbase = append(nonCoinbase, decoded)
		wtxids = append(wtxids, wtxid)
	}

	// Manually compute the 5-leaf witness Merkle root with forced zero coinbase leaf.
	pairHash := func(a, b [32]byte) [32]byte {
		var buf [64]byte
		copy(buf[:32], a[:])
		copy(buf[32:], b[:])
		return doubleSHA256(buf[:])
	}
	var zeroLeaf [32]byte
	l1_0 := pairHash(zeroLeaf, wtxids[1])
	l1_1 := pairHash(wtxids[2], wtxids[3])
	l1_2 := pairHash(wtxids[4], wtxids[4]) // odd duplicate at level 0
	l2_0 := pairHash(l1_0, l1_1)
	l2_1 := pairHash(l1_2, l1_2) // odd duplicate at level 1
	wantRoot := pairHash(l2_0, l2_1)

	gotRoot := ComputeWitnessMerkleRoot(wtxids)
	if gotRoot != wantRoot {
		t.Fatalf("5-leaf ComputeWitnessMerkleRoot mismatch:\ngot  %x\nwant %x", gotRoot, wantRoot)
	}

	nonce := [32]byte{0x01, 0x02, 0x03, 0x04}
	cb := buildCoinbaseForBlock(t, nonCoinbase, nonce, 0)
	blockTxs := append([]*Tx{cb}, nonCoinbase...)

	if err := ValidateBlockV3(blockTxs); err != nil {
		t.Fatalf("ValidateBlockV3(5-tx mixed 4-alg block): %v", err)
	}

	// Witness commitment binding: mutating 1 byte of the SLH-DSA tx's PQ signature
	// preserves stripped TxID, changes WTxID, and MUST fail ValidateBlockV3.
	txIdx := 3 // 3rd non-coinbase tx (SLH-DSA-SHA2-128s)
	origTxID, err := nonCoinbase[txIdx-1].TxID()
	if err != nil {
		t.Fatalf("TxID: %v", err)
	}
	origWTxID, err := nonCoinbase[txIdx-1].WTxID()
	if err != nil {
		t.Fatalf("WTxID: %v", err)
	}
	nonCoinbase[txIdx-1].Witnesses[0].Signature[0] ^= 0x01
	newTxID, _ := nonCoinbase[txIdx-1].TxID()
	newWTxID, _ := nonCoinbase[txIdx-1].WTxID()
	if origTxID != newTxID {
		t.Fatal("mutating PQ signature unexpectedly changed stripped TxID")
	}
	if origWTxID == newWTxID {
		t.Fatal("mutating PQ signature failed to change WTxID")
	}
	if err := ValidateBlockV3(blockTxs); !errors.Is(err, ErrInvalidCommitment) {
		t.Fatalf("ValidateBlockV3 after witness tamper err = %v, want ErrInvalidCommitment", err)
	}
}

func TestValidateBlockV3ExactBoundaryCapsAndPolicySeparation(t *testing.T) {
	nonce := [32]byte{0x77}

	t.Run("policy_vs_consensus_separation", func(t *testing.T) {
		// 201 ML-DSA-44 inputs => PQSigOps=201 (> MaxTxPQSigOps=200) and
		// weight > 750,000 WU (> MaxStandardTxWeight=400,000), yet well below
		// block consensus caps (4,000 SigOps and 8,000,000 WU).
		tx := makeSyntheticBlockTx(t, 0x01, pqc.AlgMLDSA44, MaxTxPQSigOps+1, 0)
		if err := tx.CheckStandardLimits(); !errors.Is(err, ErrLimitsExceeded) {
			t.Fatalf("non-standard tx CheckStandardLimits err = %v, want ErrLimitsExceeded", err)
		}
		cb := buildCoinbaseForBlock(t, []*Tx{tx}, nonce, 0)
		if err := ValidateBlockV3([]*Tx{cb, tx}); err != nil {
			t.Fatalf("ValidateBlockV3 must accept valid non-standard tx within block caps: %v", err)
		}
	})

	t.Run("standard_tx_weight_exact_boundary_400k_WU", func(t *testing.T) {
		// Calibrate a multi-output ML-DSA-44 tx (respecting maxDecodedScriptLen = 10,000 per output)
		// to land within [MaxStandardTxWeight-3, MaxStandardTxWeight], then verify +1 base byte (+4 WU)
		// trips ErrLimitsExceeded.
		txAt := makeSyntheticBlockTx(t, 0x02, pqc.AlgMLDSA44, 1, 95_000)
		w, _, _, err := txAt.Weight()
		if err != nil {
			t.Fatalf("Weight: %v", err)
		}
		deltaWU := MaxStandardTxWeight - w
		if deltaWU < 2000 {
			t.Fatalf("unexpected deltaWU=%d (base weight %d)", deltaWU, w)
		}
		// Add one more output whose script length is in (253, maxDecodedScriptLen]:
		// base bytes added = 8 (value) + 3 (CompactSize) + scriptLen = 11 + scriptLen
		// weight added = 4 * (11 + scriptLen)
		padScriptLen := (deltaWU / 4) - 11
		if padScriptLen <= 253 || padScriptLen >= maxDecodedScriptLen {
			t.Fatalf("unexpected padScriptLen=%d for deltaWU=%d", padScriptLen, deltaWU)
		}
		txAt.Outputs = append(txAt.Outputs, TxOut{
			ValueKoinu:   0,
			ScriptPubKey: bytes.Repeat([]byte{0x6a}, padScriptLen),
		})
		wAt, _, _, err := txAt.Weight()
		if err != nil {
			t.Fatalf("txAt.Weight: %v", err)
		}
		if wAt > MaxStandardTxWeight || MaxStandardTxWeight-wAt >= 4 {
			t.Fatalf("calibrated txAt weight = %d, want in [%d, %d]", wAt, MaxStandardTxWeight-3, MaxStandardTxWeight)
		}
		if err := txAt.CheckStandardLimits(); err != nil {
			t.Fatalf("txAt at %d WU should pass CheckStandardLimits: %v", wAt, err)
		}

		txOver := makeSyntheticBlockTx(t, 0x02, pqc.AlgMLDSA44, 1, 95_000)
		txOver.Outputs = append(txOver.Outputs, TxOut{
			ValueKoinu:   0,
			ScriptPubKey: bytes.Repeat([]byte{0x6a}, padScriptLen+1),
		})
		wOver, _, _, err := txOver.Weight()
		if err != nil {
			t.Fatalf("txOver.Weight: %v", err)
		}
		if wOver <= MaxStandardTxWeight {
			t.Fatalf("calibrated txOver weight = %d, want > %d", wOver, MaxStandardTxWeight)
		}
		if err := txOver.CheckStandardLimits(); !errors.Is(err, ErrLimitsExceeded) {
			t.Fatalf("txOver (%d WU) err = %v, want ErrLimitsExceeded", wOver, err)
		}
	})

	t.Run("block_hybrid_sigops_and_weight_boundary", func(t *testing.T) {
		// Each Hybrid 0x11 input contributes 2 PQ SigOps and 4,002 WU
		// (4*41 base + 3,838 witness), so 1,998 inputs (3,996 SigOps) fit under
		// both MaxBlockPQSigOps (4,000) and MaxBlockWeight (8,000,000 WU),
		// whereas 2,000 inputs exceed MaxBlockWeight and fail with ErrLimitsExceeded.
		txUnder := makeSyntheticBlockTx(t, 0x03, pqc.AlgHybridSecp256k1MLDSA44, 1998, 0)
		cbUnder := buildCoinbaseForBlock(t, []*Tx{txUnder}, nonce, 0)
		if err := ValidateBlockV3([]*Tx{cbUnder, txUnder}); err != nil {
			t.Fatalf("1998 Hybrid inputs (3996 SigOps) should pass ValidateBlockV3: %v", err)
		}
		txOver := makeSyntheticBlockTx(t, 0x03, pqc.AlgHybridSecp256k1MLDSA44, 2000, 0)
		cbOver := buildCoinbaseForBlock(t, []*Tx{txOver}, nonce, 0)
		if err := ValidateBlockV3([]*Tx{cbOver, txOver}); !errors.Is(err, ErrLimitsExceeded) {
			t.Fatalf("2000 Hybrid inputs err = %v, want ErrLimitsExceeded", err)
		}
	})

	t.Run("block_base_bytes_exact_boundary_1MB", func(t *testing.T) {
		// Construct a block whose stripped base bytes are exactly MaxBlockBaseBytes (1,000,000 B)
		// and verify +1 base byte (1,000,001 B) is rejected with ErrLimitsExceeded.
		// Note: 1,000,000 base bytes => 4,000,000 WU base + tiny witness << 8,000,000 MaxBlockWeight!
		txBase := makeSyntheticBlockTx(t, 0x04, pqc.AlgMLDSA44, 1, 990_000)
		cbBase := buildCoinbaseForBlock(t, []*Tx{txBase}, nonce, 0)
		_, baseTx, _, err := txBase.Weight()
		if err != nil {
			t.Fatalf("txBase.Weight: %v", err)
		}
		_, baseCB, _, err := cbBase.Weight()
		if err != nil {
			t.Fatalf("cbBase.Weight: %v", err)
		}
		// Pad coinbase scriptSig so totalBase == MaxBlockBaseBytes exactly.
		// Current cbBase.Inputs[0].ScriptSig has len 2 (CompactSize 1B).
		// Target len will be > 253 and <= 10,000 (CompactSize 3B, +2 bytes overhead).
		remaining := MaxBlockBaseBytes - (baseTx + baseCB)
		targetScriptSigLen := 2 + remaining - 2
		if targetScriptSigLen <= 253 || targetScriptSigLen > maxDecodedScriptLen {
			t.Fatalf("unexpected targetScriptSigLen=%d", targetScriptSigLen)
		}

		cbExact := buildCoinbaseForBlock(t, []*Tx{txBase}, nonce, targetScriptSigLen)
		_, exactBaseCB, _, err := cbExact.Weight()
		if err != nil {
			t.Fatalf("cbExact.Weight: %v", err)
		}
		if baseTx+exactBaseCB != MaxBlockBaseBytes {
			t.Fatalf("calibrated block base bytes = %d, want exact %d", baseTx+exactBaseCB, MaxBlockBaseBytes)
		}
		if err := ValidateBlockV3([]*Tx{cbExact, txBase}); err != nil {
			t.Fatalf("exact %d base-byte block should pass ValidateBlockV3: %v", MaxBlockBaseBytes, err)
		}

		cbOver := buildCoinbaseForBlock(t, []*Tx{txBase}, nonce, targetScriptSigLen+1)
		_, overBaseCB, _, err := cbOver.Weight()
		if err != nil {
			t.Fatalf("cbOver.Weight: %v", err)
		}
		if baseTx+overBaseCB != MaxBlockBaseBytes+1 {
			t.Fatalf("calibrated over-limit block base bytes = %d, want %d", baseTx+overBaseCB, MaxBlockBaseBytes+1)
		}
		if err := ValidateBlockV3([]*Tx{cbOver, txBase}); !errors.Is(err, ErrLimitsExceeded) {
			t.Fatalf("block with %d base bytes err = %v, want ErrLimitsExceeded", MaxBlockBaseBytes+1, err)
		}
	})

	t.Run("block_weight_exact_boundary_8M_WU", func(t *testing.T) {
		// Use 1,000 SLH-DSA-128s inputs (3,000 SigOps < 4,000; base ~ 41 KB << 1 MB;
		// total weight ~ 8.05M WU -> use 990 inputs => ~7.977M WU, then pad coinbase
		// scriptSig to land within [7,999,997, 8,000,000] WU and verify +1 base byte fails).
		tx := makeSyntheticBlockTx(t, 0x05, pqc.AlgSLHDSASHA2128s, 990, 0)
		cb0 := buildCoinbaseForBlock(t, []*Tx{tx}, nonce, 0)
		wTx, bTx, _, err := tx.Weight()
		if err != nil {
			t.Fatalf("tx.Weight: %v", err)
		}
		wCB0, _, _, err := cb0.Weight()
		if err != nil {
			t.Fatalf("cb0.Weight: %v", err)
		}
		if bTx >= MaxBlockBaseBytes {
			t.Fatalf("unexpected base bytes %d", bTx)
		}
		deltaWU := MaxBlockWeight - (wTx + wCB0)
		if deltaWU < 2000 {
			t.Fatalf("unexpected deltaWU=%d", deltaWU)
		}
		// Increasing coinbase scriptSig from 2B to targetLen (> 253B) adds
		// (targetLen - 2 + 2) = targetLen base bytes => 4*targetLen WU.
		targetScriptSigLen := (deltaWU / 4)
		if targetScriptSigLen <= 253 || targetScriptSigLen > maxDecodedScriptLen {
			t.Fatalf("unexpected targetScriptSigLen=%d for deltaWU=%d", targetScriptSigLen, deltaWU)
		}
		cbAt := buildCoinbaseForBlock(t, []*Tx{tx}, nonce, targetScriptSigLen)
		wCBAt, _, _, err := cbAt.Weight()
		if err != nil {
			t.Fatalf("cbAt.Weight: %v", err)
		}
		totalAt := wTx + wCBAt
		if totalAt > MaxBlockWeight || MaxBlockWeight-totalAt >= 4 {
			t.Fatalf("calibrated block weight = %d, want in [%d, %d]", totalAt, MaxBlockWeight-3, MaxBlockWeight)
		}
		if err := ValidateBlockV3([]*Tx{cbAt, tx}); err != nil {
			t.Fatalf("block at %d WU should pass ValidateBlockV3: %v", totalAt, err)
		}

		cbOver := buildCoinbaseForBlock(t, []*Tx{tx}, nonce, targetScriptSigLen+1)
		wCBOver, _, _, err := cbOver.Weight()
		if err != nil {
			t.Fatalf("cbOver.Weight: %v", err)
		}
		if wTx+wCBOver <= MaxBlockWeight {
			t.Fatalf("calibrated over block weight = %d, want > %d", wTx+wCBOver, MaxBlockWeight)
		}
		if err := ValidateBlockV3([]*Tx{cbOver, tx}); !errors.Is(err, ErrLimitsExceeded) {
			t.Fatalf("block at %d WU err = %v, want ErrLimitsExceeded", wTx+wCBOver, err)
		}
	})
}

func TestValidateBlockV3StructuralNegativeCases(t *testing.T) {
	nonce := [32]byte{0xaa}
	spend := makeSyntheticBlockTx(t, 0x09, pqc.AlgMLDSA44, 1, 0)
	cb := buildCoinbaseForBlock(t, []*Tx{spend}, nonce, 0)

	cases := []struct {
		name string
		txs  []*Tx
	}{
		{name: "empty_block", txs: nil},
		{name: "coinbase_only_no_v3_spend", txs: []*Tx{cb}},
		{name: "nil_coinbase", txs: []*Tx{nil, spend}},
		{name: "nil_non_coinbase", txs: []*Tx{cb, nil}},
		{name: "non_coinbase_at_index_0", txs: []*Tx{spend, spend}},
		{name: "duplicate_coinbase_at_index_1", txs: []*Tx{cb, cb}},
		{
			name: "legacy_v2_coinbase",
			txs: func() []*Tx {
				bad := *cb
				bad.Version = 2
				return []*Tx{&bad, spend}
			}(),
		},
		{
			name: "missing_dpqw_output",
			txs: func() []*Tx {
				bad := *cb
				bad.Outputs = []TxOut{cb.Outputs[0]}
				return []*Tx{&bad, spend}
			}(),
		},
		{
			name: "truncated_dpqw_output",
			txs: func() []*Tx {
				bad := *cb
				bad.Outputs = append([]TxOut(nil), cb.Outputs...)
				bad.Outputs[1].ScriptPubKey = bytes.Clone(cb.Outputs[1].ScriptPubKey[:37])
				return []*Tx{&bad, spend}
			}(),
		},
		{
			name: "extended_dpqw_output",
			txs: func() []*Tx {
				bad := *cb
				bad.Outputs = append([]TxOut(nil), cb.Outputs...)
				bad.Outputs[1].ScriptPubKey = append(bytes.Clone(cb.Outputs[1].ScriptPubKey), 0x00)
				return []*Tx{&bad, spend}
			}(),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateBlockV3(tc.txs); !errors.Is(err, ErrInvalidCommitment) {
				t.Fatalf("%s: err = %v, want ErrInvalidCommitment", tc.name, err)
			}
		})
	}
}

func TestTxV3MixedLegacyAndP2PQHInputs(t *testing.T) {
	kp, err := pqc.GenerateKey(pqc.AlgHybridSecp256k1MLDSA44)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pkHash, err := address.PubKeyHash(kp.Algorithm, kp.PublicKey)
	if err != nil {
		t.Fatalf("PubKeyHash: %v", err)
	}
	pqSPK, err := P2PQHScriptPubKey(kp.Algorithm, pkHash)
	if err != nil {
		t.Fatalf("P2PQHScriptPubKey: %v", err)
	}
	// Legacy P2PKH scriptPubKey: OP_DUP OP_HASH160 <20B> OP_EQUALVERIFY OP_CHECKSIG
	legacySPK := append([]byte{0x76, 0xa9, 0x14}, bytes.Repeat([]byte{0x42}, 20)...)
	legacySPK = append(legacySPK, 0x88, 0xac)
	legacyScriptSig := []byte{0x04, 0xde, 0xad, 0xbe, 0xef}

	prevouts := []TxOut{
		{ValueKoinu: 250_000_000, ScriptPubKey: legacySPK},
		{ValueKoinu: 500_000_000, ScriptPubKey: pqSPK},
	}
	tx := &Tx{
		Version: Version3,
		Inputs: []TxIn{
			{PrevTxID: [32]byte{0xa1}, PrevVout: 0, ScriptSig: bytes.Clone(legacyScriptSig), Sequence: 0xffffffff},
			{PrevTxID: [32]byte{0xa2}, PrevVout: 1, Sequence: 0xffffffff},
		},
		Outputs: []TxOut{
			{ValueKoinu: 749_000_000, ScriptPubKey: pqSPK},
		},
		LockTime: 7,
	}

	if err := SignP2PQHInput(tx, prevouts, 1, address.Mainnet, SigHashAll, kp); err != nil {
		t.Fatalf("SignP2PQHInput(1): %v", err)
	}
	// Legacy input 0 scriptSig and WitnessEmpty (0x00) MUST remain intact.
	if !bytes.Equal(tx.Inputs[0].ScriptSig, legacyScriptSig) {
		t.Fatal("SignP2PQHInput modified legacy input 0 scriptSig")
	}
	if tx.Witnesses[0].Type != WitnessEmpty {
		t.Fatalf("legacy input 0 witness type = 0x%02x, want 0x00", tx.Witnesses[0].Type)
	}

	full, err := tx.SerializeFull()
	if err != nil {
		t.Fatalf("SerializeFull: %v", err)
	}
	decoded, err := DeserializeFull(full)
	if err != nil {
		t.Fatalf("DeserializeFull: %v", err)
	}
	if err := VerifyAllP2PQHInputs(decoded, prevouts, address.Mainnet); err != nil {
		t.Fatalf("VerifyAllP2PQHInputs(mixed legacy+P2PQH): %v", err)
	}

	// Negative: non-empty witness on legacy input 0 MUST fail VerifyAllP2PQHInputs.
	decoded.Witnesses[0] = decoded.Witnesses[1]
	if err := VerifyAllP2PQHInputs(decoded, prevouts, address.Mainnet); !errors.Is(err, ErrInvalidWitnessEntry) {
		t.Fatalf("non-empty witness on legacy input err = %v, want ErrInvalidWitnessEntry", err)
	}
}
