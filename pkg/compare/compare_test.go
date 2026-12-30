package compare

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/checksigpq"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
	"github.com/dogecoinpq/dogecoin-pq/pkg/txv3"
)

func TestExactWireFramingHelpers(t *testing.T) {
	// PushChunkedScriptBytes boundary checks:
	// 75B -> 1+75=76; 76B -> 2+76=78; 255B -> 2+255=257; 256B -> 3+256=259; 520B -> 3+520=523
	cases := []struct {
		payload int
		want    int
	}{
		{0, 0},
		{1, 2},
		{75, 76},
		{76, 78},
		{255, 257},
		{256, 259},
		{520, 523},
	}
	for _, tc := range cases {
		if got := PushChunkedScriptBytes(tc.payload); got != tc.want {
			t.Fatalf("PushChunkedScriptBytes(%d) = %d, want %d", tc.payload, got, tc.want)
		}
	}

	// Pinned dogecoin/dips#12 ML-DSA-44 bare template:
	// scriptPubKey = 41B (35 + 4*OP_2DROP + 1*OP_DROP + OP_1)
	// scriptSig    = PushChunked(2420+1) + PushChunked(1312) = 2436 + 1321 = 3757B
	if got := Dips12BareScriptPubKeyBytes(1312, 2420); got != 41 {
		t.Fatalf("Dips12BareScriptPubKeyBytes(ML-DSA-44) = %d, want 41", got)
	}
	if got := Dips12BareScriptSigBytes(1312, 2420); got != 3757 {
		t.Fatalf("Dips12BareScriptSigBytes(ML-DSA-44) = %d, want 3757", got)
	}

	// Pinned dogecoin/dips#12 SLH-DSA-SHA2-128s bare template:
	// items = 1 + 1 + 16 = 18 -> 9*OP_2DROP + OP_1 = 10B tail -> 35+10 = 45B
	// scriptSig = PushChunked(7856+1 = 15*520+57) + PushChunked(32) = (15*523+58) + 33 = 7936B
	if got := Dips12BareScriptPubKeyBytes(32, 7856); got != 45 {
		t.Fatalf("Dips12BareScriptPubKeyBytes(SLH-DSA-128s) = %d, want 45", got)
	}
	if got := Dips12BareScriptSigBytes(32, 7856); got != 7936 {
		t.Fatalf("Dips12BareScriptSigBytes(SLH-DSA-128s) = %d, want 7936", got)
	}

	// Standard 1-in-2-out legacy P2PKH tx:
	// 4 (ver) + 1 (inCnt) + (32+4+1+107+4=148) + 1 (outCnt) + 2*(8+1+25=34) + 4 (lock) = 226 B
	if got := LegacyP2PKHTxBytes(1, 2); got != 226 {
		t.Fatalf("LegacyP2PKHTxBytes(1,2) = %d, want 226", got)
	}

	// DIP-PQ-0003 1-in-2-out ML-DSA-44 tx:
	base, wit := DIP0003TxV3Sizes(1, 2, 1312, 2420)
	if base != 141 || wit != 3743 {
		t.Fatalf("DIP0003TxV3Sizes(1,2,1312,2420) = (%d, %d), want (141, 3743)", base, wit)
	}
}

func TestDips12FramingMatchesPinnedFixtures(t *testing.T) {
	// Build canonical bare scriptPubKey & scriptSig from the bundled pinned
	// dogecoin/dips#12 fixtures and verify exact length parity with pkg/checksigpq.
	pushRun := func(data []byte) []byte {
		var out []byte
		for len(data) > 0 {
			n := min(MaxScriptElementSize, len(data))
			switch {
			case n <= 75:
				out = append(out, byte(n))
			case n <= 255:
				out = append(out, 0x4c, byte(n))
			default:
				out = binary.LittleEndian.AppendUint16(append(out, 0x4d), uint16(n))
			}
			out = append(out, data[:n]...)
			data = data[n:]
		}
		return out
	}

	for _, tc := range []struct {
		file    string
		alg     pqc.AlgorithmID
		wantSPK int
		wantSig int
	}{
		{"ml44.json", pqc.AlgMLDSA44, 41, 3757},
		{"slh128s.json", pqc.AlgSLHDSASHA2128s, 45, 7936},
	} {
		t.Run(tc.file, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("..", "checksigpq", "testdata", tc.file))
			if err != nil {
				t.Fatal(err)
			}
			var fx map[string]string
			if err := json.Unmarshal(raw, &fx); err != nil {
				t.Fatal(err)
			}
			comm, _ := hex.DecodeString(fx["commitment"])
			pub, _ := hex.DecodeString(fx["public_key"])
			sig, _ := hex.DecodeString(fx["signature"])

			// Reconstruct exact bare scriptPubKey as enforced by pkg/checksigpq/spend.go
			items := 1 + (len(pub)+519)/520 + (len(sig)+1+519)/520
			spk := make([]byte, 0, 35+items/2+items%2+1)
			spk = append(spk, 33)
			spk = append(spk, comm...)
			spk = append(spk, 0xb8) // OP_CHECKSIGPQ
			spk = append(spk, bytes.Repeat([]byte{0x6d}, items/2)...)
			if items%2 == 1 {
				spk = append(spk, 0x75)
			}
			spk = append(spk, 0x51)

			// Reconstruct exact bare scriptSig (separate push runs for sig||sighash and pubkey)
			scriptSig := append(pushRun(append(bytes.Clone(sig), 0x01)), pushRun(pub)...)

			spec, _ := pqc.SpecOf(tc.alg)
			if len(spk) != tc.wantSPK || Dips12BareScriptPubKeyBytes(spec.PubKeyBytes, spec.SigBytes) != len(spk) {
				t.Fatalf("bare scriptPubKey len = %d, model = %d, want %d",
					len(spk), Dips12BareScriptPubKeyBytes(spec.PubKeyBytes, spec.SigBytes), tc.wantSPK)
			}
			if len(scriptSig) != tc.wantSig || Dips12BareScriptSigBytes(spec.PubKeyBytes, spec.SigBytes) != len(scriptSig) {
				t.Fatalf("bare scriptSig len = %d, model = %d, want %d",
					len(scriptSig), Dips12BareScriptSigBytes(spec.PubKeyBytes, spec.SigBytes), tc.wantSig)
			}

			// Confirm pkg/checksigpq accepts the exact script template structure
			// (signature won't match synthetic tx digest, so ErrSignature proves template matched cleanly).
			var tx bytes.Buffer
			_ = binary.Write(&tx, binary.LittleEndian, int32(1))
			tx.WriteByte(1)           // 1 input
			tx.Write(make([]byte, 36)) // prevout
			tx.WriteByte(0xfd)
			_ = binary.Write(&tx, binary.LittleEndian, uint16(len(scriptSig)))
			tx.Write(scriptSig)
			_ = binary.Write(&tx, binary.LittleEndian, uint32(0xffffffff))
			tx.WriteByte(1) // 1 output
			_ = binary.Write(&tx, binary.LittleEndian, int64(1000))
			tx.WriteByte(byte(len(spk)))
			tx.Write(spk)
			_ = binary.Write(&tx, binary.LittleEndian, uint32(0))

			err = checksigpq.VerifyInput(tx.Bytes(), 0, []checksigpq.Prevout{{Koinu: 2000, ScriptPubKey: spk}})
			if !errors.Is(err, checksigpq.ErrSignature) {
				t.Fatalf("expected template match reaching ErrSignature, got %v", err)
			}
		})
	}
}

func TestDIP0003TxV3SizesMatchesRealTxV3(t *testing.T) {
	for _, alg := range []pqc.AlgorithmID{pqc.AlgMLDSA44, pqc.AlgHybridSecp256k1MLDSA44} {
		spec, err := pqc.SpecOf(alg)
		if err != nil {
			t.Fatal(err)
		}
		kp, err := pqc.GenerateKey(alg)
		if err != nil {
			t.Fatal(err)
		}
		h, err := address.PubKeyHash(alg, kp.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		spk, err := txv3.P2PQHScriptPubKey(alg, h)
		if err != nil {
			t.Fatal(err)
		}
		prev := []txv3.TxOut{
			{ValueKoinu: 500_000_000, ScriptPubKey: spk},
			{ValueKoinu: 500_000_000, ScriptPubKey: spk},
		}
		tx := &txv3.Tx{
			Version: txv3.Version3,
			Inputs: []txv3.TxIn{
				{PrevTxID: [32]byte{1}, PrevVout: 0, Sequence: 0xffffffff},
				{PrevTxID: [32]byte{2}, PrevVout: 1, Sequence: 0xffffffff},
			},
			Outputs: []txv3.TxOut{
				{ValueKoinu: 600_000_000, ScriptPubKey: spk},
				{ValueKoinu: 399_000_000, ScriptPubKey: spk},
			},
		}
		if err := txv3.SignP2PQHInputs(tx, prev, address.Regtest, []txv3.InputSignRequest{
			{InputIndex: 0, SigHashType: txv3.SigHashAll, KeyPair: kp},
			{InputIndex: 1, SigHashType: txv3.SigHashAll, KeyPair: kp},
		}); err != nil {
			t.Fatal(err)
		}
		_, realBase, realFull, err := tx.Weight()
		if err != nil {
			t.Fatal(err)
		}
		realWit := realFull - realBase
		wantBase, wantWit := DIP0003TxV3Sizes(2, 2, spec.PubKeyBytes, spec.SigBytes)
		if wantBase != realBase || wantWit != realWit {
			t.Fatalf("%s 2-in-2-out size mismatch: model=(base=%d, wit=%d) vs real txv3=(base=%d, wit=%d)",
				spec.Name, wantBase, wantWit, realBase, realWit)
		}
	}
}

func TestAuxPoWBudgetAndRegistryDistinction(t *testing.T) {
	// 1. Supported pinned draft algorithm: ML-DSA-44 (local 0x01 vs draft 0x03)
	repML44, err := Run(Config{
		Algorithm:   pqc.AlgMLDSA44,
		AuxPoWBytes: 600,
		OverrideVerifyMs: &VerifyTimings{
			ECDSAVerifyMs: 0.05,
			PQVerifyMs:    0.10,
		},
	})
	if err != nil {
		t.Fatalf("Run ML-DSA-44: %v", err)
	}
	if repML44.LocalAlgIDHex != "0x01" || repML44.DraftAlgIDHex != "0x03" || !repML44.DraftProfileSupported {
		t.Fatalf("ML-DSA-44 registry mismatch: local=%s draft=%s supported=%v",
			repML44.LocalAlgIDHex, repML44.DraftAlgIDHex, repML44.DraftProfileSupported)
	}

	// Boundary test: AuxPoW must be inside BaseBytesPerBlock (counted once on wire),
	// so even at 0% adoption with 600B AuxPoW, WireBytesPerBlock == BaseBytesPerBlock <= 1,000,000.
	dips0 := repML44.Rows[0]
	v30 := repML44.Rows[1]
	if dips0.WireBytesPerBlock != dips0.BaseBytesPerBlock || dips0.WireBytesPerBlock > LegacyMaxBlockBytes {
		t.Fatalf("0%% dips#12 AuxPoW accounting error: base=%d wire=%d cap=%d",
			dips0.BaseBytesPerBlock, dips0.WireBytesPerBlock, LegacyMaxBlockBytes)
	}
	if v30.WireBytesPerBlock != v30.BaseBytesPerBlock || v30.WireBytesPerBlock > DIP0003MaxBaseBytes {
		t.Fatalf("0%% DIP-0003 AuxPoW accounting error: base=%d wire=%d cap=%d",
			v30.BaseBytesPerBlock, v30.WireBytesPerBlock, DIP0003MaxBaseBytes)
	}
	// Increasing AuxPoW to 100,000 B MUST strictly reduce 0% capacity (proving AuxPoW consumes base budget)
	repBigAux, err := Run(Config{
		Algorithm:        pqc.AlgMLDSA44,
		AuxPoWBytes:      100_000,
		AdoptionPcts:     []int{0},
		OverrideVerifyMs: &VerifyTimings{ECDSAVerifyMs: 0.05, PQVerifyMs: 0.10},
	})
	if err != nil {
		t.Fatal(err)
	}
	if repBigAux.Rows[0].TxPerBlock >= dips0.TxPerBlock || repBigAux.Rows[0].WireBytesPerBlock > LegacyMaxBlockBytes {
		t.Fatalf("100KB AuxPoW did not reduce base budget: bigAux=%+v vs default=%+v", repBigAux.Rows[0], dips0)
	}

	// 2. Local-only algorithm (Hybrid 0x11): Track A MUST be explicitly marked as size-only extrapolation
	repHybrid, err := Run(Config{
		Algorithm: pqc.AlgHybridSecp256k1MLDSA44,
		OverrideVerifyMs: &VerifyTimings{
			ECDSAVerifyMs: 0.05,
			PQVerifyMs:    0.16,
		},
	})
	if err != nil {
		t.Fatalf("Run Hybrid: %v", err)
	}
	if repHybrid.LocalAlgIDHex != "0x11" || repHybrid.DraftAlgIDHex != "none" || repHybrid.DraftProfileSupported {
		t.Fatalf("Hybrid registry mismatch: local=%s draft=%s supported=%v",
			repHybrid.LocalAlgIDHex, repHybrid.DraftAlgIDHex, repHybrid.DraftProfileSupported)
	}
	if repHybrid.Rows[6].Track != TrackDips12Extrapolated1MB || !repHybrid.Rows[6].SizeOnlyExtrapolation {
		t.Fatalf("Hybrid 100%% Track A must be labeled size-only extrapolation: %+v", repHybrid.Rows[6])
	}
	if repHybrid.Rows[7].Track != TrackDIP0003TxV38MWU || repHybrid.Rows[7].SizeOnlyExtrapolation {
		t.Fatalf("Hybrid 100%% Track B should not be extrapolation: %+v", repHybrid.Rows[7])
	}

	// Strict cap invariance across every row (both ML-DSA-44 and Hybrid)
	for _, rep := range []*Report{repML44, repHybrid} {
		for _, r := range rep.Rows {
			if r.Track == TrackDips12Opcode1MB || r.Track == TrackDips12Extrapolated1MB {
				if r.BaseBytesPerBlock > LegacyMaxBlockBytes || r.WireBytesPerBlock != r.BaseBytesPerBlock {
					t.Fatalf("Track A (%d%%) cap/wire error: %+v", r.AdoptionPct, r)
				}
			} else {
				if r.BaseBytesPerBlock > DIP0003MaxBaseBytes || r.BlockWeightWU > DIP0003MaxBlockWeight || r.PQSigOpsPerBlock > DIP0003MaxPQSigOps || r.WireBytesPerBlock != r.BaseBytesPerBlock+r.WitnessBytesPerBlock {
					t.Fatalf("Track B (%d%%) cap/wire error: %+v", r.AdoptionPct, r)
				}
			}
		}
	}

	mdML44 := repML44.RenderMarkdown()
	if !strings.Contains(mdML44, "Local `pkg/pqc` ID `0x01`") || !strings.Contains(mdML44, "draft ID `0x03`") {
		t.Fatalf("ML-DSA-44 markdown missing distinct registry IDs:\n%s", mdML44)
	}
	mdHybrid := repHybrid.RenderMarkdown()
	if !strings.Contains(mdHybrid, "dips12_size_extrapolation_1mb") || !strings.Contains(mdHybrid, "Yes (size-only)") {
		t.Fatalf("Hybrid markdown missing explicit extrapolation label:\n%s", mdHybrid)
	}
}

func TestConfigValidationRejectsBadInputs(t *testing.T) {
	fixedV3Base := BlockHeaderBytes + TxCountCompactBytes + V3CoinbaseBaseBytes
	maxAuxDefault := DIP0003MaxBaseBytes - fixedV3Base

	badConfigs := []Config{
		{Algorithm: pqc.AlgorithmID(0x99)},
		{Algorithm: pqc.AlgMLDSA44, AdoptionPcts: []int{-1}},
		{Algorithm: pqc.AlgMLDSA44, AdoptionPcts: []int{101}},
		{Algorithm: pqc.AlgMLDSA44, AuxPoWBytes: -10},
		{Algorithm: pqc.AlgMLDSA44, AuxPoWBytes: LegacyMaxBlockBytes},
		{Algorithm: pqc.AlgMLDSA44, AuxPoWBytes: maxAuxDefault + 1},
		{Algorithm: pqc.AlgMLDSA44, AuxPoWBytes: math.MaxInt},
		{Algorithm: pqc.AlgMLDSA44, VerifyIterations: -1},
		{Algorithm: pqc.AlgMLDSA44, WorkloadMix: []TxTemplate{{Name: "bad", Inputs: 0, Outputs: 1, Weight: 1}}},
		{Algorithm: pqc.AlgMLDSA44, OverrideVerifyMs: &VerifyTimings{ECDSAVerifyMs: -0.1, PQVerifyMs: 0.1}},
	}
	for i, cfg := range badConfigs {
		if _, err := Run(cfg); err == nil {
			t.Fatalf("case %d: expected validation error", i)
		} else if i > 0 && !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("case %d: got %v, want ErrInvalidConfig", i, err)
		}
	}

	// Exact upper bound succeeds with zero transactions and never exceeds 1,000,000 base bytes
	edgeRep, err := Run(Config{
		Algorithm:        pqc.AlgMLDSA44,
		AuxPoWBytes:      maxAuxDefault,
		OverrideVerifyMs: &VerifyTimings{ECDSAVerifyMs: 0.05, PQVerifyMs: 0.10},
	})
	if err != nil {
		t.Fatalf("exact upper-bound auxpow_bytes %d failed: %v", maxAuxDefault, err)
	}
	for _, row := range edgeRep.Rows {
		if row.TxPerBlock != 0 || row.BaseBytesPerBlock > LegacyMaxBlockBytes {
			t.Fatalf("unexpected upper-bound row: %+v", row)
		}
	}
}
