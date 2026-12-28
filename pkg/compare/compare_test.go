package compare

import (
	"errors"
	"strings"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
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
		// ML-DSA-44 dips#12 payload: 2420 + 1 + 1312 = 3733 B = 7*520 + 93
		// Framing: 7*(3+520) + (2+93) = 3661 + 95 = 3756 B
		{2420 + 1 + 1312, 3756},
	}
	for _, tc := range cases {
		if got := PushChunkedScriptBytes(tc.payload); got != tc.want {
			t.Fatalf("PushChunkedScriptBytes(%d) = %d, want %d", tc.payload, got, tc.want)
		}
	}

	// Standard 1-in-2-out legacy P2PKH tx:
	// 4 (ver) + 1 (inCnt) + (32+4+1+107+4=148) + 1 (outCnt) + 2*(8+1+25=34) + 4 (lock) = 226 B
	if got := LegacyP2PKHTxBytes(1, 2); got != 226 {
		t.Fatalf("LegacyP2PKHTxBytes(1,2) = %d, want 226", got)
	}

	// DIP-PQ-0003 1-in-2-out ML-DSA-44 tx:
	// Base: 4 + 1 + 41 + 1 + 2*(8+1+36=45) + 4 = 141 B
	// Witness: 2(marker+flag) + (1+1+1 + 3(varint 1312)+1312 + 3(varint 2420)+2420) = 2 + 3741 = 3743 B
	base, wit := DIP0003TxV3Sizes(1, 2, 1312, 2420)
	if base != 141 || wit != 3743 {
		t.Fatalf("DIP0003TxV3Sizes(1,2,1312,2420) = (%d, %d), want (141, 3743)", base, wit)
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

func TestDualTrackComparisonDeterministicBehavior(t *testing.T) {
	rep, err := Run(Config{
		Algorithm: pqc.AlgHybridSecp256k1MLDSA44,
		OverrideVerifyMs: &VerifyTimings{
			ECDSAVerifyMs: 0.05,
			PQVerifyMs:    0.16,
		},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	// 4 adoption levels (0, 10, 50, 100) * 2 tracks = 8 rows
	if len(rep.Rows) != 8 {
		t.Fatalf("got %d rows, want 8", len(rep.Rows))
	}
	if rep.ScopeCaveat == "" {
		t.Fatal("expected non-empty ScopeCaveat")
	}

	// At 0% PQ adoption, both tracks must report identical legacy capacity
	dips0 := rep.Rows[0]
	v30 := rep.Rows[1]
	if dips0.AdoptionPct != 0 || v30.AdoptionPct != 0 {
		t.Fatalf("unexpected first rows adoption: %d, %d", dips0.AdoptionPct, v30.AdoptionPct)
	}
	if dips0.TxPerBlock != v30.TxPerBlock || dips0.WireBytesPerBlock != v30.WireBytesPerBlock {
		t.Fatalf("0%% adoption mismatch: dips12=%+v vs dip0003=%+v", dips0, v30)
	}

	// Every row MUST strictly respect its track's consensus block bounds (no rounding overrun)
	for _, r := range rep.Rows {
		if r.Track == TrackDips12Opcode1MB && r.BaseBytesPerBlock > LegacyMaxBlockBytes {
			t.Fatalf("dips#12 row (%d%%) exceeded 1MB cap: %d", r.AdoptionPct, r.BaseBytesPerBlock)
		}
		if r.Track == TrackDIP0003TxV38MWU {
			if r.BaseBytesPerBlock > DIP0003MaxBaseBytes || r.BlockWeightWU > DIP0003MaxBlockWeight || r.PQSigOpsPerBlock > DIP0003MaxPQSigOps {
				t.Fatalf("DIP-0003 row (%d%%) exceeded candidate block caps: %+v", r.AdoptionPct, r)
			}
		}
	}

	// At 100% PQ adoption:
	// - Track B (Tx v3 8M WU) must allow significantly more tx/block than Track A (1MB legacy cap)
	// - Track B must honestly report higher WireBytesPerBlock and AnnualChainGrowthGB than Track A
	dips100 := rep.Rows[6]
	v3100 := rep.Rows[7]
	if dips100.TxPerBlock >= v3100.TxPerBlock {
		t.Fatalf("expected DIP-0003 tx/blk (%d) > dips#12 tx/blk (%d) at 100%%", v3100.TxPerBlock, dips100.TxPerBlock)
	}
	if v3100.WireBytesPerBlock <= dips100.WireBytesPerBlock || v3100.AnnualChainGrowthGB <= dips100.AnnualChainGrowthGB {
		t.Fatalf("expected DIP-0003 wire/disk growth to reflect real larger blocks: v3=%d vs dips12=%d",
			v3100.WireBytesPerBlock, dips100.WireBytesPerBlock)
	}

	md := rep.RenderMarkdown()
	if !strings.Contains(md, "Scope Caveat") || !strings.Contains(md, "dips12_opcode_1mb") || !strings.Contains(md, "dip0003_txv3_8mwu") {
		t.Fatalf("markdown output missing expected sections:\n%s", md)
	}
}

func TestConfigValidationRejectsBadInputs(t *testing.T) {
	badConfigs := []Config{
		{Algorithm: pqc.AlgorithmID(0x99)},
		{Algorithm: pqc.AlgMLDSA44, AdoptionPcts: []int{-1}},
		{Algorithm: pqc.AlgMLDSA44, AdoptionPcts: []int{101}},
		{Algorithm: pqc.AlgMLDSA44, AuxPoWBytes: -10},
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
}
