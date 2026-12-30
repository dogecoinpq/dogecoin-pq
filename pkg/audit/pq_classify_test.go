package audit

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

func makeLocalP2PQHScript(ver, alg byte, pkHash []byte) string {
	out := append([]byte{0x00, 0x22, ver, alg}, pkHash...)
	return hex.EncodeToString(out)
}

func makeDualRegtestScript(pqHash, ecHash []byte) string {
	out := append([]byte{37, 'D', 'P', 'Q', 'H', 0x01}, pqHash...)
	out = append(out, 0x75, 0x6d, 0x6d, 0x6d, 0x6d, 0x76, 0xa9, 0x14)
	out = append(out, ecHash...)
	out = append(out, 0x88, 0xac)
	return hex.EncodeToString(out)
}

func makeUpstreamCheckSigPQBareScript(draftAlg byte, pkHash []byte, tail []byte) string {
	out := append([]byte{33, draftAlg}, pkHash...)
	out = append(out, 0xb8)
	out = append(out, tail...)
	return hex.EncodeToString(out)
}

func makeDIP360DraftScript(opVersion byte, program []byte) string {
	out := append([]byte{opVersion, byte(len(program))}, program...)
	return hex.EncodeToString(out)
}

func TestPQTemplateClassificationAndIsolation(t *testing.T) {
	hash32 := bytes.Repeat([]byte{0xab}, 32)
	zero32 := make([]byte, 32)
	hash20 := bytes.Repeat([]byte{0xcd}, 20)
	zero20 := make([]byte, 20)

	tailSLH := []byte{0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x51}
	tailML44 := []byte{0x6d, 0x6d, 0x6d, 0x6d, 0x75, 0x51}
	tailML87 := []byte{0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x6d, 0x75, 0x51}

	cases := []struct {
		name      string
		scriptHex string
		wantClass ScriptClass
		wantPQ    bool
	}{
		// Local DIP-PQ-0003 native P2PQH positive cases
		{"p2pqh_mldsa44", makeLocalP2PQHScript(0x00, 0x01, hash32), ClassP2PQH, true},
		{"p2pqh_mldsa65", makeLocalP2PQHScript(0x00, 0x02, hash32), ClassP2PQH, true},
		{"p2pqh_slh128s", makeLocalP2PQHScript(0x00, 0x03, hash32), ClassP2PQH, true},
		{"p2pqh_hybrid11", makeLocalP2PQHScript(0x00, 0x11, hash32), ClassP2PQH, true},
		// Local P2PQH negative cases
		{"p2pqh_reserved_fndsa_04", makeLocalP2PQHScript(0x00, 0x04, hash32), ClassOther, false},
		{"p2pqh_upstream_id_05_rejected", makeLocalP2PQHScript(0x00, 0x05, hash32), ClassOther, false},
		{"p2pqh_wrong_version_01", makeLocalP2PQHScript(0x01, 0x01, hash32), ClassOther, false},
		{"p2pqh_zero_hash", makeLocalP2PQHScript(0x00, 0x01, zero32), ClassOther, false},
		{"p2pqh_short", makeLocalP2PQHScript(0x00, 0x01, hash32[:31]), ClassOther, false},

		// Local Regtest 68-byte dual template positive & negative cases
		{"dual_regtest_valid", makeDualRegtestScript(hash32, hash20), ClassDualRegtest, true},
		{"dual_regtest_zero_pq", makeDualRegtestScript(zero32, hash20), ClassOther, false},
		{"dual_regtest_zero_ec", makeDualRegtestScript(hash32, zero20), ClassOther, false},
		{"dual_regtest_wrong_version", strings.Replace(makeDualRegtestScript(hash32, hash20), "4450514801", "4450514802", 1), ClassOther, false},
		{"dual_regtest_extra_byte", makeDualRegtestScript(hash32, hash20) + "00", ClassOther, false},

		// Upstream dogecoin/dips#12 bare OP_CHECKSIGPQ positive cases
		{"upstream_slh128s_02", makeUpstreamCheckSigPQBareScript(0x02, hash32, tailSLH), ClassCheckSigPQBare, true},
		{"upstream_ml44_03", makeUpstreamCheckSigPQBareScript(0x03, hash32, tailML44), ClassCheckSigPQBare, true},
		{"upstream_ml87_05", makeUpstreamCheckSigPQBareScript(0x05, hash32, tailML87), ClassCheckSigPQBare, true},
		// Upstream isolation & malformed tail negative cases
		{"upstream_local_id_01_rejected", makeUpstreamCheckSigPQBareScript(0x01, hash32, tailML44), ClassOther, false},
		{"upstream_local_hybrid_11_rejected", makeUpstreamCheckSigPQBareScript(0x11, hash32, tailML44), ClassOther, false},
		{"upstream_mismatched_tail", makeUpstreamCheckSigPQBareScript(0x03, hash32, tailSLH), ClassOther, false},
		{"upstream_zero_hash", makeUpstreamCheckSigPQBareScript(0x03, zero32, tailML44), ClassOther, false},
		{"upstream_wrong_opcode", strings.Replace(makeUpstreamCheckSigPQBareScript(0x03, hash32, tailML44), "b8", "61", 1), ClassOther, false},

		// External DIP-360 native witness program (OP_2 / OP_3 + PUSH32 <32B non-zero>) positive & negative cases
		{"dip360_v2_valid", makeDIP360DraftScript(0x52, hash32), ClassDIP360Draft, true},
		{"dip360_v3_valid", makeDIP360DraftScript(0x53, hash32), ClassDIP360Draft, true},
		{"dip360_v1_taproot_rejected", makeDIP360DraftScript(0x51, hash32), ClassOther, false},
		{"dip360_v4_unsupported_rejected", makeDIP360DraftScript(0x54, hash32), ClassOther, false},
		{"dip360_zero_program_rejected", makeDIP360DraftScript(0x53, zero32), ClassOther, false},
		{"dip360_wrong_length_rejected", makeDIP360DraftScript(0x53, hash32[:31]), ClassOther, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			class, _, hasP2PKH := ClassifyScriptPubKey(mustHex(t, tc.scriptHex))
			if class != tc.wantClass || hasP2PKH {
				t.Fatalf("Classify = (%s, hasP2PKH=%v), want (%s, false)", class, hasP2PKH, tc.wantClass)
			}
			if class.IsPQTemplate() != tc.wantPQ {
				t.Fatalf("IsPQTemplate(%s) = %v, want %v", class, class.IsPQTemplate(), tc.wantPQ)
			}
			if class.IsImmediatelyExposed() {
				t.Fatalf("PQ/Other class %s must not report IsImmediatelyExposed", class)
			}
		})
	}
}

func TestBlockReplayTracksPQMigratedSupply(t *testing.T) {
	pkAlice := mustHex(t, "03c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5")
	hAlice := Hash160(pkAlice)
	hash32 := bytes.Repeat([]byte{0x42}, 32)
	hash20 := bytes.Repeat([]byte{0x24}, 20)
	tailML44 := []byte{0x6d, 0x6d, 0x6d, 0x6d, 0x75, 0x51}

	tx0 := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	tx1 := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

	blk0 := Block{
		Height: 0,
		Transactions: []Transaction{{
			TxID:   tx0,
			Inputs: []TxInput{{Coinbase: true}},
			Outputs: []TxOutput{
				{ValueKoinu: 1_000 * KoinuPerDOGE, ScriptPubKeyHex: makeP2PKHScript(hAlice)},
			},
		}},
	}
	// Block 1: Alice migrates 700 DOGE across all 4 PQ templates and keeps 300 DOGE change on reused P2PKH.
	blk1 := Block{
		Height: 1,
		Transactions: []Transaction{{
			TxID: tx1,
			Inputs: []TxInput{{
				PrevTxID:     tx0,
				PrevVout:     0,
				ScriptSigHex: makeP2PKHScriptSig(pkAlice),
			}},
			Outputs: []TxOutput{
				{ValueKoinu: 350 * KoinuPerDOGE, ScriptPubKeyHex: makeLocalP2PQHScript(0x00, 0x11, hash32)},
				{ValueKoinu: 150 * KoinuPerDOGE, ScriptPubKeyHex: makeDualRegtestScript(hash32, hash20)},
				{ValueKoinu: 100 * KoinuPerDOGE, ScriptPubKeyHex: makeUpstreamCheckSigPQBareScript(0x03, hash32, tailML44)},
				{ValueKoinu: 100 * KoinuPerDOGE, ScriptPubKeyHex: makeDIP360DraftScript(0x53, hash32)},
				{ValueKoinu: 300 * KoinuPerDOGE, ScriptPubKeyHex: makeP2PKHScript(hAlice)},
			},
		}},
	}

	aud := NewAuditor("snapshot", "regtest")
	if err := aud.ApplyBlock(blk0); err != nil {
		t.Fatalf("ApplyBlock 0: %v", err)
	}
	if err := aud.ApplyBlock(blk1); err != nil {
		t.Fatalf("ApplyBlock 1: %v", err)
	}
	rep, err := aud.Report()
	if err != nil {
		t.Fatalf("Report: %v", err)
	}

	if rep.TotalUTXOs != 5 || rep.TotalDOGE != "1000.00000000" {
		t.Fatalf("unexpected totals: %+v", rep)
	}
	if rep.PQTemplateUTXOs != 4 || rep.PQTemplateDOGE != "700.00000000" || rep.PQTemplatePct != 70.0 {
		t.Fatalf("unexpected PQ template totals: utxos=%d doge=%s pct=%.2f", rep.PQTemplateUTXOs, rep.PQTemplateDOGE, rep.PQTemplatePct)
	}
	if rep.ImmediatelyExposedUTXOs != 1 || rep.ImmediatelyExposedDOGE != "300.00000000" {
		t.Fatalf("unexpected exposed totals: utxos=%d doge=%s", rep.ImmediatelyExposedUTXOs, rep.ImmediatelyExposedDOGE)
	}

	byClass := make(map[ScriptClass]ClassStats)
	for _, cs := range rep.ByClass {
		byClass[cs.Class] = cs
	}
	if byClass[ClassP2PQH].DOGE != "350.00000000" || byClass[ClassDualRegtest].DOGE != "150.00000000" ||
		byClass[ClassCheckSigPQBare].DOGE != "100.00000000" || byClass[ClassDIP360Draft].DOGE != "100.00000000" {
		t.Fatalf("unexpected per-class PQ stats: p2pqh=%+v dual=%+v bare=%+v dip360=%+v",
			byClass[ClassP2PQH], byClass[ClassDualRegtest], byClass[ClassCheckSigPQBare], byClass[ClassDIP360Draft])
	}

	md := rep.RenderMarkdown()
	if !strings.Contains(md, "PQ Output Templates Matched") || !strings.Contains(md, "700.00000000 DOGE") {
		t.Fatalf("markdown report missing PQ template summary:\n%s", md)
	}
	rawJSON, err := rep.RenderJSON()
	if err != nil {
		t.Fatalf("RenderJSON: %v", err)
	}
	for _, secret := range []string{tx0, tx1, hex.EncodeToString(pkAlice), hex.EncodeToString(hash32)} {
		if strings.Contains(string(rawJSON), secret) || strings.Contains(md, secret) {
			t.Fatalf("report leaked identifier %s", secret)
		}
	}
}
