package audit

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex decode %q: %v", s, err)
	}
	return b
}

func makeP2PKScript(pubKey []byte) string {
	out := make([]byte, 0, len(pubKey)+2)
	out = append(out, byte(len(pubKey)))
	out = append(out, pubKey...)
	out = append(out, 0xac)
	return hex.EncodeToString(out)
}

func makeP2PKHScript(h [20]byte) string {
	out := []byte{0x76, 0xa9, 0x14}
	out = append(out, h[:]...)
	out = append(out, 0x88, 0xac)
	return hex.EncodeToString(out)
}

func makeP2SHScript(h [20]byte) string {
	out := []byte{0xa9, 0x14}
	out = append(out, h[:]...)
	out = append(out, 0x87)
	return hex.EncodeToString(out)
}

func makeP2PKHScriptSig(pubKey []byte) string {
	// Minimal syntactically valid DER signature + SIGHASH_ALL (0x01)
	sig := append([]byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01}, 0x01)
	out := make([]byte, 0, 1+len(sig)+1+len(pubKey))
	out = append(out, byte(len(sig)))
	out = append(out, sig...)
	out = append(out, byte(len(pubKey)))
	out = append(out, pubKey...)
	return hex.EncodeToString(out)
}

func makeBareMultisig2of2(pk1, pk2 []byte) string {
	out := []byte{0x52} // OP_2
	out = append(out, byte(len(pk1)))
	out = append(out, pk1...)
	out = append(out, byte(len(pk2)))
	out = append(out, pk2...)
	out = append(out, 0x52, 0xae) // OP_2 OP_CHECKMULTISIG
	return hex.EncodeToString(out)
}

func TestScriptClassificationAndExtraction(t *testing.T) {
	pkComp := mustHex(t, "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
	pkUncomp := append([]byte{0x04}, make([]byte, 64)...)
	h := Hash160(pkComp)

	cases := []struct {
		name      string
		scriptHex string
		wantClass ScriptClass
		wantHash  bool
	}{
		{"p2pk_compressed", makeP2PKScript(pkComp), ClassP2PK, false},
		{"p2pk_uncompressed", makeP2PKScript(pkUncomp), ClassP2PK, false},
		{"p2pkh", makeP2PKHScript(h), ClassP2PKHUnexposed, true},
		{"p2sh", makeP2SHScript(h), ClassP2SH, false},
		{"bare_multisig", makeBareMultisig2of2(pkComp, pkComp), ClassBareMultisig, false},
		{"op_return", "6a0444505131", ClassOpReturn, false},
		{"empty", "", ClassOther, false},
		{"nonstandard", "515193", ClassOther, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			class, gotHash, hasHash := ClassifyScriptPubKey(mustHex(t, tc.scriptHex))
			if class != tc.wantClass || hasHash != tc.wantHash {
				t.Fatalf("Classify = (%s, hasHash=%v), want (%s, %v)", class, hasHash, tc.wantClass, tc.wantHash)
			}
			if tc.wantHash && gotHash != h {
				t.Fatalf("hash160 mismatch: got %x, want %x", gotHash, h)
			}
		})
	}

	// ExtractRevealedP2PKHHash positive & negative cases
	sigHex := makeP2PKHScriptSig(pkComp)
	gotH, ok := ExtractRevealedP2PKHHash(mustHex(t, sigHex))
	if !ok || gotH != h {
		t.Fatalf("ExtractRevealedP2PKHHash valid = (%x, %v), want (%x, true)", gotH, ok, h)
	}
	if _, ok := ExtractRevealedP2PKHHash(mustHex(t, "00")); ok {
		t.Fatal("expected non-push scriptSig to return false")
	}
	// Wrong DER prefix (0x31 instead of 0x30)
	badSig := mustHex(t, sigHex)
	badSig[1] = 0x31
	if _, ok := ExtractRevealedP2PKHHash(badSig); ok {
		t.Fatal("expected non-DER signature prefix to return false")
	}
}

func TestBlockReplayDistinguishesExposedAndUnexposed(t *testing.T) {
	pkMiner := mustHex(t, "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
	pkAlice := mustHex(t, "03c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5")
	pkBob := mustHex(t, "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9")
	pkCarol := mustHex(t, "03fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556")

	hAlice := Hash160(pkAlice)
	hBob := Hash160(pkBob)
	hCarol := Hash160(pkCarol)
	var p2shHash [20]byte
	p2shHash[0] = 0xaa

	tx0 := "1111111111111111111111111111111111111111111111111111111111111111"
	tx1 := "2222222222222222222222222222222222222222222222222222222222222222"

	blk0 := Block{
		Height: 0,
		Transactions: []Transaction{{
			TxID:   tx0,
			Inputs: []TxInput{{Coinbase: true}},
			Outputs: []TxOutput{
				{ValueKoinu: 10_000 * KoinuPerDOGE, ScriptPubKeyHex: makeP2PKScript(pkMiner)},                 // vout 0: P2PK (exposed)
				{ValueKoinu: 5_000 * KoinuPerDOGE, ScriptPubKeyHex: makeP2PKHScript(hAlice)},                  // vout 1: Alice P2PKH (spent in blk1)
				{ValueKoinu: 50 * KoinuPerDOGE, ScriptPubKeyHex: makeP2PKHScript(hBob)},                       // vout 2: Bob P2PKH (never spent)
				{ValueKoinu: 500_000 * KoinuPerDOGE, ScriptPubKeyHex: makeP2SHScript(p2shHash)},               // vout 3: P2SH
				{ValueKoinu: 2_000_000 * KoinuPerDOGE, ScriptPubKeyHex: makeBareMultisig2of2(pkMiner, pkBob)}, // vout 4: Bare multisig (exposed)
				{ValueKoinu: 0, ScriptPubKeyHex: "6a0444505131"},                                              // vout 5: OP_RETURN (skipped)
			},
		}},
	}
	// Block 1: Alice spends vout 1 (exposing pkAlice) and reuses her own P2PKH address for 2,500 DOGE change,
	// while sending 2,500 DOGE to Carol's fresh never-spent P2PKH address.
	blk1 := Block{
		Height: 1,
		Transactions: []Transaction{{
			TxID: tx1,
			Inputs: []TxInput{{
				PrevTxID:     tx0,
				PrevVout:     1,
				ScriptSigHex: makeP2PKHScriptSig(pkAlice),
			}},
			Outputs: []TxOutput{
				{ValueKoinu: 2_500 * KoinuPerDOGE, ScriptPubKeyHex: makeP2PKHScript(hAlice)}, // Reused -> P2PKH-exposed!
				{ValueKoinu: 2_500 * KoinuPerDOGE, ScriptPubKeyHex: makeP2PKHScript(hCarol)}, // Fresh -> P2PKH-unexposed!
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

	if !rep.ReadOnly || rep.PrivateKeysTouched {
		t.Fatalf("expected strictly read-only metadata: %+v", rep)
	}
	if rep.TotalUTXOs != 6 || rep.UnspendableSkipped != 1 {
		t.Fatalf("TotalUTXOs=%d UnspendableSkipped=%d, want 6 and 1", rep.TotalUTXOs, rep.UnspendableSkipped)
	}
	// Total supply = 10,000 + 2,500 + 2,500 + 50 + 500,000 + 2,000,000 = 2,515,050 DOGE
	if rep.TotalDOGE != "2515050.00000000" {
		t.Fatalf("TotalDOGE = %s, want 2515050.00000000", rep.TotalDOGE)
	}
	// Exposed = 10,000 (P2PK) + 2,500 (Alice reused P2PKH) + 2,000,000 (bare multisig) = 2,012,500 DOGE (3 UTXOs)
	if rep.ImmediatelyExposedUTXOs != 3 || rep.ImmediatelyExposedDOGE != "2012500.00000000" {
		t.Fatalf("Exposed = (%d, %s), want (3, 2012500.00000000)", rep.ImmediatelyExposedUTXOs, rep.ImmediatelyExposedDOGE)
	}

	byClass := make(map[ScriptClass]ClassStats)
	for _, cs := range rep.ByClass {
		byClass[cs.Class] = cs
	}
	if byClass[ClassP2PK].UTXOCount != 1 || byClass[ClassP2PK].DOGE != "10000.00000000" {
		t.Fatalf("unexpected P2PK stats: %+v", byClass[ClassP2PK])
	}
	if byClass[ClassP2PKHExposed].UTXOCount != 1 || byClass[ClassP2PKHExposed].DOGE != "2500.00000000" {
		t.Fatalf("unexpected P2PKH-exposed stats: %+v", byClass[ClassP2PKHExposed])
	}
	if byClass[ClassP2PKHUnexposed].UTXOCount != 2 || byClass[ClassP2PKHUnexposed].DOGE != "2550.00000000" {
		t.Fatalf("unexpected P2PKH-unexposed stats: %+v", byClass[ClassP2PKHUnexposed])
	}
	if byClass[ClassP2SH].UTXOCount != 1 || byClass[ClassP2SH].DOGE != "500000.00000000" {
		t.Fatalf("unexpected P2SH stats: %+v", byClass[ClassP2SH])
	}

	// Privacy-preserving check: neither JSON nor Markdown may leak individual txids or pubkeys.
	rawJSON, err := rep.RenderJSON()
	if err != nil {
		t.Fatalf("RenderJSON: %v", err)
	}
	md := rep.RenderMarkdown()
	for _, secret := range []string{tx0, tx1, hex.EncodeToString(pkAlice), hex.EncodeToString(pkMiner)} {
		if strings.Contains(string(rawJSON), secret) || strings.Contains(md, secret) {
			t.Fatalf("report leaked individual chain identifier %s", secret)
		}
	}
}

func TestReadOnlyRPCAllowlistAndScan(t *testing.T) {
	pkAlice := mustHex(t, "03c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5")
	hAlice := Hash160(pkAlice)

	var calledMethods []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		calledMethods = append(calledMethods, req.Method)
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "getblockcount":
			_, _ = w.Write([]byte(`{"result":1,"error":null,"id":"dogepq-audit"}`))
		case "getblockhash":
			height := int(req.Params[0].(float64))
			if height == 0 {
				_, _ = w.Write([]byte(`{"result":"hash0","error":null,"id":"dogepq-audit"}`))
			} else {
				_, _ = w.Write([]byte(`{"result":"hash1","error":null,"id":"dogepq-audit"}`))
			}
		case "getblock":
			hash := req.Params[0].(string)
			if hash == "hash0" {
				resp := map[string]any{
					"result": map[string]any{
						"height": 0,
						"tx": []map[string]any{{
							"txid": "aaaa",
							"vin":  []map[string]any{{"coinbase": "00"}},
							"vout": []map[string]any{
								{"value": 100.5, "scriptPubKey": map[string]any{"hex": makeP2PKHScript(hAlice)}},
							},
						}},
					},
				}
				_ = json.NewEncoder(w).Encode(resp)
			} else {
				resp := map[string]any{
					"result": map[string]any{
						"height": 1,
						"tx": []map[string]any{{
							"txid": "bbbb",
							"vin": []map[string]any{{
								"txid":      "aaaa",
								"vout":      0,
								"scriptSig": map[string]any{"hex": makeP2PKHScriptSig(pkAlice)},
							}},
							"vout": []map[string]any{
								{"value": 99.25, "scriptPubKey": map[string]any{"hex": makeP2PKHScript(hAlice)}},
							},
						}},
					},
				}
				_ = json.NewEncoder(w).Encode(resp)
			}
		default:
			http.Error(w, "unexpected method", http.StatusForbidden)
		}
	}))
	defer srv.Close()

	client, err := NewRPCClient(srv.URL, "user", "pass", 5*time.Second)
	if err != nil {
		t.Fatalf("NewRPCClient: %v", err)
	}

	// Wallet / mutating RPCs MUST be rejected client-side before sending any HTTP request.
	for _, forbidden := range []string{"dumpprivkey", "listunspent", "sendrawtransaction", "signrawtransaction", "walletpassphrase"} {
		if err := client.Call(context.Background(), forbidden, nil, nil); !errors.Is(err, ErrDisallowedRPCMethod) {
			t.Fatalf("Call(%q) err = %v, want ErrDisallowedRPCMethod", forbidden, err)
		}
	}
	if len(calledMethods) != 0 {
		t.Fatalf("disallowed methods made %d outbound HTTP calls", len(calledMethods))
	}

	genesis, err := ScanBlockRange(context.Background(), client, "regtest", 0, 0)
	if err != nil || genesis.BlocksScanned != 1 || genesis.TotalUTXOs != 0 {
		t.Fatalf("genesis coinbase must not enter the UTXO set: %+v, %v", genesis, err)
	}
	// Full scan from genesis (height 0..tip)
	rep, err := ScanBlockRange(context.Background(), client, "regtest", 0, -1)
	if err != nil {
		t.Fatalf("ScanBlockRange(0, -1): %v", err)
	}
	if rep.PartialHistoryCaveat {
		t.Fatal("genesis scan should not set PartialHistoryCaveat")
	}
	if rep.BlocksScanned != 2 || rep.ImmediatelyExposedUTXOs != 1 || rep.ImmediatelyExposedDOGE != "99.25000000" {
		t.Fatalf("unexpected RPC scan report: %+v", rep)
	}

	// Partial scan starting above genesis MUST flag PartialHistoryCaveat
	partialRep, err := ScanBlockRange(context.Background(), client, "regtest", 1, 1)
	if err != nil {
		t.Fatalf("ScanBlockRange(1, 1): %v", err)
	}
	if !partialRep.PartialHistoryCaveat || partialRep.CaveatNote == "" {
		t.Fatalf("expected PartialHistoryCaveat=true for start_height=1, got %+v", partialRep)
	}

	// Reject endHeight < -1
	if _, err := ScanBlockRange(context.Background(), client, "regtest", 0, -2); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("ScanBlockRange(0, -2) err = %v, want ErrInvalidInput", err)
	}

	// Reject mismatched block height returned by RPC node
	badHeightSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		if req.Method == "getblockhash" {
			_, _ = w.Write([]byte(`{"result":"h0","error":null,"id":"1"}`))
			return
		}
		_, _ = w.Write([]byte(`{"result":{"height":99,"tx":[]},"error":null,"id":"1"}`))
	}))
	defer badHeightSrv.Close()
	badClient, _ := NewRPCClient(badHeightSrv.URL, "", "", 5*time.Second)
	if _, err := ScanBlockRange(context.Background(), badClient, "regtest", 0, 0); !errors.Is(err, ErrRPCFailure) {
		t.Fatalf("mismatched RPC height err = %v, want ErrRPCFailure", err)
	}
}

func TestValidationAndAmountParsingEdgeCases(t *testing.T) {
	// Duplicate outpoint must fail
	aud := NewAuditor("snapshot", "regtest")
	err := aud.ApplySnapshot(Snapshot{
		Height: 10,
		UTXOs: []SnapshotUTXO{
			{TxID: "aa", Vout: 0, ValueKoinu: 100, ScriptPubKeyHex: "51"},
			{TxID: "AA", Vout: 0, ValueKoinu: 200, ScriptPubKeyHex: "51"},
		},
	})
	if !errors.Is(err, ErrDuplicateOutPoint) {
		t.Fatalf("duplicate outpoint err = %v, want ErrDuplicateOutPoint", err)
	}

	// Overflow protection
	if _, err := safeAddUint64(math.MaxUint64, 1); !errors.Is(err, ErrKoinuOverflow) {
		t.Fatalf("safeAddUint64 overflow err = %v, want ErrKoinuOverflow", err)
	}

	// Exact decimal parsing
	validAmounts := map[string]uint64{
		"0":            0,
		"0.00000001":   1,
		"1e-08":        1,
		"12.34567890":  1234567890,
		"10000":        10000 * KoinuPerDOGE,
		"1.5000000000": 150000000,
	}
	for s, want := range validAmounts {
		got, err := parseDOGEAmountToKoinu(s)
		if err != nil || got != want {
			t.Fatalf("parseDOGEAmountToKoinu(%q) = (%d, %v), want (%d, nil)", s, got, err, want)
		}
	}
	for _, bad := range []string{"", "-1", "1.000000001", "abc", "1.2.3"} {
		if _, err := parseDOGEAmountToKoinu(bad); err == nil {
			t.Fatalf("parseDOGEAmountToKoinu(%q) expected error", bad)
		}
	}
}

func TestRPCOnlyUsesLoopback(t *testing.T) {
	for _, endpoint := range []string{"http://example.org", "http://192.0.2.1", "http://localhost", "http://127.0.0.1/wallet/foo", "http://127.0.0.1:bad", "ftp://[::1]"} {
		if _, err := NewRPCClient(endpoint, "", "", 0); !errors.Is(err, ErrInvalidInput) {
			t.Fatal("accepted non-local or malformed URL")
		}
	}
	if _, err := NewRPCClient("http://[::1]:18443", "", "", 0); err != nil {
		t.Fatal(err)
	}
}
