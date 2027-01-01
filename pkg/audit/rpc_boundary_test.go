package audit

import (
	"bytes"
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

func TestRPCClientSecurityAndErrorBoundaries(t *testing.T) {
	// 1. NewRPCClient loopback-only & credential-hygiene validation
	badEndpoints := []string{
		"",
		"not-a-url",
		"ftp://127.0.0.1:22555",
		"http://localhost:22555",
		"http://192.168.1.10:22555",
		"http://8.8.8.8:22555",
		"http://user:pass@127.0.0.1:22555",
		"http://127.0.0.1:22555/wallet/main",
		"http://127.0.0.1:22555?foo=bar",
		"http://127.0.0.1:22555#frag",
		"http://[::1%25lo0]:22555",
	}
	for _, ep := range badEndpoints {
		if _, err := NewRPCClient(ep, "", "", time.Second); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("NewRPCClient(%q) err = %v, want ErrInvalidInput", ep, err)
		}
	}

	for _, ep := range []string{"http://127.0.0.1:22555", "http://127.0.0.1:22555/", "https://[::1]:22555"} {
		c, err := NewRPCClient(ep, "u", "p", 0)
		if err != nil {
			t.Fatalf("NewRPCClient(%q): %v", ep, err)
		}
		if c.http.Timeout != 30*time.Second {
			t.Fatalf("default timeout = %v, want 30s", c.http.Timeout)
		}
	}

	// 2. Read-only RPC allowlist enforcement (no wallet / private-key RPCs allowed)
	dummyClient, err := NewRPCClient("http://127.0.0.1:1", "", "", time.Second)
	if err != nil {
		t.Fatalf("NewRPCClient: %v", err)
	}
	for _, method := range []string{"dumpprivkey", "dumpwallet", "listunspent", "getnewaddress", "sendtoaddress", "signrawtransaction", ""} {
		if err := dummyClient.Call(context.Background(), method, nil, nil); !errors.Is(err, ErrDisallowedRPCMethod) {
			t.Fatalf("Call(%q) err = %v, want ErrDisallowedRPCMethod", method, err)
		}
	}

	// 3. HTTP redirect refusal (prevents Basic Auth leakage)
	redirectTargetHit := false
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectTargetHit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL, http.StatusFound)
	}))
	defer redirectSrv.Close()

	redirClient, err := NewRPCClient(redirectSrv.URL, "rpcuser", "rpcpass", 5*time.Second)
	if err != nil {
		t.Fatalf("NewRPCClient(redirect): %v", err)
	}
	if err := redirClient.Call(context.Background(), "getblockcount", nil, nil); !errors.Is(err, ErrRPCFailure) {
		t.Fatalf("redirect Call err = %v, want ErrRPCFailure", err)
	}
	if redirectTargetHit {
		t.Fatal("RPCClient followed HTTP redirect and leaked request to target")
	}

	// 4. HTTP error codes, Basic Auth header, malformed JSON, RPC error code, result mismatch, oversized body, canceled ctx
	var mode string
	var gotUser, gotPass string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUser, gotPass, _ = r.BasicAuth()
		switch mode {
		case "http500":
			w.WriteHeader(http.StatusInternalServerError)
		case "badjson":
			_, _ = w.Write([]byte("{not-json"))
		case "rpcerr":
			_, _ = w.Write([]byte(`{"result":null,"error":{"code":-5}}`))
		case "badresult":
			_, _ = w.Write([]byte(`{"result":"not-an-int","error":null}`))
		case "oversized":
			chunk := bytes.Repeat([]byte(" "), 1024*1024)
			for i := 0; i < 33; i++ {
				_, _ = w.Write(chunk)
			}
		case "ok":
			_, _ = w.Write([]byte(`{"result":42,"error":null}`))
		}
	}))
	defer srv.Close()

	client, err := NewRPCClient(srv.URL, "alice", "secret", 10*time.Second)
	if err != nil {
		t.Fatalf("NewRPCClient(srv): %v", err)
	}

	mode = "ok"
	var tip int64
	if err := client.Call(context.Background(), "getblockcount", nil, &tip); err != nil || tip != 42 {
		t.Fatalf("ok Call = (%d, %v)", tip, err)
	}
	if gotUser != "alice" || gotPass != "secret" {
		t.Fatalf("basic auth mismatch: got (%q, %q)", gotUser, gotPass)
	}

	for _, m := range []string{"http500", "badjson", "rpcerr", "badresult", "oversized"} {
		mode = m
		var out int64
		if err := client.Call(context.Background(), "getblockcount", nil, &out); !errors.Is(err, ErrRPCFailure) {
			t.Fatalf("mode %q Call err = %v, want ErrRPCFailure", m, err)
		}
	}

	// Pre-canceled context returns context.Canceled
	mode = "ok"
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := client.Call(cctx, "getblockcount", nil, &tip); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Call err = %v, want context.Canceled", err)
	}
}

func TestScanBlockRangeBoundariesAndGenesisExclusion(t *testing.T) {
	p2pkCompressed := make([]byte, 35)
	p2pkCompressed[0] = 0x21
	p2pkCompressed[1] = 0x02
	p2pkCompressed[34] = 0xac
	p2pkHex := hex.EncodeToString(p2pkCompressed)

	p2pkh := make([]byte, 25)
	p2pkh[0], p2pkh[1], p2pkh[2], p2pkh[23], p2pkh[24] = 0x76, 0xa9, 0x14, 0x88, 0xac
	p2pkh[3] = 0xaa
	p2pkhHex := hex.EncodeToString(p2pkh)

	tipVal := int64(1)
	badBlockMode := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string `json:"method"`
			Params []any  `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch req.Method {
		case "getblockcount":
			_ = json.NewEncoder(w).Encode(map[string]any{"result": tipVal, "error": nil})
		case "getblockhash":
			h := int64(req.Params[0].(float64))
			_ = json.NewEncoder(w).Encode(map[string]any{"result": map[int64]string{0: "hash0", 1: "hash1"}[h], "error": nil})
		case "getblock":
			hash := req.Params[0].(string)
			if hash == "hash0" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"result": map[string]any{
						"height": 0,
						"tx": []any{
							map[string]any{
								"txid": "genesis_tx",
								"vin":  []any{map[string]any{"coinbase": "04ffff001d"}},
								"vout": []any{map[string]any{"value": 88.0, "scriptPubKey": map[string]any{"hex": p2pkHex}}},
							},
						},
					},
					"error": nil,
				})
				return
			}
			switch badBlockMode {
			case "wrong_height":
				_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"height": 99, "tx": []any{map[string]any{"txid": "t"}}}, "error": nil})
			case "empty_tx":
				_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"height": 1, "tx": []any{}}, "error": nil})
			case "bad_amount":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"result": map[string]any{
						"height": 1,
						"tx": []any{
							map[string]any{
								"txid": "tx1",
								"vin":  []any{map[string]any{"coinbase": "0101"}},
								"vout": []any{map[string]any{"value": -5.0, "scriptPubKey": map[string]any{"hex": p2pkhHex}}},
							},
						},
					},
					"error": nil,
				})
			default:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"result": map[string]any{
						"height": 1,
						"tx": []any{
							map[string]any{
								"txid": "tx1",
								"vin":  []any{map[string]any{"coinbase": "0101"}},
								"vout": []any{map[string]any{"value": 10000.0, "scriptPubKey": map[string]any{"hex": p2pkhHex}}},
							},
						},
					},
					"error": nil,
				})
			}
		}
	}))
	defer srv.Close()

	client, err := NewRPCClient(srv.URL, "", "", 5*time.Second)
	if err != nil {
		t.Fatalf("NewRPCClient: %v", err)
	}

	// Argument guard rails
	if _, err := ScanBlockRange(context.Background(), nil, "regtest", 0, 0); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("nil client err = %v", err)
	}
	if _, err := ScanBlockRange(context.Background(), client, "regtest", -1, 0); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("neg startHeight err = %v", err)
	}
	if _, err := ScanBlockRange(context.Background(), client, "regtest", 0, -2); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("endHeight=-2 err = %v", err)
	}
	if _, err := ScanBlockRange(context.Background(), client, "regtest", 0, math.MaxInt32+1); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("endHeight>MaxInt32 err = %v", err)
	}
	if _, err := ScanBlockRange(context.Background(), client, "regtest", 2, 1); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("start>end err = %v", err)
	}

	// Genesis exclusion + endHeight==-1 auto-tip resolution
	rep, err := ScanBlockRange(context.Background(), client, "regtest", 0, -1)
	if err != nil {
		t.Fatalf("ScanBlockRange(0, -1): %v", err)
	}
	if rep.BlocksScanned != 2 || rep.TotalUTXOs != 1 || rep.TotalKoinu != 10_000*KoinuPerDOGE || rep.PartialHistoryCaveat {
		t.Fatalf("unexpected genesis-to-1 report: %+v", rep)
	}

	// Partial history caveat when startHeight > 0
	repPartial, err := ScanBlockRange(context.Background(), client, "regtest", 1, 1)
	if err != nil {
		t.Fatalf("ScanBlockRange(1, 1): %v", err)
	}
	if !repPartial.PartialHistoryCaveat || repPartial.CaveatNote == "" {
		t.Fatalf("expected partial history caveat when startHeight > 0: %+v", repPartial)
	}

	// Invalid tip from node
	tipVal = -1
	if _, err := ScanBlockRange(context.Background(), client, "regtest", 0, -1); !errors.Is(err, ErrRPCFailure) {
		t.Fatalf("negative tip err = %v", err)
	}
	tipVal = 1

	// Malformed blocks
	badBlockMode = "wrong_height"
	if _, err := ScanBlockRange(context.Background(), client, "regtest", 1, 1); !errors.Is(err, ErrRPCFailure) {
		t.Fatalf("wrong_height err = %v", err)
	}
	badBlockMode = "empty_tx"
	if _, err := ScanBlockRange(context.Background(), client, "regtest", 1, 1); !errors.Is(err, ErrRPCFailure) {
		t.Fatalf("empty_tx err = %v", err)
	}
	badBlockMode = "bad_amount"
	if _, err := ScanBlockRange(context.Background(), client, "regtest", 1, 1); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("bad_amount err = %v", err)
	}
}

func TestParseDOGEAmountToKoinuBoundaries(t *testing.T) {
	valid := []struct {
		in   string
		want uint64
	}{
		{"0", 0},
		{"1", KoinuPerDOGE},
		{" 123.45678901 ", 12345678901},
		{"0.00000001", 1},
		{"5.10000000000", 510000000},
		{"1e-08", 1},
		{"2.5E+2", 250 * KoinuPerDOGE},
	}
	for _, tc := range valid {
		got, err := parseDOGEAmountToKoinu(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("parseDOGEAmountToKoinu(%q) = (%d, %v), want (%d, nil)", tc.in, got, err, tc.want)
		}
	}

	invalid := []string{
		"",
		"-1",
		"-0.00000001",
		"1.2.3",
		"1.000000001",
		"1e999",
		"NaN",
		"Inf",
		"abc",
		"184467440738", // > MaxUint64 / KoinuPerDOGE
	}
	for _, s := range invalid {
		if _, err := parseDOGEAmountToKoinu(s); err == nil {
			t.Fatalf("parseDOGEAmountToKoinu(%q) succeeded, want error", s)
		}
	}
}

func TestAuditorSnapshotMarkExposedBucketsAndScriptEdges(t *testing.T) {
	// 1. Default NewAuditor fields & MarkP2PKHExposed
	aud := NewAuditor("", "")
	if aud.sourceMode != "unknown" || aud.network != "mainnet" {
		t.Fatalf("NewAuditor defaults = (%q, %q)", aud.sourceMode, aud.network)
	}

	var exposedHash [20]byte
	exposedHash[0] = 0x55
	aud.MarkP2PKHExposed(exposedHash)

	p2pkhExposed := make([]byte, 25)
	p2pkhExposed[0], p2pkhExposed[1], p2pkhExposed[2], p2pkhExposed[23], p2pkhExposed[24] = 0x76, 0xa9, 0x14, 0x88, 0xac
	copy(p2pkhExposed[3:23], exposedHash[:])
	p2pkhUnexposed := bytes.Clone(p2pkhExposed)
	p2pkhUnexposed[3] = 0x66

	// 2. ApplySnapshot guard rails
	if err := aud.ApplySnapshot(Snapshot{Height: -1}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("neg snapshot height err = %v", err)
	}
	if err := aud.ApplySnapshot(Snapshot{
		UTXOs:  []SnapshotUTXO{{TxID: "a"}},
		Blocks: []Block{{Height: 1}},
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("both utxos and blocks err = %v", err)
	}
	if err := aud.ApplySnapshot(Snapshot{ExposedP2PKHHashes: []string{"deadbeef"}}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("bad exposed hash len err = %v", err)
	}
	if err := aud.ApplySnapshot(Snapshot{UTXOs: []SnapshotUTXO{{TxID: ""}}}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("missing txid err = %v", err)
	}
	if err := aud.ApplySnapshot(Snapshot{UTXOs: []SnapshotUTXO{{TxID: "t1", ScriptPubKeyHex: "zz"}}}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("bad script hex err = %v", err)
	}

	// Valid snapshot spanning all 5 value buckets + OP_RETURN skipped + duplicate outpoint guard
	snapAud := NewAuditor("snapshot", "regtest")
	snapAud.MarkP2PKHExposed(exposedHash)
	err := snapAud.ApplySnapshot(Snapshot{
		Network: "regtest",
		Height:  100,
		UTXOs: []SnapshotUTXO{
			{TxID: "tx0", Vout: 0, ValueKoinu: KoinuPerDOGE / 2, ScriptPubKeyHex: hex.EncodeToString(p2pkhExposed)},          // < 1 DOGE (exposed)
			{TxID: "tx1", Vout: 0, ValueKoinu: 50 * KoinuPerDOGE, ScriptPubKeyHex: hex.EncodeToString(p2pkhUnexposed)},       // 1 - 100 DOGE
			{TxID: "tx2", Vout: 0, ValueKoinu: 5_000 * KoinuPerDOGE, ScriptPubKeyHex: hex.EncodeToString(p2pkhUnexposed)},    // 100 - 10k DOGE
			{TxID: "tx3", Vout: 0, ValueKoinu: 500_000 * KoinuPerDOGE, ScriptPubKeyHex: hex.EncodeToString(p2pkhExposed)},    // 10k - 1M DOGE (exposed)
			{TxID: "tx4", Vout: 0, ValueKoinu: 2_000_000 * KoinuPerDOGE, ScriptPubKeyHex: hex.EncodeToString(p2pkhExposed)},  // >= 1M DOGE (exposed)
			{TxID: "tx5", Vout: 0, ValueKoinu: 0, ScriptPubKeyHex: "6a0464707177"},                                            // OP_RETURN skipped
		},
	})
	if err != nil {
		t.Fatalf("ApplySnapshot valid: %v", err)
	}
	if err := snapAud.ApplySnapshot(Snapshot{
		Height: 100,
		UTXOs:  []SnapshotUTXO{{TxID: "TX0", Vout: 0, ValueKoinu: 1, ScriptPubKeyHex: hex.EncodeToString(p2pkhExposed)}},
	}); !errors.Is(err, ErrDuplicateOutPoint) {
		t.Fatalf("duplicate outpoint err = %v, want ErrDuplicateOutPoint", err)
	}

	rep, err := snapAud.Report()
	if err != nil {
		t.Fatalf("Report: %v", err)
	}
	if !rep.ReadOnly || rep.PrivateKeysTouched || rep.TotalUTXOs != 5 || rep.UnspendableSkipped != 1 || rep.ImmediatelyExposedUTXOs != 3 {
		t.Fatalf("unexpected snapshot report: %+v", rep)
	}
	for i, bk := range rep.DistributionBuckets {
		if bk.UTXOCount != 1 {
			t.Fatalf("bucket[%d] (%s) count = %d, want 1", i, bk.Label, bk.UTXOCount)
		}
	}
	if rawJSON, err := rep.RenderJSON(); err != nil || !strings.Contains(string(rawJSON), `"private_keys_touched": false`) {
		t.Fatalf("RenderJSON failed: err=%v", err)
	}
	md := rep.RenderMarkdown()
	if !strings.Contains(md, "Unspendable `OP_RETURN` Outputs Skipped") || !strings.Contains(md, "Offline snapshot audit") {
		t.Fatalf("RenderMarkdown missing expected sections:\n%s", md)
	}

	// ApplySnapshot via Blocks + ApplyBlock error guards & out-of-order height bounds
	blkAud := NewAuditor("snapshot", "regtest")
	if err := blkAud.ApplyBlock(Block{Height: -1}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("ApplyBlock(neg height) err = %v", err)
	}
	if err := blkAud.ApplyBlock(Block{Height: 1, Transactions: []Transaction{{TxID: ""}}}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("ApplyBlock(empty txid) err = %v", err)
	}
	if err := blkAud.ApplyBlock(Block{Height: 1, Transactions: []Transaction{{TxID: "t1", Inputs: []TxInput{{ScriptSigHex: "zz"}}}}}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("ApplyBlock(bad script_sig_hex) err = %v", err)
	}
	blkSnapAud := NewAuditor("snapshot", "regtest")
	if err := blkSnapAud.ApplySnapshot(Snapshot{
		Blocks: []Block{
			{Height: 10, Transactions: []Transaction{{TxID: "b10", Inputs: []TxInput{{Coinbase: true}}, Outputs: []TxOutput{{ValueKoinu: 10, ScriptPubKeyHex: hex.EncodeToString(p2pkhUnexposed)}}}}},
			{Height: 5, Transactions: []Transaction{{TxID: "b5", Inputs: []TxInput{{Coinbase: true}}, Outputs: []TxOutput{{ValueKoinu: 20, ScriptPubKeyHex: hex.EncodeToString(p2pkhUnexposed)}}}}},
		},
	}); err != nil {
		t.Fatalf("ApplySnapshot(blocks): %v", err)
	}
	if blkSnapAud.startHeight != 5 || blkSnapAud.endHeight != 10 {
		t.Fatalf("height bounds = (%d, %d), want (5, 10)", blkSnapAud.startHeight, blkSnapAud.endHeight)
	}

	if _, err := safeAddUint64(math.MaxUint64, 1); !errors.Is(err, ErrKoinuOverflow) {
		t.Fatalf("safeAddUint64 overflow err = %v", err)
	}

	// 3. Script parser edge cases (uncompressed pubkeys, bare multisig rejects, OP_PUSHDATA1/2)
	uncompPK := make([]byte, 65)
	uncompPK[0] = 0x04
	compPK := make([]byte, 33)
	compPK[0] = 0x03
	if !isValidPubKeyBytes(uncompPK) || !isValidPubKeyBytes(compPK) || isValidPubKeyBytes([]byte{0x05}) {
		t.Fatal("isValidPubKeyBytes failed boundary checks")
	}

	// Valid 2-of-2 bare multisig mixing compressed + uncompressed pubkeys
	var ms bytes.Buffer
	ms.WriteByte(0x52) // OP_2
	ms.WriteByte(33)
	ms.Write(compPK)
	ms.WriteByte(65)
	ms.Write(uncompPK)
	ms.WriteByte(0x52) // OP_2
	ms.WriteByte(0xae) // OP_CHECKMULTISIG
	if cls, _, _ := ClassifyScriptPubKey(ms.Bytes()); cls != ClassBareMultisig {
		t.Fatalf("valid mixed bare multisig classified as %q", cls)
	}

	// Invalid bare multisig variations (M>N, bad M, bad pushLen, bad pubkey prefix, truncated)
	badMS := [][]byte{
		append([]byte{0x53, 33}, append(compPK, 0x52, 0xae)...), // M=3 > N=2
		append([]byte{0x50, 33}, append(compPK, 0x51, 0xae)...), // bad M opcode
		append([]byte{0x51, 33}, append(compPK, 0x50, 0xae)...), // bad N opcode
		append([]byte{0x51, 34}, append(make([]byte, 34), 0x51, 0xae)...),
		append([]byte{0x51, 33}, append(make([]byte, 33), 0x51, 0xae)...), // invalid 0x00 pubkey prefix
		append([]byte{0x51, 65}, append(compPK, 0x51, 0xae)...),           // pushLen exceeds end
	}
	for i, s := range badMS {
		if isBareMultisig(s) {
			t.Fatalf("badMS[%d] accepted as bare multisig", i)
		}
	}

	// parseDataPushes with OP_PUSHDATA1 (0x4c), OP_PUSHDATA2 (0x4d), and rejection paths
	derSig := append([]byte{0x30}, bytes.Repeat([]byte{0x02}, 70)...)
	var pd1Script bytes.Buffer
	pd1Script.Write([]byte{0x4c, byte(len(derSig))})
	pd1Script.Write(derSig)
	pd1Script.Write([]byte{0x4d, byte(len(uncompPK)), 0x00})
	pd1Script.Write(uncompPK)
	gotHash, ok := ExtractRevealedP2PKHHash(pd1Script.Bytes())
	if !ok || gotHash != Hash160(uncompPK) {
		t.Fatalf("ExtractRevealedP2PKHHash(OP_PUSHDATA1/2) failed: ok=%v", ok)
	}
	for i, badSS := range [][]byte{
		{0x4c},             // truncated OP_PUSHDATA1 len
		{0x4d, 0x01},       // truncated OP_PUSHDATA2 len
		{0x4c, 0x05, 0x01}, // truncated payload
		{0x00},             // unsupported opcode
		{0x01, 0xaa, 0x01, 0xbb, 0x01, 0xcc}, // > maxPushes=2
	} {
		if _, ok := parseDataPushes(badSS, 2); ok {
			t.Fatalf("parseDataPushes(badSS[%d]) succeeded", i)
		}
	}
	// Non-DER first push or invalid pubkey second push rejected
	if _, ok := ExtractRevealedP2PKHHash(append([]byte{0x08, 0x31, 0, 0, 0, 0, 0, 0, 0, 33}, compPK...)); ok {
		t.Fatal("ExtractRevealedP2PKHHash accepted non-DER signature")
	}
}
