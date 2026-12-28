package txv3

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

func runCppOracle(t *testing.T, oracle string, args []string, stdin string) (string, error) {
	t.Helper()
	cmd := exec.Command(oracle, args...)
	cmd.Stdin = strings.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		return strings.TrimSpace(stderr.String()), err
	}
	return strings.TrimSpace(stdout.String()), nil
}

func formatOracleStdin(txHex string, prevouts []TxOut) string {
	var b strings.Builder
	b.WriteString(txHex)
	b.WriteByte('\n')
	fmt.Fprintf(&b, "%d\n", len(prevouts))
	for _, p := range prevouts {
		spkHex := "-"
		if len(p.ScriptPubKey) > 0 {
			spkHex = hex.EncodeToString(p.ScriptPubKey)
		}
		fmt.Fprintf(&b, "%d %s\n", p.ValueKoinu, spkHex)
	}
	return b.String()
}

// TestTxV3CppOpenSSLInterop verifies byte-for-byte parity between Go pkg/txv3
// (cloudflare/circl + decred/secp256k1) and the independent C++17 + OpenSSL 3.5+
// oracle (tools/txv3_verify.cpp) across:
//   1. All 4 multi-input sighash modes in vectors/txv3_v1.json (0x01, 0x03, 0x81, 0x83)
//   2. A single 5-input, 3-output heterogeneous Tx v3 mixing Hybrid 0x11, ML-DSA-44,
//      SLH-DSA-SHA2-128s (0x03), ML-DSA-65, and a legacy non-P2PQH input (WitnessEmpty)
//   3. Negative tamper cases (wrong network, SLH-DSA bit flip, Hybrid ECDSA-only flip,
//      Hybrid ML-DSA-only flip, high-S ECDSA, prevout amount tamper, pubkey tamper,
//      reserved witness type, trailing byte).
func TestTxV3CppOpenSSLInterop(t *testing.T) {
	oracle := os.Getenv("TXV3_CPP_ORACLE")
	if oracle == "" {
		t.Skip("set TXV3_CPP_ORACLE to the compiled tools/txv3_verify.cpp OpenSSL 3.5+ binary")
	}

	// 1. Cross-check every multi-input sighash case in vectors/txv3_v1.json.
	t.Run("vectors-sighash-4-modes", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "txv3_v1.json"))
		if err != nil {
			t.Fatalf("read vectors/txv3_v1.json: %v", err)
		}
		var vf struct {
			Tx struct {
				StrippedHex string `json:"stripped_hex"`
				Prevouts    []struct {
					ValueKoinu      int64  `json:"value_koinu"`
					ScriptPubKeyHex string `json:"script_pubkey_hex"`
				} `json:"prevouts"`
			} `json:"tx"`
			SigHashCases []struct {
				Name        string `json:"name"`
				InputIndex  int    `json:"input_index"`
				SigHashType byte   `json:"sighash_type"`
				AlgID       byte   `json:"alg_id"`
				DigestHex   string `json:"digest_hex"`
			} `json:"sighash_cases"`
		}
		if err := json.Unmarshal(raw, &vf); err != nil {
			t.Fatalf("parse vectors/txv3_v1.json: %v", err)
		}
		prevs := make([]TxOut, len(vf.Tx.Prevouts))
		for i, p := range vf.Tx.Prevouts {
			spk, err := hex.DecodeString(p.ScriptPubKeyHex)
			if err != nil {
				t.Fatal(err)
			}
			prevs[i] = TxOut{ValueKoinu: p.ValueKoinu, ScriptPubKey: spk}
		}
		stdin := formatOracleStdin(vf.Tx.StrippedHex, prevs)
		for _, tc := range vf.SigHashCases {
			got, err := runCppOracle(t, oracle, []string{
				"sighash",
				fmt.Sprintf("%d", tc.InputIndex),
				fmt.Sprintf("%02x", tc.SigHashType),
				fmt.Sprintf("%02x", tc.AlgID),
			}, stdin)
			if err != nil {
				t.Fatalf("%s: C++ sighash failed: %v (%s)", tc.Name, err, got)
			}
			if got != tc.DigestHex {
				t.Fatalf("%s: C++ digest=%s != vector=%s", tc.Name, got, tc.DigestHex)
			}
		}
	})

	// 2. Build a single 5-input, 3-output heterogeneous Tx v3 mixing ALL 4 PQ algorithms
	//    (Hybrid 0x11, ML-DSA-44, SLH-DSA-SHA2-128s, ML-DSA-65) + 1 legacy non-P2PQH input.
	algs := []struct {
		alg  pqc.AlgorithmID
		mode SigHashType
	}{
		{pqc.AlgHybridSecp256k1MLDSA44, SigHashAll},
		{pqc.AlgMLDSA44, SigHashSingle},
		{pqc.AlgSLHDSASHA2128s, SigHashAllAnyoneCanPay},
		{pqc.AlgMLDSA65, SigHashSingleAnyoneCanPay},
	}

	keys := make([]*pqc.KeyPair, len(algs))
	prevouts := make([]TxOut, len(algs)+1)
	inputs := make([]TxIn, len(algs)+1)
	for i, cfg := range algs {
		kp, err := pqc.GenerateKey(cfg.alg)
		if err != nil {
			t.Fatalf("GenerateKey(0x%02x): %v", byte(cfg.alg), err)
		}
		keys[i] = kp
		h, err := address.PubKeyHash(cfg.alg, kp.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		spk, err := P2PQHScriptPubKey(cfg.alg, h)
		if err != nil {
			t.Fatal(err)
		}
		prevouts[i] = TxOut{ValueKoinu: int64(i+1) * 10_000_000_000, ScriptPubKey: spk}
		inputs[i] = TxIn{PrevTxID: [32]byte{byte(i + 1)}, PrevVout: uint32(i), Sequence: 0xffffffff - uint32(i)}
	}
	// Input 4: legacy P2PKH non-P2PQH input (must carry WitnessEmpty 0x00).
	legacySpk := make([]byte, 25)
	legacySpk[0], legacySpk[1], legacySpk[2], legacySpk[23], legacySpk[24] = 0x76, 0xa9, 0x14, 0x88, 0xac
	prevouts[4] = TxOut{ValueKoinu: 5_000_000_000, ScriptPubKey: legacySpk}
	inputs[4] = TxIn{PrevTxID: [32]byte{0x99}, PrevVout: 0, ScriptSig: []byte{0x01, 0xaa}, Sequence: 0xffffffff}

	// 4 outputs (so SIGHASH_SINGLE on input 1 and SIGHASH_SINGLE|ACP on input 3 both have matching outputs).
	outputs := []TxOut{
		{ValueKoinu: 40_000_000_000, ScriptPubKey: prevouts[0].ScriptPubKey},
		{ValueKoinu: 30_000_000_000, ScriptPubKey: prevouts[1].ScriptPubKey},
		{ValueKoinu: 20_000_000_000, ScriptPubKey: prevouts[2].ScriptPubKey},
		{ValueKoinu: 14_900_000_000, ScriptPubKey: legacySpk},
	}

	tx := &Tx{Version: Version3, Inputs: inputs, Outputs: outputs, LockTime: 777_777}
	reqs := make([]InputSignRequest, len(algs))
	for i, cfg := range algs {
		reqs[i] = InputSignRequest{InputIndex: i, SigHashType: cfg.mode, KeyPair: keys[i]}
	}
	if err := SignP2PQHInputs(tx, prevouts, address.Regtest, reqs); err != nil {
		t.Fatalf("SignP2PQHInputs: %v", err)
	}
	if err := VerifyAllP2PQHInputs(tx, prevouts, address.Regtest); err != nil {
		t.Fatalf("Go VerifyAllP2PQHInputs: %v", err)
	}
	fullRaw, err := tx.SerializeFull()
	if err != nil {
		t.Fatalf("SerializeFull: %v", err)
	}
	fullHex := hex.EncodeToString(fullRaw)
	txid, err := tx.TxID()
	if err != nil {
		t.Fatal(err)
	}
	wtxid, err := tx.WTxID()
	if err != nil {
		t.Fatal(err)
	}

	out, err := runCppOracle(t, oracle, []string{"verify", string(address.Regtest)}, formatOracleStdin(fullHex, prevouts))
	if err != nil {
		t.Fatalf("C++ verify heterogeneous 5-input Tx v3 failed: %v (%s)", err, out)
	}
	wantLine := fmt.Sprintf("OK %x %x", txid, wtxid)
	if out != wantLine {
		t.Fatalf("C++ verify output=%q, want %q", out, wantLine)
	}

	// 3. Exhaustive C++ negative checks.
	mustReject := func(name string, net address.Network, raw []byte, p []TxOut) {
		t.Helper()
		msg, err := runCppOracle(t, oracle, []string{"verify", string(net)}, formatOracleStdin(hex.EncodeToString(raw), p))
		if err == nil {
			t.Fatalf("%s: expected C++ oracle rejection, got %q", name, msg)
		}
	}

	// Wrong network context (mainnet instead of regtest).
	mustReject("wrong-network", address.Mainnet, fullRaw, prevouts)

	// Single-bit tamper in SLH-DSA-SHA2-128s (input 2) signature.
	slhPos := bytes.Index(fullRaw, tx.Witnesses[2].Signature[:64])
	if slhPos < 0 {
		t.Fatal("missing SLH-DSA signature in wire bytes")
	}
	badSLH := bytes.Clone(fullRaw)
	badSLH[slhPos+100] ^= 0x01
	mustReject("tampered-slhdsa-sig", address.Regtest, badSLH, prevouts)

	// Single-bit tamper in Hybrid 0x11 ECDSA component ONLY (input 0).
	hybSigPos := bytes.Index(fullRaw, tx.Witnesses[0].Signature[:64])
	if hybSigPos < 0 {
		t.Fatal("missing Hybrid signature in wire bytes")
	}
	badHybEC := bytes.Clone(fullRaw)
	badHybEC[hybSigPos+10] ^= 0x01
	mustReject("tampered-hybrid-ecdsa-only", address.Regtest, badHybEC, prevouts)

	// Single-bit tamper in Hybrid 0x11 ML-DSA-44 component ONLY (input 0).
	badHybPQ := bytes.Clone(fullRaw)
	badHybPQ[hybSigPos+64+10] ^= 0x01
	mustReject("tampered-hybrid-mldsa-only", address.Regtest, badHybPQ, prevouts)

	// High-S malleable ECDSA in Hybrid 0x11 (s' = N - s, while ML-DSA-44 stays valid).
	order, _ := new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)
	sVal := new(big.Int).SetBytes(tx.Witnesses[0].Signature[32:64])
	highS := new(big.Int).Sub(order, sVal)
	var highSBytes [32]byte
	highS.FillBytes(highSBytes[:])
	badHighS := bytes.Clone(fullRaw)
	copy(badHighS[hybSigPos+32:hybSigPos+64], highSBytes[:])
	mustReject("hybrid-high-s-malleable", address.Regtest, badHighS, prevouts)

	// Tampered prevout amount (+1 koinu on input 2).
	badPrevs := append([]TxOut(nil), prevouts...)
	badPrevs[2].ValueKoinu++
	mustReject("tampered-prevout-amount", address.Regtest, fullRaw, badPrevs)

	// Tampered pubkey commitment (input 1).
	pk1Pos := bytes.Index(fullRaw, tx.Witnesses[1].PubKey[:64])
	if pk1Pos < 0 {
		t.Fatal("missing ML-DSA-44 pubkey in wire bytes")
	}
	badPK := bytes.Clone(fullRaw)
	badPK[pk1Pos] ^= 0x01
	mustReject("tampered-pubkey-commitment", address.Regtest, badPK, prevouts)

	// Trailing byte rejected.
	mustReject("trailing-byte", address.Regtest, append(bytes.Clone(fullRaw), 0x00), prevouts)

	// Reserved witness type 0x02 on legacy input 4 rejected.
	badWitType := bytes.Clone(fullRaw)
	// Input 4 witness byte sits immediately before the 4-byte locktime.
	badWitType[len(badWitType)-5] = 0x02
	mustReject("reserved-witness-type", address.Regtest, badWitType, prevouts)
}
