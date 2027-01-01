package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/migration"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

func buildCLIBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "dogepq")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build dogepq failed: %v\n%s", err, out)
	}
	return bin
}

func runCLI(t *testing.T, bin string, args ...string) (string, string, int) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("exec dogepq %v failed: %v", args, err)
		}
		code = exitErr.ExitCode()
	}
	return stdout.String(), stderr.String(), code
}

func TestCLIBinaryEndToEnd(t *testing.T) {
	bin := buildCLIBinary(t)

	t.Run("help_and_unknown_commands", func(t *testing.T) {
		for _, flag := range []string{"help", "-h", "--help"} {
			stdout, stderr, code := runCLI(t, bin, flag)
			if code != 0 || !strings.Contains(stdout, "dogepq — Dogecoin Post-Quantum Reference CLI") || stderr != "" {
				t.Fatalf("%s: code=%d stderr=%q", flag, code, stderr)
			}
		}
		if _, _, code := runCLI(t, bin); code != 2 {
			t.Fatalf("no args: got exit %d, want 2", code)
		}
		stdout, stderr, code := runCLI(t, bin, "nonexistent-subcommand")
		if code != 2 || !strings.Contains(stderr, "unknown command") || !strings.Contains(stdout, "Usage:") {
			t.Fatalf("unknown cmd: code=%d stderr=%q", code, stderr)
		}
	})

	t.Run("keygen_and_decode_addr_matrix", func(t *testing.T) {
		cases := []struct {
			algArg   string
			netArg   string
			wantAlg  pqc.AlgorithmID
			wantPref string
		}{
			{"hybrid-mldsa44", "dq", pqc.AlgHybridSecp256k1MLDSA44, "dq1"},
			{"mldsa44", "tdq", pqc.AlgMLDSA44, "tdq1"},
			{"mldsa65", "rdq", pqc.AlgMLDSA65, "rdq1"},
			{"slhdsa128s", "dq", pqc.AlgSLHDSASHA2128s, "dq1"},
		}
		for _, tc := range cases {
			spec, err := pqc.SpecOf(tc.wantAlg)
			if err != nil {
				t.Fatal(err)
			}

			// Default invocation must NEVER leak privkey_hex.
			stdout, stderr, code := runCLI(t, bin, "keygen", "-alg", tc.algArg, "-net", tc.netArg)
			if code != 0 || stderr != "" {
				t.Fatalf("keygen %s/%s failed: code=%d stderr=%q", tc.algArg, tc.netArg, code, stderr)
			}
			var kg map[string]any
			if err := json.Unmarshal([]byte(stdout), &kg); err != nil {
				t.Fatalf("keygen JSON decode failed: %v", err)
			}
			if _, leaked := kg["privkey_hex"]; leaked {
				t.Fatalf("keygen %s leaked privkey_hex without -show-private", tc.algArg)
			}
			addr, _ := kg["p2pqh_addr"].(string)
			if !strings.HasPrefix(addr, tc.wantPref) {
				t.Fatalf("keygen addr=%q missing prefix %q", addr, tc.wantPref)
			}
			if int(kg["pubkey_bytes"].(float64)) != spec.PubKeyBytes || int(kg["sig_bytes"].(float64)) != spec.SigBytes {
				t.Fatalf("keygen sizes mismatch for %s: %+v", tc.algArg, kg)
			}

			// Explicit -show-private must emit exact-length private key hex.
			stdoutPriv, stderrPriv, codePriv := runCLI(t, bin, "keygen", "-alg", tc.algArg, "-net", tc.netArg, "-show-private")
			if codePriv != 0 || stderrPriv != "" {
				t.Fatalf("keygen -show-private failed: code=%d stderr=%q", codePriv, stderrPriv)
			}
			var kgPriv map[string]any
			if err := json.Unmarshal([]byte(stdoutPriv), &kgPriv); err != nil {
				t.Fatalf("keygen -show-private JSON decode failed: %v", err)
			}
			privHex, _ := kgPriv["privkey_hex"].(string)
			if len(privHex) != 2*spec.PrivKeyBytes {
				t.Fatalf("privkey_hex len=%d, want %d", len(privHex), 2*spec.PrivKeyBytes)
			}

			// decode-addr round-trip.
			decOut, decErr, decCode := runCLI(t, bin, "decode-addr", "-addr", addr)
			if decCode != 0 || decErr != "" {
				t.Fatalf("decode-addr %s failed: code=%d stderr=%q", addr, decCode, decErr)
			}
			var dec map[string]any
			if err := json.Unmarshal([]byte(decOut), &dec); err != nil {
				t.Fatalf("decode-addr JSON decode failed: %v", err)
			}
			if dec["network"] != tc.netArg || dec["algorithm"] != spec.Name {
				t.Fatalf("decode-addr mismatch: %+v", dec)
			}
			hashHex, _ := dec["pubkey_hash_hex"].(string)
			if len(hashHex) != 64 {
				t.Fatalf("pubkey_hash_hex len=%d, want 64", len(hashHex))
			}
		}

		// Negative keygen / decode-addr cases.
		for _, badArgs := range [][]string{
			{"keygen", "-alg", "unknown-alg"},
			{"keygen", "-net", "btc"},
			{"decode-addr", "-addr", "dq1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"},
		} {
			stdout, _, code := runCLI(t, bin, badArgs...)
			if code != 1 || stdout != "" {
				t.Fatalf("expected exit 1 and empty stdout for %v, got code=%d stdout=%q", badArgs, code, stdout)
			}
		}
		if _, _, code := runCLI(t, bin, "decode-addr"); code != 2 {
			t.Fatalf("decode-addr missing -addr: got exit %d, want 2", code)
		}
	})

	t.Run("migrate_commit_and_verify_roundtrip", func(t *testing.T) {
		kgOut, _, kgCode := runCLI(t, bin, "keygen", "-alg", "hybrid-mldsa44", "-net", "dq", "-show-private")
		if kgCode != 0 {
			t.Fatalf("keygen failed with code %d", kgCode)
		}
		var kg struct {
			Addr    string `json:"p2pqh_addr"`
			PubHex  string `json:"pubkey_hex"`
			PrivHex string `json:"privkey_hex"`
		}
		if err := json.Unmarshal([]byte(kgOut), &kg); err != nil {
			t.Fatal(err)
		}
		pubBytes, err := hex.DecodeString(kg.PubHex)
		if err != nil {
			t.Fatal(err)
		}
		privBytes, err := hex.DecodeString(kg.PrivHex)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(privBytes)
		kp := &pqc.KeyPair{
			Algorithm:  pqc.AlgHybridSecp256k1MLDSA44,
			PublicKey:  pubBytes,
			PrivateKey: privBytes,
		}

		txid := strings.Repeat("a5", 32)
		legacy := "DDogepartyxxxxxxxxxxxxxxxxxxw1dfzr"
		comOut, comErr, comCode := runCLI(t, bin, "migrate-commit",
			"-legacy", legacy, "-dest", kg.Addr, "-txid", txid, "-vout", "1")
		if comCode != 0 || comErr != "" {
			t.Fatalf("migrate-commit failed: code=%d stderr=%q", comCode, comErr)
		}
		var commitResp struct {
			OfflineOnly       bool             `json:"offline_only"`
			ChainStateChecked bool             `json:"chain_state_checked"`
			MinConfirmations  uint32           `json:"min_confirmations"`
			CommitHashHex     string           `json:"commit_hash_hex"`
			OpReturnHex       string           `json:"op_return_hex"`
			KeepSecretIntent  migration.Intent `json:"keep_secret_intent"`
		}
		if err := json.Unmarshal([]byte(comOut), &commitResp); err != nil {
			t.Fatalf("migrate-commit JSON decode failed: %v", err)
		}
		if !commitResp.OfflineOnly || commitResp.ChainStateChecked || commitResp.MinConfirmations != migration.MinCommitConfirmations {
			t.Fatalf("unexpected commit scope flags: %+v", commitResp)
		}
		if len(commitResp.CommitHashHex) != 64 || !strings.HasPrefix(strings.ToLower(commitResp.OpReturnHex), hex.EncodeToString([]byte("DPQ1"))) {
			t.Fatalf("invalid commit hash/op_return: %+v", commitResp)
		}

		// Build a real Hybrid 0x11 signed reveal proof (6 confirmations: 100 -> 106) and verify via CLI.
		proofDir := t.TempDir()
		validProof, err := migration.BuildReveal(commitResp.KeepSecretIntent, kp, 100, 106)
		if err != nil {
			t.Fatalf("BuildReveal failed: %v", err)
		}
		validPath := filepath.Join(proofDir, "valid.json")
		rawValid, err := json.Marshal(validProof)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(validPath, rawValid, 0o600); err != nil {
			t.Fatal(err)
		}

		verOut, verErr, verCode := runCLI(t, bin, "migrate-verify",
			"-commit-hash", commitResp.CommitHashHex, "-proof-file", validPath)
		if verCode != 0 || verErr != "" {
			t.Fatalf("migrate-verify failed: code=%d stderr=%q", verCode, verErr)
		}
		var verResp map[string]any
		if err := json.Unmarshal([]byte(verOut), &verResp); err != nil {
			t.Fatal(err)
		}
		if verResp["offline_proof_valid"] != true || verResp["chain_state_checked"] != false || verResp["legacy_spend_checked"] != false {
			t.Fatalf("unexpected migrate-verify output: %+v", verResp)
		}

		// Negative: tampered commit hash must fail with exit 1.
		tamperedHash := "0" + commitResp.CommitHashHex[1:]
		if commitResp.CommitHashHex[0] == '0' {
			tamperedHash = "1" + commitResp.CommitHashHex[1:]
		}
		if stdout, _, code := runCLI(t, bin, "migrate-verify", "-commit-hash", tamperedHash, "-proof-file", validPath); code != 1 || stdout != "" {
			t.Fatalf("tampered commit hash should fail: code=%d stdout=%q", code, stdout)
		}

		// Negative: immature reveal (only 5 confirmations < 6) must fail with exit 1.
		immatureProof := *validProof
		immatureProof.RevealHeight = 105
		immaturePath := filepath.Join(proofDir, "immature.json")
		rawImmature, _ := json.Marshal(immatureProof)
		if err := os.WriteFile(immaturePath, rawImmature, 0o600); err != nil {
			t.Fatal(err)
		}
		if stdout, _, code := runCLI(t, bin, "migrate-verify", "-commit-hash", commitResp.CommitHashHex, "-proof-file", immaturePath); code != 1 || stdout != "" {
			t.Fatalf("immature reveal should fail: code=%d stdout=%q", code, stdout)
		}

		// Negative: vout uint32 overflow & missing required flags.
		if _, _, code := runCLI(t, bin, "migrate-commit", "-legacy", legacy, "-dest", kg.Addr, "-txid", txid, "-vout", "4294967296"); code != 1 {
			t.Fatalf("vout overflow should exit 1, got %d", code)
		}
		if _, _, code := runCLI(t, bin, "migrate-commit"); code != 2 {
			t.Fatalf("migrate-commit missing flags should exit 2, got %d", code)
		}
		if _, _, code := runCLI(t, bin, "migrate-verify"); code != 2 {
			t.Fatalf("migrate-verify missing flags should exit 2, got %d", code)
		}
	})

	t.Run("audit_exposure_cli_binary", func(t *testing.T) {
		snapPath := filepath.Join(t.TempDir(), "snap.json")
		snap := `{"network":"regtest","utxos":[{"txid":"` + strings.Repeat("22", 32) + `","vout":0,"value_koinu":500000000,"script_pubkey_hex":"76a914` + strings.Repeat("aa", 20) + `88ac"}]}`
		if err := os.WriteFile(snapPath, []byte(snap), 0o600); err != nil {
			t.Fatal(err)
		}
		jsonOut, jsonErr, jsonCode := runCLI(t, bin, "audit-exposure", "-snapshot", snapPath, "-net", "regtest", "-format", "json")
		if jsonCode != 0 || jsonErr != "" || !strings.Contains(jsonOut, `"total_utxos": 1`) {
			t.Fatalf("audit-exposure json failed: code=%d err=%q out=%q", jsonCode, jsonErr, jsonOut)
		}
		mdOut, mdErr, mdCode := runCLI(t, bin, "audit-exposure", "-snapshot", snapPath, "-net", "regtest", "-format", "markdown")
		if mdCode != 0 || mdErr != "" || !strings.Contains(mdOut, "UTXO Exposure Audit Report") {
			t.Fatalf("audit-exposure markdown failed: code=%d err=%q out=%q", mdCode, mdErr, mdOut)
		}
		if stdout, _, code := runCLI(t, bin, "audit-exposure", "-snapshot", filepath.Join(t.TempDir(), "missing.json")); code != 1 || stdout != "" {
			t.Fatalf("missing snapshot should exit 1: code=%d stdout=%q", code, stdout)
		}
	})

	t.Run("bench_cli_binary", func(t *testing.T) {
		stdout, stderr, code := runCLI(t, bin, "bench", "-n", "1")
		if code != 0 || stderr != "" {
			t.Fatalf("bench -n 1 failed: code=%d stderr=%q", code, stderr)
		}
		for _, want := range []string{
			"Hybrid-secp256k1+ML-DSA-44",
			"ML-DSA-44",
			"ML-DSA-65",
			"SLH-DSA-SHA2-128s",
			"8MB PQ-Weight",
		} {
			if !strings.Contains(stdout, want) {
				t.Fatalf("bench output missing %q:\n%s", want, stdout)
			}
		}
	})
}

func TestBatchRegtestCLIBoundaries(t *testing.T) {
	planID := strings.Repeat("ab", 32)
	for _, tc := range []struct {
		name string
		args []string
		body string
	}{
		{"missing_args", nil, `{}`},
		{"wrong_flags", []string{"-index", "0", "-expect", planID}, `{}`},
		{"leading_zero_index", []string{"-expect", planID, "-index", "00"}, `{}`},
		{"plus_index", []string{"-expect", planID, "-index", "+0"}, `{}`},
		{"negative_index", []string{"-expect", planID, "-index", "-1"}, `{}`},
		{"non_numeric_index", []string{"-expect", planID, "-index", "abc"}, `{}`},
		{"invalid_json", []string{"-expect", planID, "-index", "0"}, `not-json`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			if err := batchRegtest(tc.args, strings.NewReader(tc.body), &out); err == nil || out.Len() != 0 {
				t.Fatalf("%s: expected error and empty output, got err=%v out=%q", tc.name, err, out.String())
			}
		})
	}
}

func TestAuditExposureCommandEdgeValidation(t *testing.T) {
	dir := t.TempDir()
	unknownFieldPath := filepath.Join(dir, "unknown.json")
	if err := os.WriteFile(unknownFieldPath, []byte(`{"network":"regtest","bogus":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	trailingPath := filepath.Join(dir, "trailing.json")
	if err := os.WriteFile(trailingPath, []byte(`{"network":"regtest","utxos":[]}{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	badNetPath := filepath.Join(dir, "badnet.json")
	if err := os.WriteFile(badNetPath, []byte(`{"network":"signet","utxos":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	validPath := filepath.Join(dir, "valid.json")
	if err := os.WriteFile(validPath, []byte(`{"network":"regtest","utxos":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, args := range [][]string{
		{"-snapshot", validPath, "extra-positional"},
		{"-snapshot", validPath, "-net", "invalidnet"},
		{"-snapshot", validPath, "-format", "xml"},
		{"-snapshot", unknownFieldPath},
		{"-snapshot", trailingPath},
		{"-snapshot", badNetPath},
		{"-rpc-url", "http://127.0.0.1:22555", "-timeout", "0"},
		{"-rpc-url", "http://127.0.0.1:22555", "-start-height", "-1"},
		{"-rpc-url", "http://127.0.0.1:22555", "-end-height", "-2"},
	} {
		var out, diag bytes.Buffer
		if err := auditExposure(args, &out, &diag); err == nil || out.Len() != 0 {
			t.Fatalf("args %v: expected error and empty stdout, got err=%v out=%q", args, err, out.String())
		}
	}
}
