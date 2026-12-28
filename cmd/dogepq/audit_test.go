package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/audit"
)

func TestAuditExposureCLISnapshotJSONAndMarkdown(t *testing.T) {
	fixture := "../../pkg/audit/testdata/synthetic_regtest_snapshot.json"

	var jsonOut bytes.Buffer
	if err := runAuditExposure([]string{"-snapshot", fixture, "-format", "json"}, &jsonOut); err != nil {
		t.Fatalf("runAuditExposure json: %v", err)
	}
	var rep audit.Report
	if err := json.Unmarshal(jsonOut.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal report: %v", err)
	}
	if !rep.ReadOnly || rep.PrivateKeysTouched {
		t.Fatalf("unexpected safety flags: %+v", rep)
	}
	if rep.TotalUTXOs != 4 || rep.UnspendableSkipped != 1 {
		t.Fatalf("got TotalUTXOs=%d UnspendableSkipped=%d, want 4 and 1", rep.TotalUTXOs, rep.UnspendableSkipped)
	}
	if rep.ImmediatelyExposedUTXOs != 2 || rep.ImmediatelyExposedDOGE != "12500.00000000" {
		t.Fatalf("got exposed=(%d, %s), want (2, 12500.00000000)", rep.ImmediatelyExposedUTXOs, rep.ImmediatelyExposedDOGE)
	}

	var mdOut bytes.Buffer
	if err := runAuditExposure([]string{"-snapshot", fixture, "-format", "markdown"}, &mdOut); err != nil {
		t.Fatalf("runAuditExposure markdown: %v", err)
	}
	if !strings.Contains(mdOut.String(), "| `p2pkh_exposed` | **Yes** | 1 | 2500.00000000 |") {
		t.Fatalf("unexpected markdown table:\n%s", mdOut.String())
	}
}

func TestAuditExposureCLIArgumentValidation(t *testing.T) {
	dir := t.TempDir()
	unknownFieldPath := filepath.Join(dir, "unknown.json")
	if err := os.WriteFile(unknownFieldPath, []byte(`{"network":"regtest","height":1,"exposed_hashes":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	trailingPath := filepath.Join(dir, "trailing.json")
	if err := os.WriteFile(trailingPath, []byte(`{"network":"regtest","height":1}{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := [][]string{
		{},
		{"-snapshot", "a.json", "-rpc-url", "http://127.0.0.1:22555"},
		{"-snapshot", "../../pkg/audit/testdata/synthetic_regtest_snapshot.json", "-format", "xml"},
		{"-snapshot", unknownFieldPath},
		{"-snapshot", trailingPath},
		{"-rpc-url", "http://127.0.0.1:22555", "-timeout", "0"},
		{"-rpc-url", "http://127.0.0.1:22555", "-start-height", "-1"},
		{"-rpc-url", "http://127.0.0.1:22555", "-end-height", "-2"},
	}
	for i, args := range cases {
		var out bytes.Buffer
		if err := runAuditExposure(args, &out); err == nil {
			t.Fatalf("case %d (%v): expected error", i, args)
		}
	}
}

func TestAuditRPCPrivacy(t *testing.T) {
	const user, pass = "synthetic-audit-user", "synthetic-audit-value"
	t.Setenv("DOGECOIN_RPC_USER", user)
	t.Setenv("DOGECOIN_RPC_PASS", pass)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != user || p != pass {
			t.Error("expected environment auth")
		}
		fmt.Fprintf(w, `{"error":{"code":-1,"message":"%s %s"}}`, user, pass)
	}))
	defer srv.Close()
	for _, args := range [][]string{
		{"-help"}, {"-unknown"}, {"-timeout", "invalid"},
		{"-rpc-pass=" + pass}, {"-rpc-user", user},
		{"-rpc-url", "http://" + user + ":" + pass + "@127.0.0.1:1234"},
		{"-rpc-url", "http://127.0.0.1/?token=" + pass},
		{"-rpc-url", srv.URL},
	} {
		var out, diag bytes.Buffer
		err := auditExposure(args, &out, &diag)
		if err == nil {
			t.Fatal("expected help or error")
		}
		output := diag.String() + out.String() + err.Error()
		if strings.Contains(output, user) || strings.Contains(output, pass) {
			t.Fatal("sensitive value in diagnostic output")
		}
		if args[0] == "-help" && !strings.Contains(output, "DOGECOIN_RPC_PASS") {
			t.Fatal("missing environment help")
		}
		if args[len(args)-1] == srv.URL && !errors.Is(err, audit.ErrRPCFailure) {
			t.Fatal("expected sanitized RPC error")
		}
	}
}
