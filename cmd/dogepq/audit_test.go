package main

import (
	"bytes"
	"encoding/json"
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
	cases := [][]string{
		{},
		{"-snapshot", "a.json", "-rpc-url", "http://127.0.0.1:22555"},
		{"-snapshot", "../../pkg/audit/testdata/synthetic_regtest_snapshot.json", "-format", "xml"},
	}
	for i, args := range cases {
		var out bytes.Buffer
		if err := runAuditExposure(args, &out); err == nil {
			t.Fatalf("case %d (%v): expected error", i, args)
		}
	}
}
