package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/compare"
)

func TestCompareL1CLIMarkdownAndJSON(t *testing.T) {
	var md bytes.Buffer
	if err := runCompareL1([]string{"-alg", "mldsa44", "-n", "1", "-format", "markdown"}, &md); err != nil {
		t.Fatalf("runCompareL1 markdown: %v", err)
	}
	if !strings.Contains(md.String(), "dips12_opcode_1mb") || !strings.Contains(md.String(), "dip0003_txv3_8mwu") {
		t.Fatalf("unexpected markdown:\n%s", md.String())
	}

	var js bytes.Buffer
	if err := runCompareL1([]string{"-alg", "hybrid-mldsa44", "-n", "1", "-format", "json"}, &js); err != nil {
		t.Fatalf("runCompareL1 json: %v", err)
	}
	var rep compare.Report
	if err := json.Unmarshal(js.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal compare report: %v", err)
	}
	if len(rep.Rows) != 8 || rep.LocalAlgIDHex != "0x11" || rep.DraftAlgIDHex != "none" || rep.DraftProfileSupported {
		t.Fatalf("unexpected json report: rows=%d local=%s draft=%s supported=%v", len(rep.Rows), rep.LocalAlgIDHex, rep.DraftAlgIDHex, rep.DraftProfileSupported)
	}

	for _, bad := range [][]string{
		{"-n", "0"},
		{"-alg", "unknown"},
		{"-format", "csv"},
		{"-alg", "mldsa44", "-n", "1", "-auxpow-bytes", "1000000", "-format", "json"},
	} {
		var out bytes.Buffer
		if err := runCompareL1(bad, &out); err == nil {
			t.Fatalf("expected error for %v", bad)
		}
	}
}
