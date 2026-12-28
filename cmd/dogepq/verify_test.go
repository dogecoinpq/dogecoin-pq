package main

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/checksigpq"
)

func TestVerifyDraft(t *testing.T) {
	for _, name := range []string{"ml44", "ml87", "slh128s"} {
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile("../../pkg/checksigpq/testdata/" + name + ".json")
			if err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			if err := verifyDraft(bytes.NewReader(raw), &out); err != nil {
				t.Fatal(err)
			}
			var result map[string]any
			if err := json.Unmarshal(out.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if result["signature_valid_for_supplied_digest"] != true || result["chain_state_checked"] != false || result["transaction_checked"] != false || result["draft_revision"] != checksigpq.Revision {
				t.Fatalf("unexpected result: %s", out.String())
			}
		})
	}
}

func TestRejectInvalidDraftJSON(t *testing.T) {
	raw, err := os.ReadFile("../../pkg/checksigpq/testdata/ml44.json")
	if err != nil {
		t.Fatal(err)
	}
	valid := string(raw)
	change := func(name string, value any) string {
		t.Helper()
		var obj map[string]any
		if err := json.Unmarshal(raw, &obj); err != nil {
			t.Fatal(err)
		}
		if value == "missing" {
			delete(obj, name)
		} else {
			obj[name] = value
		}
		data, err := json.Marshal(obj)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	for i, bad := range []string{
		"", "[]", "{}", valid + "{}", valid + "!", valid + strings.Repeat(" ", maxProofJSON),
		change("network", "dq"), change("signature", "missing"), change("signature", nil),
		change("digest", 1), change("digest", strings.Repeat("00", 33)),
		change("digest", strings.Repeat("00", 31)), change("digest", "zz"),
		change("public_key", "00"), change("signature", "00"),
		strings.Replace(valid, "{", `{"digest":"00",`, 1),
	} {
		var out bytes.Buffer
		if err := verifyDraft(strings.NewReader(bad), &out); err == nil || out.Len() != 0 {
			t.Fatalf("case %d: expected failure without success output", i)
		}
	}
}
