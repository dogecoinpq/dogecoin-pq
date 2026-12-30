package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/migration"
)

func TestPlanRecheck(t *testing.T) {
	doc := `{"chain":"regtest","unspent":[{"txid":"` + strings.Repeat("12", 32) + `","vout":0,"amount":2,"address":"mfcGAzvis9JQAb6avB6WBGiGrgWzLxuGaC","scriptPubKey":"76a914` + strings.Repeat("01", 20) + `88ac","solvable":true,"spendable":true,"confirmations":6,"account":"PRIVATE_LABEL"}],"targets":[{"dual_script":"254450514801` + strings.Repeat("ab", 32) + `756d6d6d6d76a914` + strings.Repeat("cd", 20) + `88ac","full_batch":true}]}`
	var out bytes.Buffer
	args := []string{"-fee-koinu", "1000000"}
	if err := planRegtest(args, strings.NewReader(doc), &out); err != nil || strings.Contains(out.String(), "PRIVATE_LABEL") {
		t.Fatal("preview", err)
	}
	var p migration.Preview
	if json.Unmarshal(out.Bytes(), &p) != nil || len(p.Digest) != 64 {
		t.Fatal("missing plan ID")
	}
	checkpoint := `{"inventory":` + doc + `,"batch_size":1,"fee_koinu":1000000,"observations":[{"inputs":[{"txid":"` + strings.Repeat("12", 32) + `","vout":0,"available":true}],"in_mempool":false,"confirmations":0,"was_confirmed":false}]}`
	testJournalCLIWrite(t, p.Digest, checkpoint)
	out.Reset()
	if err := reconcileRegtest([]string{"-expect", p.Digest}, strings.NewReader(checkpoint), &out); err != nil || !strings.Contains(out.String(), "untracked_review") || strings.Contains(out.String(), "PRIVATE_LABEL") || strings.Contains(out.String(), "unsigned_hex") {
		t.Fatal("recovery preview", err)
	}
	for _, args := range [][]string{nil, {"-expect", ""}, {"-expect", strings.Repeat("00", 32)}, {"-expect", p.Digest, "-expect", p.Digest}} {
		out.Reset()
		if reconcileRegtest(args, strings.NewReader(checkpoint), &out) == nil || out.Len() != 0 {
			t.Fatal("missing or incorrect plan pin")
		}
	}
	for _, id := range []string{"", "zz", strings.Repeat("a", 63)} {
		out.Reset()
		if err := planRegtest(append(args, "-expect", id), strings.NewReader(doc), &out); err == nil || out.Len() != 0 {
			t.Fatal("malformed plan id accepted")
		}
	}
	args = append(args, "-expect", strings.ToUpper(p.Digest))
	doc = strings.Replace(doc, `"confirmations":6`, `"confirmations":7`, 1)
	out.Reset()
	if err := planRegtest(args, strings.NewReader(doc), &out); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := planRegtest(args, strings.NewReader(strings.Replace(doc, `"amount":2`, `"amount":3`, 1)), &out); err == nil || out.Len() != 0 {
		t.Fatal("stale preview")
	}
}
