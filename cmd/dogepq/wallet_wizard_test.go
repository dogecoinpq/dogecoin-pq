package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"math"
	"os"
	"strings"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/migration"
)

func TestWalletWizard(t *testing.T) {
	r := migration.WalletReview{
		PlanID: strings.Repeat("ab", 32), Tip: strings.Repeat("cd", 32),
		MaxFee: 100000000, Fee: 468000, Transfer: 200000001, Rate: 1000000, Fallback: true,
		Batches: []migration.UpgradeReview{
			{Source: "first", Destination: "receive-a", Inputs: []migration.Input{{TxID: "first-id", Value: 100234001}}, Transfer: 100000001, Fee: 234000},
			{Source: "second", Destination: "receive-b", Inputs: []migration.Input{{TxID: "second-id", Value: 100234000}}, Transfer: 100000000, Fee: 234000},
		},
	}
	yes := "MOVE " + r.PlanID[:12] + "\n"
	for _, tc := range []struct {
		keys string
		ok   bool
	}{
		{"b\nn\nn\nn\n" + yes, true}, {"n\nn\nn\n" + yes, true}, {"n\nb\nn\nn\nn\nb\nn\n" + yes, true},
		{"n\n" + yes, false}, {"n\nn\nn\nMOVE 000000000000\n", false}, {"n\nq\n", false}, {"n\nn\nn\n", false}, {"\n", false},
	} {
		var buf bytes.Buffer
		if walletWizard(strings.NewReader(tc.keys), &buf, r) != tc.ok {
			t.Fatal("approval")
		}
		if first, _, _ := strings.Cut(buf.String(), "  > "); strings.Contains(first, "b  Back") || !strings.Contains(first, "n  Next     q  Cancel") {
			t.Fatal("back at start")
		}
		if tc.ok {
			if strings.Count(buf.String(), "b  Back") < len(r.Batches) {
				t.Fatal("missing back control")
			}
			for _, value := range []string{"REGTEST ONLY", "2 legacy addresses", "no estimate", "2.00000001 DOGE", "0.00468000 DOGE", "1.00000000 DOGE", "first-id", "second-id", "receive-a", "receive-b", "partially succeed", r.PlanID} {
				if !strings.Contains(buf.String(), value) {
					t.Fatal("missing field", value)
				}
			}
		}
	}
	if walletWizard(strings.NewReader("n\nn\nn\n"+yes), brokenDisplay{}, r) {
		t.Fatal("broken display")
	}
}

type brokenDisplay struct{}

func (brokenDisplay) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestWalletSessionBoundaries(t *testing.T) {
	for _, test := range []struct{ mode, line string }{
		{"upgrade-wallet-regtest", "{\"StoreKey\":\"PRIVATE_LABEL\",\"storekey\":\"other\"}"},
		{"upgrade-wallet-regtest", "{\"StoreKey\":\"PRIVATE_LABEL\",\"Account\":null}"},
		{"watch-wallet-regtest", "{\"Active\":{},\"StoreKey\":\"PRIVATE_LABEL\"}"},
		{"inspect-wallet-regtest", "{\"Legacy\":{},\"StoreKey\":\"PRIVATE_LABEL\"}"},
		{"upgrade-wallet-regtest", "{} {}"},
	} {
		var out bytes.Buffer
		err := walletCommand(test.mode, []string{"-dir", t.TempDir()}, strings.NewReader(test.line), &out)
		if err != errUpgradeSession || out.Len() != 0 {
			t.Fatal("malformed session accepted")
		}
	}
}

func TestWalletCommandValidation(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{nil, {"-dir"}, {"-dir", ""}, {"-dir", dir, "-wizard"}, {"-dir", dir, "--other"}} {
		if walletCommand("watch-wallet-regtest", args, strings.NewReader("{}"), io.Discard) != errUpgradeSession {
			t.Fatal("invalid options")
		}
	}
	file, err := os.CreateTemp(dir, "session")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if walletCommand("inspect-wallet-regtest", []string{"-dir", dir}, file, io.Discard) != errUpgradeSession {
		t.Fatal("regular file")
	}
	ep := upgradeEndpoint{Port: 1, User: "test", Password: "synthetic"}
	for _, key := range []string{"short", strings.Repeat("0", 64), strings.Repeat("g", 64), strings.Repeat("a", 64)} {
		var session bytes.Buffer
		err = json.NewEncoder(&session).Encode(map[string]any{"StoreKey": key, "Legacy": ep, "Active": ep, "Restored": ep, "Account": 0, "MaxFeeKoinu": 1000000})
		if err != nil || walletCommand("upgrade-wallet-regtest", []string{"-dir", dir}, &session, io.Discard) != errUpgradeSession {
			t.Fatal("invalid key or duplicate ports")
		}
	}
}

func TestWalletStorageAcknowledgement(t *testing.T) {
	id := strings.Repeat("ab", 32)
	for _, tc := range []struct {
		prefix, line string
		ok           bool
	}{
		{"STORED ", "STORED " + id, true}, {"STORED ", id, false}, {"", "STORED " + id, false},
		{"STORED ", "STORED " + strings.Repeat("cd", 32), false}, {"STORED ", "", false},
	} {
		if readPlanLine(bufio.NewScanner(strings.NewReader(tc.line)), tc.prefix, id) != tc.ok {
			t.Fatal("approval and storage must be distinct")
		}
	}
}

func TestWizardRefusesInvalidCeilingBeforeOpeningTerminal(t *testing.T) {
	ep := func(port uint16) upgradeEndpoint {
		return upgradeEndpoint{Port: port, User: "test", Password: "synthetic"}
	}
	for _, fee := range []int64{-1, 0, 1, 3200000000, 3200000001} {
		var session bytes.Buffer
		if json.NewEncoder(&session).Encode(map[string]any{"StoreKey": strings.Repeat("a", 64), "Legacy": ep(1), "Active": ep(2), "Restored": ep(3), "Account": 0, "MaxFeeKoinu": fee}) != nil {
			t.Fatal("session")
		}
		opened := false
		err := runWalletCommand("upgrade-wallet-regtest", []string{"-dir", t.TempDir(), "-wizard"}, &session, io.Discard, func() (*os.File, error) { opened = true; return nil, io.ErrClosedPipe })
		if err != errUpgradeSession || opened != (fee > 0 && fee <= 3200000000) {
			t.Fatal("fee ceiling", fee, opened)
		}
	}
}

func TestWizardAmounts(t *testing.T) {
	for k, want := range map[int64]string{math.MinInt64: "invalid amount", -1: "invalid amount", 0: "0.00000000 DOGE", 1: "0.00000001 DOGE", 100000000: "1.00000000 DOGE"} {
		if dogeAmount(k) != want {
			t.Fatal("amount", k)
		}
	}
	for _, fault := range []string{"overflow", "negative", "batch", "input", "rate", "cap"} {
		r := migration.WalletReview{PlanID: strings.Repeat("ab", 32), Transfer: 1, Fee: 1, MaxFee: 1, Rate: 1, Batches: []migration.UpgradeReview{{Fee: 1, Transfer: 1, Inputs: []migration.Input{{Value: 2}}}}}
		switch fault {
		case "overflow":
			r.Transfer = math.MaxInt64
		case "negative":
			r.Fee = -1
		case "batch":
			r.Batches[0].Transfer = -1
		case "input":
			r.Batches[0].Inputs[0].Value = -1
		case "rate":
			r.Rate = -1
		case "cap":
			r.MaxFee = -1
		}
		var out bytes.Buffer
		if walletWizard(strings.NewReader("n\nn\nMOVE "+r.PlanID[:12]+"\n"), &out, r) || out.Len() != 0 {
			t.Fatal("invalid amount reached review", fault)
		}
	}
}
