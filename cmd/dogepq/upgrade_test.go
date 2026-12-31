package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/dogecoinpq/dogecoin-pq/pkg/migration"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestUpgradePipeBoundary(t *testing.T) {
	for _, input := range []string{
		"", "{}", strings.Repeat("a", 16385),
		`{"Unknown":"PRIVATE_LABEL"}`,
		`{"Legacy":{"Port":65536}}`,
		`{"Source":"PRIVATE_LABEL"} {}`,
		`{"Legacy":{"Port":1,"Host":"example.invalid"}}`,
		`{"Legacy":{"Port":1,"User":"test","Password":"PRIVATE_LABEL"},"Restored":{"Port":2,"User":"test","Password":"PRIVATE_LABEL"},"Active":{"Port":2,"User":"test","Password":"PRIVATE_LABEL"}}`,
	} {
		var out bytes.Buffer
		if err := upgradeCommand("upgrade-regtest", []string{"-dir", t.TempDir()}, strings.NewReader(input+"\n"), &out); !errors.Is(err, errUpgradeSession) || out.Len() != 0 {
			t.Fatal("session framing")
		}
	}
	f, err := os.CreateTemp(t.TempDir(), "session")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out bytes.Buffer
	if err = upgradeCommand("watch-legacy-regtest", nil, f, &out); !errors.Is(err, errUpgradeSession) || out.Len() != 0 {
		t.Fatal("regular file accepted")
	}
}
func TestUpgradePipeRoles(t *testing.T) {
	const ep = `{"Port":1,"User":"test","Password":"PRIVATE_LABEL"}`
	const other = `{"Port":2,"User":"test","Password":"PRIVATE_LABEL"}`
	for _, extra := range []string{`"Active":{}`, `"Account":0`, `"Account":1`, `"FeeKoinu":1`, `"Active":` + other, `"Restored":` + other, `"legacy":` + ep, `"source":"x","Source":"y"`} {
		if err := upgradeCommand("watch-legacy-regtest", nil, strings.NewReader(`{"Legacy":`+ep+","+extra+"}"), io.Discard); !errors.Is(err, errUpgradeSession) {
			t.Fatal("watch accepted extra data")
		}
	}
	for _, pair := range [][2]string{{ep, other}, {other, ep}} {
		frame := `{"Legacy":` + ep + `,"Active":` + pair[0] + `,"Restored":` + pair[1] + `}`
		if err := upgradeCommand("upgrade-regtest", []string{"-dir", t.TempDir()}, strings.NewReader(frame), io.Discard); !errors.Is(err, errUpgradeSession) {
			t.Fatal("same port accepted")
		}
	}
}

func TestUpgradeLocalTransport(t *testing.T) {
	for _, kind := range []string{"redirect", "status", "oversize", "error", "id", "ok"} {
		t.Run(kind, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/" {
					t.Error("followed redirect")
					return
				}
				switch kind {
				case "redirect":
					http.Redirect(w, r, "/private", http.StatusTemporaryRedirect)
				case "status":
					http.Error(w, "PRIVATE_LABEL", http.StatusInternalServerError)
				case "oversize":
					fmt.Fprint(w, `{"id":1,"result":true,"error":null}`+strings.Repeat(" ", 1<<20))
				case "error":
					fmt.Fprint(w, `{"id":1,"error":"PRIVATE_LABEL","result":true}`)
				case "id":
					fmt.Fprint(w, `{"id":2,"error":null,"result":true}`)
				case "ok":
					fmt.Fprint(w, `{"id":1,"error":null,"result":true}`)
				}
			}))
			defer server.Close()
			e := upgradeEndpoint{Port: uint16(server.Listener.Addr().(*net.TCPAddr).Port), User: "test", Password: "PRIVATE_LABEL"}
			client := upgradeClient()
			defer client.CloseIdleConnections()
			var dst bool
			err := e.bind(client)(context.Background(), "getblockchaininfo", &dst)
			if kind == "ok" {
				if err != nil || !dst {
					t.Fatal("valid envelope rejected")
				}
			} else if !errors.Is(err, errUpgradeSession) || strings.Contains(err.Error(), "PRIVATE_LABEL") || dst {
				t.Fatal("unsafe response")
			}
		})
	}
}

func TestUpgradeApproval(t *testing.T) {
	view := migration.UpgradeReview{PlanID: strings.Repeat("ab", 32)}
	for _, line := range []string{view.PlanID, strings.ToUpper(view.PlanID), "", strings.Repeat("00", 32), strings.Repeat("zz", 32), view.PlanID + "0"} {
		got := approveUpgrade(json.NewEncoder(io.Discard), bufio.NewScanner(strings.NewReader(line+"\n")), view)
		if got != strings.EqualFold(line, view.PlanID) {
			t.Fatal("approval binding")
		}
	}
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir.Close()
	if err := reportUpgrade(json.NewEncoder(dir), migration.UpgradeReceipt{}); !errors.Is(err, migration.ErrUpgradeUncertain) {
		t.Fatal("receipt reporting failure")
	}
}
