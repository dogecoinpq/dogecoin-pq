package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/migration"
)

func TestConsoleBoundary(t *testing.T) {
	const host = "127.0.0.1:29999"
	const origin = "http://" + host
	id := strings.Repeat("ab", 32)
	p := migration.WalletReview{PlanID: id, Transfer: 9007199254740993, Batches: make([]migration.UpgradeReview, 9)}
	c := newWalletConsole(host, p)
	call := func(action, addr, from, token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", origin+"/action", strings.NewReader(action))
		req.Host = addr
		req.Header.Set("Origin", from)
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		c.ServeHTTP(w, req)
		return w
	}
	post := func(action string) *httptest.ResponseRecorder { return call(action, host, origin, c.token) }
	for _, r := range []*httptest.ResponseRecorder{
		call("status", "localhost:29999", origin, c.token), call("status", host, "", c.token),
		call("status", host, "https://example.org", c.token), call("status", host, origin, ""),
		call("approve "+id, host, origin, "wrong"),
	} {
		if r.Code != 403 || r.Body.Len() != 0 {
			t.Fatal("unexpected access")
		}
	}
	for _, tc := range []struct {
		method, url string
		code        int
	}{
		{"GET", "http://localhost:29999/", 403}, {"GET", origin + "/?x=1", 403}, {"GET", origin + "/invalid", 404}, {"PUT", origin + "/action", 403}, {"OPTIONS", origin + "/action", 403},
	} {
		r := httptest.NewRecorder()
		c.ServeHTTP(r, httptest.NewRequest(tc.method, tc.url, nil))
		if r.Code != tc.code || r.Body.Len() != 0 {
			t.Fatal("unsafe route", tc)
		}
	}
	for _, path := range []string{"/", "/style.css", "/app.js"} {
		r := httptest.NewRecorder()
		c.ServeHTTP(r, httptest.NewRequest("GET", origin+path, nil))
		if r.Code != 200 || r.Header().Get("Cache-Control") != "no-store" || !strings.Contains(r.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") || bytes.Contains(r.Body.Bytes(), []byte(c.token)) || bytes.Contains(r.Body.Bytes(), []byte(id)) {
			t.Fatal("unsafe shell")
		}
	}
	var view consoleView
	if json.Unmarshal(post("status").Body.Bytes(), &view) != nil || view.Transfer != "90071992.54740993 DOGE" || len(view.Batches) != 8 || view.Pages != 2 {
		t.Fatal("precision or page size")
	}
	if post(strings.Repeat("x", 97)).Code != 400 || post("approve "+id).Code != 409 || post("next 2").Code != 409 || post("next 1").Code != 200 || post("back 2").Code != 200 || post("next 1").Code != 200 || post("approve "+strings.Repeat("cd", 32)).Code != 409 {
		t.Fatal("stale wizard")
	}
	var wg sync.WaitGroup
	codes := make(chan int, 8)
	for range 8 {
		wg.Add(1)
		go func() { defer wg.Done(); codes <- post("approve " + id).Code }()
	}
	wg.Wait()
	close(codes)
	approvals := 0
	for code := range codes {
		if code == 200 {
			approvals++
		} else if code != 409 {
			t.Fatal("unexpected result")
		}
	}
	if approvals != 1 || len(c.decision) != 1 || !<-c.decision || post("cancel").Code != 409 || post("close").Code != 409 {
		t.Fatal("duplicate approval")
	}
	c.progress(migration.WalletProgress{Stage: "submitting", Done: 1, Total: 9})
	if json.Unmarshal(post("status").Body.Bytes(), &view) != nil || view.Page != 1 || view.Progress.Done != 1 {
		t.Fatal("progress")
	}
	c.complete("uncertain", nil)
	if post("close").Code != 200 || len(c.closed) != 1 {
		t.Fatal("close")
	}
	c = newWalletConsole(host, p)
	if post("cancel").Code != 200 || <-c.decision || post("next 1").Code != 409 || post("approve "+id).Code != 409 {
		t.Fatal("cancel")
	}
}

func TestConsoleInterruptedOutcome(t *testing.T) {
	a := migration.WalletAttempt{PlanID: strings.Repeat("ab", 32), TxIDs: []string{strings.Repeat("cd", 32), strings.Repeat("ef", 32)}}
	s := migration.WalletStatus{PlanID: a.PlanID, Rows: []migration.WalletObservation{{TxID: a.TxIDs[0], State: "mempool"}, {TxID: a.TxIDs[1], State: "inputs-visible"}}}
	if stage, _ := consoleOutcome(a, s, nil, false); stage != "uncertain" {
		t.Fatal("partial observation")
	}
	s.Rows[1].State = "confirmed"
	if stage, _ := consoleOutcome(a, s, nil, true); stage != "uncertain" {
		t.Fatal("lost acknowledgement")
	}
	if stage, _ := consoleOutcome(a, s, nil, false); stage != "observed" {
		t.Fatal("valid evidence")
	}
	for _, bad := range []migration.WalletStatus{
		{PlanID: a.PlanID, Rows: s.Rows[:1]},
		{PlanID: a.PlanID, Rows: []migration.WalletObservation{s.Rows[1], s.Rows[0]}},
		{PlanID: a.TxIDs[0], Rows: s.Rows},
	} {
		if state, rows := consoleOutcome(a, bad, nil, false); state != "uncertain" || len(rows.Rows) != 2 || rows.Rows[0].State != "unresolved" {
			t.Fatal("incomplete receipt")
		}
	}
	stage, cleared := consoleOutcome(a, s, migration.ErrCheckpoint, false)
	if stage != "uncertain" || len(cleared.Rows) != 2 {
		t.Fatal("missing attempts")
	}
	for i, row := range cleared.Rows {
		if row.State != "unresolved" || row.TxID != a.TxIDs[i] {
			t.Fatal("stale success")
		}
	}
}

func TestConsoleExpiryAndRefresh(t *testing.T) {
	id := strings.Repeat("ab", 32)
	for range 64 {
		c := newWalletConsole("127.0.0.1:3001", migration.WalletReview{PlanID: id, Batches: make([]migration.UpgradeReview, 1)})
		req := httptest.NewRequest("POST", "http://"+c.host+"/action", strings.NewReader("approve "+id))
		req.Header.Set("Authorization", "Bearer "+c.token)
		req.Header.Set("Origin", "http://"+c.host)
		start := make(chan struct{})
		result := make(chan int, 1)
		go func() { <-start; w := httptest.NewRecorder(); c.ServeHTTP(w, req); result <- w.Code }()
		close(start)
		ok, received := c.expire()
		code := <-result
		if !ok && (!c.finished || c.view.Progress.Stage != "expired") {
			t.Fatal("expiry not final")
		}
		if ok != received || ok != (code == 200) || (!ok && code != 409) {
			t.Fatal("divergent expiry and approval")
		}
	}
	scans := 0
	report, e := scanConsole(func() (migration.WalletStatus, error) {
		scans++
		if scans == 1 {
			return migration.WalletStatus{}, migration.ErrCheckpoint
		}
		return migration.WalletStatus{Tip: id}, nil
	})
	if e != nil || report.Tip != id || scans != 2 {
		t.Fatal("unstable observation")
	}
	if consoleExit(false, nil, "uncertain", "observed") == nil || consoleExit(false, nil, "observed", "uncertain") == nil || consoleExit(false, nil, "observed", "observed") != nil || consoleExit(true, nil, "observed", "observed") == nil || consoleExit(false, io.ErrClosedPipe, "observed", "observed") == nil {
		t.Fatal("incorrect final result")
	}
	scans = 0
	_, err := scanConsole(func() (migration.WalletStatus, error) {
		scans++
		return migration.WalletStatus{}, migration.ErrCheckpoint
	})
	if err == nil || scans != 2 {
		t.Fatal("unbounded retry")
	}
}

func TestReconcileSession(t *testing.T) {
	for _, line := range []string{`{"Legacy":{}}`, `{"StoreKey":"a","storekey":"b"}`, `{"StoreKey":null}`, `{"StoreKey":"` + strings.Repeat("0", 64) + `"}`, `{"StoreKey":"` + strings.Repeat("a", 64) + `","Active":{}}`} {
		if walletCommand("reconcile-wallet-regtest", []string{"-dir", t.TempDir()}, strings.NewReader(line), io.Discard) != errUpgradeSession {
			t.Fatal("invalid recovery session")
		}
	}
	file, err := os.CreateTemp(t.TempDir(), "input")
	if err != nil {
		t.Fatal("file")
	}
	defer file.Close()
	if walletCommand("reconcile-wallet-regtest", []string{"-dir", t.TempDir()}, file, io.Discard) != errUpgradeSession {
		t.Fatal("regular file")
	}
}
