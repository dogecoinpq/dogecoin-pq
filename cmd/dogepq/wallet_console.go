package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/dogecoinpq/dogecoin-pq/pkg/migration"
)

//go:embed console/*
var walletAssets embed.FS

// Keep the UI separate from RPC sessions, the storage key and signed bytes.
// Monetary values are formatted before JSON encoding to avoid JS rounding.
type consoleInput struct{ Outpoint, Amount string }
type consoleTransfer struct {
	Source, Destination, Amount, Fee string
	Account, Index                   uint32
	Inputs                           []consoleInput
}
type consoleView struct {
	PlanID, Tip, Rate, Fee, Limit, Transfer       string
	Fallback                                      bool
	Count, Inputs, Sources, Page, Pages, PageSize int
	Batches                                       []consoleTransfer
	Progress                                      migration.WalletProgress
	Status                                        *migration.WalletStatus
}

type walletConsole struct {
	mu          sync.Mutex
	host, token string
	plan        migration.WalletReview
	view        consoleView
	decision    chan bool
	closed      chan struct{}
	finished    bool
}

func newWalletConsole(host string, plan migration.WalletReview) *walletConsole {
	c := &walletConsole{host: host, token: rand.Text(), plan: plan, decision: make(chan bool, 1), closed: make(chan struct{}, 1)}
	v := &c.view
	v.PlanID, v.Tip = plan.PlanID, plan.Tip
	v.Fee, v.Limit, v.Transfer = dogeAmount(plan.Fee), dogeAmount(plan.MaxFee), dogeAmount(plan.Transfer)
	v.Rate, v.Fallback = dogeAmount(plan.Rate), plan.Fallback
	v.Count = len(plan.Batches)
	v.PageSize = migration.WalletPageSize
	v.Pages = (v.Count + migration.WalletPageSize - 1) / migration.WalletPageSize
	sources := map[string]bool{}
	for _, b := range plan.Batches {
		sources[b.Source] = true
		v.Inputs += len(b.Inputs)
	}
	v.Sources = len(sources)
	v.Progress.Stage = "review"
	c.page(1)
	return c
}
func (c *walletConsole) page(n int) {
	start := (n - 1) * migration.WalletPageSize
	c.view.Page = n
	c.view.Batches = nil
	for _, b := range c.plan.Batches[start:min(start+migration.WalletPageSize, c.view.Count)] {
		row := consoleTransfer{Source: b.Source, Destination: b.Destination, Account: b.Account, Index: b.Index, Amount: dogeAmount(b.Transfer), Fee: dogeAmount(b.Fee)}
		for _, in := range b.Inputs {
			row.Inputs = append(row.Inputs, consoleInput{in.TxID + ":" + strconv.FormatUint(uint64(in.Vout), 10), dogeAmount(in.Value)})
		}
		c.view.Batches = append(c.view.Batches, row)
	}
}

func (c *walletConsole) progress(p migration.WalletProgress) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p.Stage == "submitting" && p.Done > 0 {
		page := 1 + (p.Done-1)/migration.WalletPageSize
		if page != c.view.Page {
			c.page(page)
		}
	}
	c.view.Progress = p
}
func (c *walletConsole) complete(stage string, report *migration.WalletStatus) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.finished = true
	c.view.Progress = migration.WalletProgress{Stage: stage}
	c.view.Status = report
}

// Serialize expiry with the decision transition. A handler that has
// already acknowledged a decision wins, otherwise no later POST can win.
func (c *walletConsole) expire() (bool, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	select {
	case answer := <-c.decision:
		return answer, true
	default:
		c.finished = true
		c.view.Progress.Stage = "expired"
		return false, false
	}
}

func (c *walletConsole) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
	if r.Host != c.host || r.URL.RawQuery != "" {
		w.WriteHeader(403)
		return
	}
	if r.Method == http.MethodGet {
		var file string
		switch r.URL.Path {
		case "/":
			file = "index.html"
			h.Set("Content-Type", "text/html; charset=utf-8")
		case "/app.js":
			file = "app.js"
			h.Set("Content-Type", "text/javascript; charset=utf-8")
		case "/style.css":
			file = "style.css"
			h.Set("Content-Type", "text/css; charset=utf-8")
		default:
			w.WriteHeader(404)
			return
		}
		data, err := walletAssets.ReadFile("console/" + file)
		if err != nil {
			w.WriteHeader(500)
			return
		}
		w.Write(data)
		return
	}
	// No cookies, redirects, cross-origin access or unauthenticated state.
	if r.Method != http.MethodPost || r.URL.Path != "/action" || r.Header.Get("Origin") != "http://"+c.host ||
		subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+c.token)) != 1 {
		w.WriteHeader(403)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 96))
	if err != nil {
		w.WriteHeader(400)
		return
	}
	action := string(raw)
	c.mu.Lock()
	v := &c.view
	reviewing := v.Progress.Stage == "review"
	page := strconv.Itoa(v.Page)
	switch {
	case action == "status":
	case reviewing && action == "next "+page && v.Page < v.Pages:
		c.page(v.Page + 1)
	case reviewing && action == "back "+page && v.Page > 1:
		c.page(v.Page - 1)
	case reviewing && action == "cancel":
		v.Progress.Stage = "cancelled"
		c.decision <- false
	case reviewing && v.Page == v.Pages && subtle.ConstantTimeCompare(raw, []byte("approve "+v.PlanID)) == 1:
		v.Progress.Stage = "approved"
		c.decision <- true
	case c.finished && action == "close":
		select {
		case c.closed <- struct{}{}:
		default:
		}
	default:
		c.mu.Unlock()
		w.WriteHeader(409)
		return
	}
	// Never block progress on a slow HTTP reader. Page slices are immutable.
	snapshot := *v
	c.mu.Unlock()
	h.Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(snapshot)
}

// The private host acknowledges durable storage before receiving a short-lived
// capability URL. Only the local review can approve this exact plan.
func runWalletConsole(ctx context.Context, w migration.UpgradeWallets, dir string, key [32]byte, account uint32, limit int64, input *bufio.Scanner, enc *json.Encoder) error {
	var c *walletConsole
	var server *http.Server
	connected, opened := false, false
	accepted := false
	defer func() {
		if server != nil {
			timeout, stop := context.WithTimeout(context.Background(), 2*time.Second)
			defer stop()
			server.Shutdown(timeout)
			server.Close()
		}
	}()
	confirm := func(plan migration.WalletReview) bool {
		if enc.Encode(struct{ PlanID string }{plan.PlanID}) != nil || !readPlanLine(input, "STORED ", plan.PlanID) {
			return false
		}
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return false
		}
		c = newWalletConsole(listener.Addr().String(), plan)
		server = &http.Server{Handler: c, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 8192}
		done := make(chan struct{})
		go func() { server.Serve(listener); close(done) }()
		if enc.Encode(struct{ WizardURL string }{"http://" + c.host + "/#" + c.token}) != nil {
			return false
		}
		opened = true
		select {
		case ok := <-c.decision:
			connected = true
			accepted = ok
			return ok
		case <-ctx.Done():
		case <-done:
		case <-time.After(10 * time.Minute):
		}
		accepted, connected = c.expire()
		return accepted
	}
	notify := func(p migration.WalletProgress) {
		if c != nil {
			c.progress(p)
		}
	}
	attempt, err := w.UpgradeWalletPages(ctx, dir, key, account, limit, confirm, notify)
	if !opened {
		return err
	}
	if len(attempt.TxIDs) == 0 {
		stage := "stopped"
		if !connected {
			stage = "expired"
		} else if !accepted {
			stage = "declined"
		}
		c.complete(stage, nil)
		select {
		case <-c.closed:
		case <-ctx.Done():
		case <-time.After(4 * time.Second):
		}
		return err
	}
	// A lost acknowledgement is permanent. A transient observation error
	// is replaced by the next full scan. Neither path retries a submission.
	interrupted := err != nil
	observe := func(ctx context.Context, progress func(migration.WalletProgress)) (string, migration.WalletStatus) {
		status, e := scanConsole(func() (migration.WalletStatus, error) {
			return migration.ReconcileWalletRegtest(ctx, w.Active, dir, key, attempt.PlanID, progress)
		})
		return consoleOutcome(attempt, status, e, interrupted)
	}
	stage, report := observe(ctx, notify)
	initial := stage
	delivery := enc.Encode(struct {
		Result  string
		Attempt migration.WalletAttempt
		Status  migration.WalletStatus
	}{stage, attempt, report})
	// Refresh individual observations even if the host receipt is uncertain.
	// A later scan cannot repair an incomplete initial receipt.
	if delivery != nil || initial != "observed" {
		interrupted = true
		stage = "uncertain"
	}
	c.complete(stage, &report)
	watch, stop := context.WithTimeout(ctx, 90*time.Second)
	defer stop()
	go func() {
		select {
		case <-c.closed:
			stop()
		case <-watch.Done():
		}
	}()
	for {
		select {
		case <-watch.Done():
			return consoleExit(interrupted, delivery, initial, stage)
		case <-time.After(5 * time.Second):
			state, next := observe(watch, nil)
			if watch.Err() != nil {
				return consoleExit(interrupted, delivery, initial, stage)
			}
			stage = state
			c.complete(stage, &next)
		}
	}
}

func scanConsole(scan func() (migration.WalletStatus, error)) (migration.WalletStatus, error) {
	status, err := scan()
	if errors.Is(err, migration.ErrCheckpoint) {
		return scan()
	}
	return status, err
}

func consoleExit(interrupted bool, delivery error, initial, latest string) error {
	if interrupted || delivery != nil || initial != "observed" || latest != "observed" {
		return migration.ErrUpgradeUncertain
	}
	return nil
}

func consoleOutcome(attempt migration.WalletAttempt, status migration.WalletStatus, failure error, interrupted bool) (string, migration.WalletStatus) {
	if failure != nil || !completeObservations(attempt, status) {
		// Never display a partial scan after an RPC or tip failure.
		status = migration.WalletStatus{PlanID: attempt.PlanID}
		for _, id := range attempt.TxIDs {
			status.Rows = append(status.Rows, migration.WalletObservation{TxID: id, State: "unresolved"})
		}
		return "uncertain", status
	}
	if interrupted {
		return "uncertain", status
	}
	for _, row := range status.Rows {
		if row.State != "confirmed" && row.State != "mempool" {
			return "uncertain", status
		}
	}
	return "observed", status
}

func completeObservations(a migration.WalletAttempt, s migration.WalletStatus) bool {
	same := func(x, y string) bool {
		var a, b [32]byte
		if len(x) != 64 || len(y) != 64 {
			return false
		}
		_, ex := hex.Decode(a[:], []byte(x))
		_, ey := hex.Decode(b[:], []byte(y))
		return ex == nil && ey == nil && subtle.ConstantTimeCompare(a[:], b[:]) == 1
	}
	if !same(a.PlanID, s.PlanID) || len(a.TxIDs) == 0 || len(a.TxIDs) != len(s.Rows) {
		return false
	}
	for i, id := range a.TxIDs {
		if !same(id, s.Rows[i].TxID) {
			return false
		}
	}
	return true
}
