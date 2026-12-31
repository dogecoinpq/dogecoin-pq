package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/migration"
)

func FuzzWalletConsoleHTTP(f *testing.F) {
	const host = "127.0.0.1:29999"
	const origin = "http://" + host
	planID := strings.Repeat("ab", 32)

	f.Add(true, "GET", "/", "", host, origin, "", "")
	f.Add(true, "GET", "/app.js", "", host, origin, "", "")
	f.Add(true, "GET", "/style.css", "", host, origin, "", "")
	f.Add(true, "POST", "/action", "", host, origin, "", "status")
	f.Add(true, "POST", "/action", "", host, origin, "", "next 1")
	f.Add(true, "POST", "/action", "", host, origin, "", "approve "+planID)
	f.Add(true, "POST", "/action", "", host, origin, "", "cancel")
	f.Add(true, "POST", "/action", "", host, origin, "", strings.Repeat("x", 100))
	f.Add(false, "POST", "/action", "", "localhost:29999", origin, "Bearer wrong", "approve "+planID)
	f.Add(false, "GET", "/", "token=1", host, origin, "", "")
	f.Add(false, "OPTIONS", "/action", "", host, "https://evil.example", "", "status")

	plan := migration.WalletReview{
		PlanID:   planID,
		Tip:      strings.Repeat("11", 32),
		Rate:     1_000_000,
		MaxFee:   20_000_000,
		Fee:      9_000_000,
		Transfer: 9_007_199_254_740_993,
		Batches:  make([]migration.UpgradeReview, migration.WalletPageSize+1),
	}

	f.Fuzz(func(t *testing.T, useValidToken bool, method, path, rawQuery, reqHost, reqOrigin, reqAuth, body string) {
		if len(method) > 16 || len(path) > 128 || len(rawQuery) > 128 || len(reqHost) > 128 || len(reqOrigin) > 128 || len(reqAuth) > 128 || len(body) > 512 {
			return
		}
		c := newWalletConsole(host, plan)
		auth := reqAuth
		if useValidToken {
			auth = "Bearer " + c.token
		}
		req := &http.Request{
			Method: method,
			Host:   reqHost,
			URL:    &url.URL{Path: path, RawQuery: rawQuery},
			Header: http.Header{},
			Body:   io.NopCloser(strings.NewReader(body)),
		}
		if reqOrigin != "" {
			req.Header.Set("Origin", reqOrigin)
		}
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		w := httptest.NewRecorder()
		c.ServeHTTP(w, req)

		// Security headers must be present on every response regardless of status.
		hdr := w.Header()
		if hdr.Get("Cache-Control") != "no-store" ||
			hdr.Get("Referrer-Policy") != "no-referrer" ||
			hdr.Get("X-Content-Type-Options") != "nosniff" ||
			hdr.Get("X-Frame-Options") != "DENY" ||
			!strings.Contains(hdr.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
			t.Fatalf("missing security headers on status %d", w.Code)
		}
		// Never leak the session capability token in any response body.
		if bytes.Contains(w.Body.Bytes(), []byte(c.token)) {
			t.Fatalf("leaked session token in response body")
		}
		// DNS rebinding or query parameters must always yield 403 with empty body.
		if reqHost != host || rawQuery != "" {
			if w.Code != http.StatusForbidden || w.Body.Len() != 0 || len(c.decision) != 0 {
				t.Fatalf("host/query bypass: code=%d len=%d decision=%d", w.Code, w.Body.Len(), len(c.decision))
			}
			return
		}
		// Non-GET requests without exact POST /action + Origin + Bearer token must yield 403.
		if method != http.MethodGet {
			validAuth := method == http.MethodPost && path == "/action" && reqOrigin == origin && auth == "Bearer "+c.token
			if !validAuth {
				if w.Code != http.StatusForbidden || w.Body.Len() != 0 || len(c.decision) != 0 {
					t.Fatalf("CSRF/auth bypass: code=%d len=%d decision=%d", w.Code, w.Body.Len(), len(c.decision))
				}
				return
			}
			// On a fresh 2-page console at page 1, approval must NEVER succeed.
			if len(c.decision) > 0 && <-c.decision {
				t.Fatalf("approved migration on page 1 of a 2-page review")
			}
		}
	})
}
