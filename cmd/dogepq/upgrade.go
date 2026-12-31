package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"time"

	"github.com/dogecoinpq/dogecoin-pq/internal/strictjson"
	"github.com/dogecoinpq/dogecoin-pq/pkg/migration"
)

// Session data comes from a private wallet pipe. Never echo credentials,
// server bodies, signed transactions, key material or raw transport errors.
type upgradeEndpoint struct {
	Port           uint16
	User, Password string
}
type upgradeSession struct {
	Source                   string
	Account                  uint32
	FeeKoinu                 int64
	Legacy, Active, Restored upgradeEndpoint
}

var errUpgradeSession = errors.New("invalid private Regtest wallet session")

func (e upgradeEndpoint) valid() bool {
	return e.Port != 0 && len(e.User) > 0 && len(e.Password) > 0
}

func (e upgradeEndpoint) bind(client *http.Client) migration.UpgradeRPC {
	return func(ctx context.Context, method string, dst any, args ...any) error {
		if args == nil {
			args = []any{}
		}
		body, err := json.Marshal(map[string]any{"id": 1, "method": method, "params": args})
		if err != nil {
			return errUpgradeSession
		}
		url := "http://127.0.0.1:" + strconv.Itoa(int(e.Port)) + "/"
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return errUpgradeSession
		}
		req.SetBasicAuth(e.User, e.Password)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return errUpgradeSession
		}
		defer resp.Body.Close()
		const limit = 1 << 20
		raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		var reply struct {
			ID            int
			Result, Error json.RawMessage
		}
		if err != nil || len(raw) > limit || resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &reply) != nil || reply.ID != 1 || string(reply.Error) != "null" || json.Unmarshal(reply.Result, dst) != nil {
			return errUpgradeSession
		}
		return nil
	}
}

func upgradeCommand(name string, args []string, src io.Reader, dst io.Writer) error {
	watch := name == "watch-legacy-regtest"
	if (watch && len(args) != 0) || (!watch && (name != "upgrade-regtest" || len(args) != 2 || args[0] != "-dir")) {
		return errUpgradeSession
	}
	if f, ok := src.(*os.File); ok {
		st, err := f.Stat()
		if err != nil || st.Mode()&os.ModeNamedPipe == 0 {
			return errUpgradeSession
		}
	}
	input := bufio.NewScanner(src)
	input.Buffer(make([]byte, 4096), 16384)
	if !input.Scan() {
		return errUpgradeSession
	}
	var s upgradeSession
	dec := json.NewDecoder(bytes.NewReader(input.Bytes()))
	if !strictjson.UniqueFields(dec, 2) {
		return errUpgradeSession
	}
	dec = json.NewDecoder(bytes.NewReader(input.Bytes()))
	dec.DisallowUnknownFields()
	if watch {
		var request struct {
			Source string
			Legacy upgradeEndpoint
		}
		if dec.Decode(&request) != nil {
			return errUpgradeSession
		}
		s.Source, s.Legacy = request.Source, request.Legacy
	} else if dec.Decode(&s) != nil {
		return errUpgradeSession
	}
	if dec.Decode(new(any)) != io.EOF || !s.Legacy.valid() {
		return errUpgradeSession
	}
	ctx := context.Background()
	client := upgradeClient()
	defer client.CloseIdleConnections()
	return serveUpgrade(ctx, client, s, watch, args, input, dst)
}

func upgradeClient() *http.Client {
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: nil, DisableCompression: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func serveUpgrade(ctx context.Context, client *http.Client, s upgradeSession, watch bool, args []string, input *bufio.Scanner, dst io.Writer) error {
	enc := json.NewEncoder(dst)
	legacy := s.Legacy.bind(client)
	if watch {
		watchCtx, stop := signal.NotifyContext(ctx, os.Interrupt)
		defer stop()
		err := migration.WatchLegacyDIP360Regtest(watchCtx, legacy, s.Source, 5*time.Second, func(view migration.LegacySnapshot) error { return enc.Encode(view) })
		if watchCtx.Err() != nil && errors.Is(err, context.Canceled) {
			return nil
		}
		return err
	}
	if !s.Active.valid() || !s.Restored.valid() || s.Active.Port == s.Restored.Port || s.Legacy.Port == s.Active.Port || s.Legacy.Port == s.Restored.Port {
		return errUpgradeSession
	}
	w := migration.UpgradeWallets{Legacy: legacy, Active: s.Active.bind(client), Restored: s.Restored.bind(client)}
	receipt, err := w.UpgradeOnce(ctx, args[1], s.Source, s.Account, s.FeeKoinu, func(review migration.UpgradeReview) bool {
		// The wallet UI returns the exact reviewed ID only after approval.
		return approveUpgrade(enc, input, review)
	})
	if err != nil {
		return err
	}
	return reportUpgrade(enc, receipt)
}

func approveUpgrade(enc *json.Encoder, input *bufio.Scanner, review migration.UpgradeReview) bool {
	return enc.Encode(review) == nil && readPlanLine(input, "", review.PlanID)
}

func readPlanLine(input *bufio.Scanner, prefix, id string) bool {
	if len(id) != 64 || !input.Scan() || len(input.Bytes()) != len(prefix)+64 || !bytes.HasPrefix(input.Bytes(), []byte(prefix)) {
		return false
	}
	var got, want [32]byte
	_, e1 := hex.Decode(got[:], input.Bytes()[len(prefix):])
	_, e2 := hex.Decode(want[:], []byte(id))
	return e1 == nil && e2 == nil && subtle.ConstantTimeCompare(got[:], want[:]) == 1
}

func reportUpgrade(enc *json.Encoder, receipt migration.UpgradeReceipt) error {
	if enc.Encode(receipt) != nil {
		return migration.ErrUpgradeUncertain
	}
	return nil
}
