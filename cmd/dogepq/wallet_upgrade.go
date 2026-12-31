package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/signal"
	"time"

	"github.com/dogecoinpq/dogecoin-pq/internal/strictjson"
	"github.com/dogecoinpq/dogecoin-pq/pkg/migration"
)

func walletCommand(name string, args []string, src io.Reader, dst io.Writer) error {
	return runWalletCommand(name, args, src, dst, func() (*os.File, error) { return os.OpenFile("/dev/tty", os.O_RDWR, 0) })
}

func runWalletCommand(name string, args []string, src io.Reader, dst io.Writer, openTerminal func() (*os.File, error)) error {
	wizard := len(args) == 3 && args[2] == "-wizard" && name == "upgrade-wallet-regtest"
	if (!wizard && len(args) != 2) || args[0] != "-dir" || args[1] == "" {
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
	var sweep struct {
		StoreKey                 string
		Legacy, Active, Restored upgradeEndpoint
		Account                  *uint32
		MaxFeeKoinu              int64
	}
	var monitor struct {
		StoreKey, PlanID string
		Legacy           upgradeEndpoint
	}
	var reconcile struct {
		StoreKey, PlanID string
		Active           upgradeEndpoint
	}
	var inspect struct{ StoreKey, PlanID string }
	var request any
	var storeKey *string
	switch name {
	case "upgrade-wallet-regtest", "upgrade-wallet-pages-regtest":
		request, storeKey = &sweep, &sweep.StoreKey
	case "watch-wallet-regtest":
		request, storeKey = &monitor, &monitor.StoreKey
	case "reconcile-wallet-regtest":
		request, storeKey = &reconcile, &reconcile.StoreKey
	case "inspect-wallet-regtest":
		request, storeKey = &inspect, &inspect.StoreKey
	default:
		return errUpgradeSession
	}
	if !strictjson.UniqueFields(json.NewDecoder(bytes.NewReader(input.Bytes())), 2) {
		return errUpgradeSession
	}
	d := json.NewDecoder(bytes.NewReader(input.Bytes()))
	d.DisallowUnknownFields()
	if d.Decode(request) != nil || d.Decode(new(any)) != io.EOF {
		return errUpgradeSession
	}
	var key [32]byte
	defer clear(key[:])
	k := *storeKey
	if len(k) != 64 {
		return errUpgradeSession
	}
	if _, err := hex.Decode(key[:], []byte(k)); err != nil || key == [32]byte{} {
		return errUpgradeSession
	}
	dir := args[1]
	enc := json.NewEncoder(dst)
	if name == "inspect-wallet-regtest" {
		a, err := migration.ReadWalletAttempt(dir, key, inspect.PlanID)
		if err != nil {
			return err
		}
		return enc.Encode(a)
	}
	client := upgradeClient()
	defer client.CloseIdleConnections()
	ctx := context.Background()
	if name == "reconcile-wallet-regtest" {
		if !reconcile.Active.valid() {
			return errUpgradeSession
		}
		status, err := migration.ReconcileWalletRegtest(ctx, reconcile.Active.bind(client), dir, key, reconcile.PlanID, nil)
		if err != nil {
			return err
		}
		return enc.Encode(status)
	}
	if name == "watch-wallet-regtest" {
		if !monitor.Legacy.valid() {
			return errUpgradeSession
		}
		ctx, stop := signal.NotifyContext(ctx, os.Interrupt)
		defer stop()
		err := migration.WatchWalletRegtest(ctx, monitor.Legacy.bind(client), dir, key, monitor.PlanID, 5*time.Second, func(u migration.WalletUpdate) error { return enc.Encode(u) })
		if ctx.Err() != nil && errors.Is(err, context.Canceled) {
			return nil
		}
		return err
	}
	l, a, b := sweep.Legacy, sweep.Active, sweep.Restored
	if sweep.MaxFeeKoinu <= 0 || sweep.MaxFeeKoinu > migration.MaxWalletFeeKoinu {
		return errUpgradeSession
	}
	if sweep.Account == nil || !l.valid() || !a.valid() || !b.valid() || a.Port == b.Port || l.Port == a.Port || l.Port == b.Port {
		return errUpgradeSession
	}
	w := migration.UpgradeWallets{Legacy: l.bind(client), Active: a.bind(client), Restored: b.bind(client)}
	if name == "upgrade-wallet-pages-regtest" {
		return runWalletConsole(ctx, w, dir, key, *sweep.Account, sweep.MaxFeeKoinu, input, enc)
	}
	var tty *os.File
	if wizard {
		var err error
		tty, err = openTerminal()
		if err != nil {
			return errUpgradeSession
		}
		defer tty.Close()
	}
	receipt, err := w.UpgradeWalletOnce(ctx, dir, key, *sweep.Account, sweep.MaxFeeKoinu, func(r migration.WalletReview) bool {
		// The host must retain the plan ID with the store key before
		// returning it, including when the terminal handles user consent.
		prefix := ""
		if wizard {
			prefix = "STORED "
		}
		if enc.Encode(r) != nil || !readPlanLine(input, prefix, r.PlanID) {
			return false
		}
		if wizard {
			return walletWizard(tty, tty, r)
		}
		return true
	})
	if err == nil && enc.Encode(receipt) != nil {
		err = migration.ErrUpgradeUncertain
	}
	if err != nil {
		if wizard {
			if errors.Is(err, migration.ErrUpgradeUncertain) {
				io.WriteString(tty, "\n  Submission uncertain. Check every saved ID before another attempt.\n")
			} else {
				io.WriteString(tty, "\n  Upgrade stopped before submission. Review the wallet status.\n")
			}
		}
		return err
	}
	if wizard {
		io.WriteString(tty, "\n  Submitted to Regtest. Check all transaction IDs for confirmation.\n  Keep the old backup and monitor the legacy addresses.\n")
	}
	return nil
}
