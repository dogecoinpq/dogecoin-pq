package migration

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/audit"
)

func TestNativeExecutorGuards(t *testing.T) {
	inv := nativeFixture(t, 2)
	plan, err := PlanDIP360Regtest(inv)
	if err != nil {
		t.Fatal(err)
	}
	c, err := StartDIP360Regtest(inv, plan.PlanID)
	if err != nil {
		t.Fatal(err)
	}
	r := JournalRequest{Directory: journalDir(t), Anchor: journalDir(t), Head: "empty", PlanID: plan.PlanID}
	key := make([]byte, 32)
	rand.Read(key)
	first, err := appendNative(c, r, key, "")
	if err != nil {
		t.Fatal(err)
	}
	r.Head = "anchored"
	if _, err := appendNative(c, r, key, first.Head); err != nil {
		t.Fatal(err)
	}
	if _, err := appendNative(c, r, key, first.Head); err == nil {
		t.Fatal("stale writer")
	}
	live := NativeLive{Chain: "regtest", Tip: inv.Tip, Origin: inv.Tip, Unspent: inv.Unspent}
	signs := 0
	d := NativeDriver{
		Observe: func(context.Context, []string) (NativeLive, error) { return live, nil },
		Sign:    func(context.Context, string) (string, error) { signs++; return "00", nil },
		Submit:  func(context.Context, string) (string, error) { t.Fatal("submitted invalid bytes"); return "", nil },
	}
	original := live
	if got, err := ReconcileDIP360Regtest(t.Context(), r, key, d.Observe); err != nil || got != (NativeProgress{}) {
		t.Fatal("unexpected initial progress", err)
	}
	unavailable := func(context.Context, []string) (NativeLive, error) {
		return NativeLive{}, errors.New("sensitive node detail")
	}
	if _, err := ReconcileDIP360Regtest(t.Context(), r, key, unavailable); err != ErrNativeDriver {
		t.Fatal("observer details escaped")
	}
	if _, err := ReconcileDIP360Regtest(t.Context(), r, key, nil); err != ErrNativeDriver {
		t.Fatal("missing observer")
	}
	live.Unspent = append([]Coin(nil), inv.Unspent...)
	pub := []byte("different regtest owner")
	h := audit.Hash160(pub)
	live.Unspent[0].Script = "76a914" + hex.EncodeToString(h[:]) + "88ac"
	if _, err := ReconcileDIP360Regtest(t.Context(), r, key, d.Observe); err != ErrBatchReview {
		t.Fatal("mismatched script accepted")
	}
	live.Unspent[0].Address = testAddress(pub)
	if _, err := nativeInputs(live.Unspent); err != nil {
		t.Fatal("alternate input fixture", err)
	}
	if _, err := ReconcileDIP360Regtest(t.Context(), r, key, d.Observe); err != ErrBatchReview {
		t.Fatal("replacement owner accepted")
	}
	live.Unspent[0] = inv.Unspent[0]
	live.Unspent[0].Amount = []byte("0.00000001")
	if _, err := ReconcileDIP360Regtest(t.Context(), r, key, d.Observe); err != ErrBatchReview {
		t.Fatal("changed amount")
	}
	live = original
	for _, change := range []func(){
		func() { live.Chain = "main" },
		func() { live.Origin = strings.Repeat("01", 32) },
		func() { live.Tip = strings.Repeat("00", 32) },
		func() { live.Unspent = live.Unspent[1:] },
		func() { live.Activity = []NativeActivity{{TxID: inv.Tip, Depth: 1}} },
	} {
		live = original
		change()
		if _, err := ExecuteDIP360Regtest(t.Context(), r, key, d); err == nil || signs != 0 {
			t.Fatal("signed stale or inconsistent view")
		}
	}
	live = original
	if _, err := ExecuteDIP360Regtest(t.Context(), r, key, d); err == nil || signs != 1 {
		t.Fatal("invalid signature")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := ExecuteDIP360Regtest(ctx, r, key, d); !errors.Is(err, context.Canceled) || signs != 1 {
		t.Fatal("ignored cancellation")
	}
	d.Sign = func(context.Context, string) (string, error) { return "", errors.New("private signer detail") }
	if _, err := ExecuteDIP360Regtest(t.Context(), r, key, d); err != ErrNativeDriver {
		t.Fatal("leaked driver error")
	}
	saved, _, err := ResumeDIP360Regtest(r, key)
	if err != nil || saved.Observations[0].SignedHex != "" {
		t.Fatal("invalid signature persisted")
	}
}
