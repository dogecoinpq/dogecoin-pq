package migration

import (
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestNativeJobLifecycle(t *testing.T) {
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
	if _, err := appendNative(c, r, key, ""); err != nil {
		t.Fatal(err)
	}
	r.Head = "anchored"
	entered := make(chan struct{})
	d := NativeDriver{
		Observe: func(ctx context.Context, _ []string) (NativeLive, error) {
			close(entered)
			<-ctx.Done()
			return NativeLive{}, ctx.Err()
		},
		Sign:   func(context.Context, string) (string, error) { panic("unexpected signing") },
		Submit: func(context.Context, string) (string, error) { panic("unexpected relay") },
	}
	if _, err := StartDIP360Job(t.Context(), r, key, d, time.Millisecond); err == nil {
		t.Fatal("busy poll")
	}
	j, err := StartDIP360Job(t.Context(), r, key, d, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { j.Stop(); <-j.Done() }()
	select {
	case <-entered:
	case <-j.Done():
		t.Fatal("failed startup")
	}
	if !j.Status().Running {
		t.Fatal("missing active pass")
	}
	if _, err := JournalDIP360Regtest(r, key); err != nil {
		t.Fatal("anchored read", err)
	}
	inspect := r
	inspect.Head = "inspect"
	if _, err := JournalDIP360Regtest(inspect, key); err != ErrAnchor {
		t.Fatal("untrusted native inspection", err)
	}
	inspect.Anchor = ""
	if _, err := JournalDIP360Regtest(inspect, key); err != ErrAnchor {
		t.Fatal("unanchored native inspection", err)
	}
	r.PlanID = strings.ToUpper(r.PlanID)
	if _, err := StartDIP360Job(t.Context(), r, key, d, 0); err != ErrNativeBusy {
		t.Fatal("duplicate job")
	}
	if _, err := ExecuteDIP360Regtest(t.Context(), r, key, d); err != ErrNativeBusy {
		t.Fatal("concurrent direct execution")
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Go(func() {
			for range 100 {
				j.Notify()
				j.Status()
			}
			j.Stop()
		})
	}
	wg.Wait()
	<-j.Done()
	if s := j.Status(); !errors.Is(s.Err, context.Canceled) || s.Passes != 1 || !s.Finished || s.Running {
		t.Fatal("stop", s)
	}
	d.Observe = func(context.Context, []string) (NativeLive, error) { panic("private callback failure") }
	retry, err := StartDIP360Job(t.Context(), r, key, d, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	<-retry.Done()
	if retry.Status().Err != ErrNativeDriver {
		t.Fatal("unsanitized driver exit")
	}
}

func TestNativeStoreOwnership(t *testing.T) {
	a := JournalRequest{Directory: journalDir(t), Anchor: journalDir(t), PlanID: strings.Repeat("12", 32)}
	b := JournalRequest{Directory: journalDir(t), Anchor: a.Anchor, PlanID: strings.Repeat("13", 32)}
	release, err := claimNative(a)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if release != nil {
			release()
		}
	}()
	if _, err := claimNative(b); err != ErrNativeBusy {
		t.Fatal("shared receipts", err)
	}
	// A failed claim of the receipt store must also release the journal.
	b.Anchor = journalDir(t)
	other, err := claimNative(b)
	if err != nil {
		t.Fatal(err)
	}
	other()
	b.Directory = a.Directory
	if _, err := claimNative(b); err != ErrNativeBusy {
		t.Fatal("shared journal", err)
	}
	b.Directory = a.Anchor
	b.Head = strings.Repeat("ab", 32)
	if _, err := JournalDIP360Regtest(b, make([]byte, 32)); err != ErrNativeBusy {
		t.Fatal("pinned enrollment", err)
	}
	release()
	release = nil
	b.Directory = a.Directory
	other, err = claimNative(b)
	if err != nil {
		t.Fatal(err)
	}
	other()
}

func TestNativeReconcilerLifecycle(t *testing.T) {
	inv := nativeFixture(t, 2)
	plan, err := PlanDIP360Regtest(inv)
	if err != nil {
		t.Fatal(err)
	}
	c, err := StartDIP360Regtest(inv, plan.PlanID)
	if err != nil {
		t.Fatal(err)
	}
	r := JournalRequest{Directory: journalDir(t), Anchor: journalDir(t), PlanID: plan.PlanID, Head: "empty"}
	key := make([]byte, 32)
	rand.Read(key)
	if _, err := appendNative(c, r, key, ""); err != nil {
		t.Fatal(err)
	}
	r.Head = "anchored"
	calls := 0
	live := NativeLive{Chain: "regtest", Origin: inv.Tip, Tip: inv.Tip, Unspent: inv.Unspent}
	observe := func(context.Context, []string) (NativeLive, error) { calls++; return live, nil }
	if _, err := StartDIP360Reconciler(t.Context(), r, key, nil, 0); err != ErrNativeDriver {
		t.Fatal("missing observer")
	}
	if _, err := StartDIP360Reconciler(t.Context(), r, key, observe, time.Millisecond); err != ErrNativeDriver {
		t.Fatal("unbounded poll")
	}
	if _, err := ExecuteDIP360Regtest(nil, r, key, NativeDriver{}); err != ErrNativeDriver {
		t.Fatal("missing context")
	}
	if p, err := SavedDIP360Progress(r, key); err != nil || p != (NativeProgress{}) {
		t.Fatal("initial progress", err)
	}
	wait := func(req JournalRequest, secret []byte, want error) {
		t.Helper()
		j, err := StartDIP360Reconciler(t.Context(), req, secret, observe, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { j.Stop(); <-j.Done() }()
		select {
		case <-j.Done():
		case <-time.After(5 * time.Second):
			t.Fatal("unexpected wait")
		}
		s := j.Status()
		if s.Err != want || !s.Finished || s.Running || s.Passes != 1 || s.Progress != (NativeProgress{}) {
			t.Fatal("unexpected monitor status", s)
		}
	}
	wrong := make([]byte, 32)
	if _, err := SavedDIP360Progress(r, wrong); err != ErrJournal {
		t.Fatal("wrong key accepted")
	}
	wait(r, wrong, ErrJournal)
	missing := r
	missing.Anchor = journalDir(t)
	if _, err := SavedDIP360Progress(missing, key); err != ErrJournal {
		t.Fatal("missing receipts accepted")
	}
	wait(missing, key, ErrJournal)
	if calls != 0 {
		t.Fatal("observed before replay authentication")
	}
	panics := func(context.Context, []string) (NativeLive, error) { panic("private observer detail") }
	failed, err := StartDIP360Reconciler(t.Context(), r, key, panics, 0)
	if err != nil {
		t.Fatal(err)
	}
	<-failed.Done()
	if failed.Status().Err != ErrNativeDriver {
		t.Fatal("observer panic escaped")
	}
	wait(r, key, nil)
	if calls != 1 {
		t.Fatal("unsigned suffix loop")
	}
	live.Unspent = nil
	wait(r, key, ErrBatchReview)
	if _, err := SavedDIP360Progress(r, key); err != ErrBatchReview {
		t.Fatal("lost missing-input evidence")
	}
	wait(r, key, ErrBatchReview)
	if s, err := JournalDIP360Regtest(r, key); err != nil || s.Count != 2 {
		t.Fatal("duplicate evidence")
	}
	live.Unspent = inv.Unspent
	wait(r, key, nil)
	if s, err := JournalDIP360Regtest(r, key); err != nil || s.Count != 3 {
		t.Fatal("input restoration")
	}
}
