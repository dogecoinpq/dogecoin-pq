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
