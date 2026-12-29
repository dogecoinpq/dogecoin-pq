package regtest

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/dogecoinpq/dogecoin-pq/pkg/migration"
)

// Only this test's private pipes carry the temporary journal key and
// transaction data. The parent retains both wallets and all RPC access.
type childPlan struct {
	ObserveOnly               bool
	Directory, Anchor, PlanID string
	Key                       []byte
}
type childCall struct {
	Operation string
	IDs       []string
	Raw       string
}

func TestDIP360JobChild(t *testing.T) {
	if os.Getenv("DOGEPQ_CHILD_PIPE") != "1" {
		return
	}
	in, out := json.NewDecoder(os.Stdin), json.NewEncoder(os.Stdout)
	var f childPlan
	if in.Decode(&f) != nil {
		t.Fatal("missing fixture")
	}
	r := migration.JournalRequest{Directory: f.Directory, Anchor: f.Anchor, PlanID: f.PlanID, Head: "anchored"}
	call := func(req childCall, result any) error {
		if out.Encode(req) != nil || in.Decode(result) != nil {
			return migration.ErrNativeDriver
		}
		return nil
	}
	d := migration.NativeDriver{
		Observe: func(_ context.Context, ids []string) (migration.NativeLive, error) {
			var live migration.NativeLive
			err := call(childCall{Operation: "observe", IDs: ids}, &live)
			return live, err
		},
		Sign: func(_ context.Context, raw string) (string, error) {
			var signed string
			err := call(childCall{Operation: "sign", Raw: raw}, &signed)
			return signed, err
		},
		Submit: func(_ context.Context, raw string) (string, error) {
			var id string
			err := call(childCall{Operation: "submit", Raw: raw}, &id)
			return id, err
		},
	}
	var j *migration.NativeJob
	var err error
	if f.ObserveOnly {
		j, err = migration.StartDIP360Reconciler(t.Context(), r, f.Key, d.Observe, 0)
	} else {
		j, err = migration.StartDIP360Job(t.Context(), r, f.Key, d, 0)
	}
	clear(f.Key)
	if err != nil {
		t.Fatal("worker startup")
	}
	if f.ObserveOnly {
		awaitNode(t, "durable observation", func() bool {
			s := j.Status()
			if s.Finished {
				t.Fatal("monitor stopped")
			}
			return !s.Running && s.Passes == 1 && s.Progress.Waiting
		})
		// The parent terminates us with both writer locks still held.
		if out.Encode(childCall{Operation: "saved"}) != nil {
			t.Fatal("notify parent")
		}
	}
	<-j.Done()
	t.Fatal("unexpected worker exit")
}

func crashNativeWorker(t *testing.T, r migration.JournalRequest, key []byte, d migration.NativeDriver, observeOnly bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestDIP360JobChild$", "-test.count=1")
	cmd.Env = append(os.Environ(), "DOGEPQ_CHILD_PIPE=1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	in, out := json.NewDecoder(stdout), json.NewEncoder(stdin)
	if out.Encode(childPlan{observeOnly, r.Directory, r.Anchor, r.PlanID, key}) != nil {
		t.Fatal("child setup")
	}
	ops := []string{"observe", "sign", "observe", "submit"}
	if observeOnly {
		ops = []string{"observe", "saved"}
	}
	for _, op := range ops {
		var req childCall
		if in.Decode(&req) != nil || req.Operation != op {
			t.Fatal("unexpected child request", op)
		}
		switch op {
		case "observe":
			live, err := d.Observe(ctx, req.IDs)
			if err != nil || out.Encode(live) != nil {
				t.Fatal("child observation")
			}
		case "sign":
			// An independent process must not even reach its first callback.
			if _, err := migration.ExecuteDIP360Regtest(ctx, r, key, d); err != migration.ErrNativeBusy {
				t.Fatal("concurrent direct writer")
			}
			if j, err := migration.StartDIP360Job(ctx, r, key, d, 0); err != migration.ErrNativeBusy {
				if j != nil {
					j.Stop()
					<-j.Done()
				}
				t.Fatal("concurrent job")
			}
			appendReq := r
			appendReq.Append = bytes.NewReader(nil)
			if _, err := migration.JournalDIP360Regtest(appendReq, key); err != migration.ErrNativeBusy {
				t.Fatal("concurrent append")
			}
			// An anchored read may inspect the committed snapshot. Pinned
			// enrollment is a potential writer, even with no new record.
			status, err := migration.JournalDIP360Regtest(r, key)
			if err != nil || !status.Anchored {
				t.Fatal("anchored read while owned")
			}
			pinned := r
			pinned.Head = status.Head
			if _, err := migration.JournalDIP360Regtest(pinned, key); err != migration.ErrNativeBusy {
				t.Fatal("concurrent enrollment")
			}
			signed, err := d.Sign(ctx, req.Raw)
			if err != nil || out.Encode(signed) != nil {
				t.Fatal("child signing")
			}
		case "submit":
			if _, err := d.Submit(ctx, req.Raw); err != nil {
				t.Fatal("admission")
			}
		case "saved":
			if _, err := migration.ExecuteDIP360Regtest(ctx, r, key, d); err != migration.ErrNativeBusy {
				t.Fatal("monitor lost ownership")
			}
		}
	}
	// Kill before the admission reply, or after the independent monitor
	// has durably recorded the mempool evidence. Neither child can clean up.
	if cmd.Process.Kill() != nil || cmd.Wait() == nil || ctx.Err() != nil {
		t.Fatal("unexpected process termination")
	}
}
