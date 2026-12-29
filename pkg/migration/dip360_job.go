package migration

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"sync"
	"time"
)

var ErrNativeBusy = errors.New("migration: plan or store already in use")

// A process-local guard covers the synchronous API and the worker, including
// the wait between confirmations. Disk publication still checks the parent.
var nativeJobs sync.Map

func claimNative(r JournalRequest) (func(), error) {
	id := r.PlanID
	if len(id) != 64 {
		return nil, ErrCheckpoint
	}
	raw, err := hex.DecodeString(id)
	if err != nil {
		return nil, ErrCheckpoint
	}
	plan := [32]byte(raw)
	if _, loaded := nativeJobs.LoadOrStore(plan, struct{}{}); loaded {
		return nil, ErrNativeBusy
	}
	unlock, err := lockNativeStores(r)
	if err != nil {
		nativeJobs.Delete(plan)
		return nil, err
	}
	return func() { unlock(); nativeJobs.Delete(plan) }, nil
}

// NativeJobStatus contains no addresses, identifiers or transaction bytes.
// Progress is the last successful pass. It can become stale on a reorg.
type NativeJobStatus struct {
	Progress          NativeProgress
	Passes            uint64
	Running, Finished bool
	Err               error
}

type NativeJob struct {
	mu     sync.Mutex
	status NativeJobStatus
	cancel context.CancelFunc
	wake   chan struct{}
	done   chan struct{}
}

// StartDIP360Job runs immediately and then only when notified or when the
// optional poll interval elapses. Zero disables polling. Any error stops the
// job. A restart must use the same independently anchored journal.
func StartDIP360Job(parent context.Context, r JournalRequest, key []byte, d NativeDriver, poll time.Duration) (*NativeJob, error) {
	if d.Sign == nil || d.Submit == nil || d.Observe == nil {
		return nil, ErrNativeDriver
	}
	return startNativeJob(parent, r, key, poll, func(ctx context.Context, req JournalRequest, secret []byte) (NativeProgress, error) {
		p, err := executeNative(ctx, req, secret, d)
		// Only a monitor may stop successfully at an unsigned suffix.
		if err == nil && !p.Complete && !p.Waiting {
			return NativeProgress{}, ErrNativeDriver
		}
		return p, err
	})
}

// StartDIP360Reconciler follows already signed batches without a signer or
// relay. Restart it with the same anchored stores and approved plan. Each
// pass refreshes live evidence before reporting progress. It stops on an
// unsigned suffix, completion or error. Unchanged polls append nothing.
func StartDIP360Reconciler(parent context.Context, r JournalRequest, key []byte,
	observe func(context.Context, []string) (NativeLive, error), poll time.Duration) (*NativeJob, error) {
	if observe == nil {
		return nil, ErrNativeDriver
	}
	return startNativeJob(parent, r, key, poll, func(ctx context.Context, req JournalRequest, secret []byte) (NativeProgress, error) {
		pass, err := reconcileNative(ctx, req, secret, NativeDriver{Observe: observe}, "")
		if err != nil {
			return NativeProgress{}, err
		}
		return pass.progress, nil
	})
}

type nativeStep func(context.Context, JournalRequest, []byte) (NativeProgress, error)

func startNativeJob(parent context.Context, r JournalRequest, key []byte, poll time.Duration, step nativeStep) (*NativeJob, error) {
	if parent == nil {
		return nil, ErrNativeDriver
	}
	if err := parent.Err(); err != nil {
		return nil, err
	}
	if poll != 0 && poll < time.Second {
		return nil, ErrNativeDriver
	}
	if r.Head != "anchored" || r.Anchor == "" || r.Directory == "" || r.Append != nil || r.Restore != "" || len(key) != 32 {
		return nil, ErrJournal
	}
	release, err := claimNative(r)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	j := &NativeJob{cancel: cancel, wake: make(chan struct{}, 1), done: make(chan struct{})}
	go j.run(ctx, r, bytes.Clone(key), step, poll, release)
	return j, nil
}

func (j *NativeJob) run(ctx context.Context, r JournalRequest, key []byte, step nativeStep, poll time.Duration, release func()) {
	// Treat an unexpected callback exit as terminal. No panic payload, driver
	// error text, private snapshot or journal key is retained in job status.
	result := ErrNativeDriver
	defer func() {
		if recover() != nil {
			result = ErrNativeDriver
		}
		clear(key)
		j.cancel()
		j.mu.Lock()
		j.status.Running = false
		j.status.Finished = true
		switch result {
		case nil, context.Canceled, context.DeadlineExceeded, ErrNativeDriver, ErrJournal, ErrAnchor, ErrCheckpoint, ErrBatchReview, ErrSubmissionUnknown:
			j.status.Err = result
		default:
			j.status.Err = ErrNativeDriver
		}
		release()
		close(j.done)
		j.mu.Unlock()
	}()
	for {
		if err := ctx.Err(); err != nil {
			result = err
			return
		}
		j.mu.Lock()
		j.status.Running = true
		j.mu.Unlock()
		progress, err := step(ctx, r, key)
		j.mu.Lock()
		j.status.Passes++
		if err == nil {
			j.status.Progress = progress
		}
		j.status.Running = false
		j.mu.Unlock()
		if err != nil || progress.Complete || !progress.Waiting {
			result = err
			return
		}
		var tick <-chan time.Time
		var timer *time.Timer
		if poll != 0 {
			timer = time.NewTimer(poll)
			tick = timer.C
		}
		select {
		case <-ctx.Done():
		case <-j.wake:
		case <-tick:
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

// Notify coalesces bursts. Only send notifications after both wallets
// have a consistent view. A notification never implies permission to retry.
func (j *NativeJob) Notify() {
	select {
	case j.wake <- struct{}{}:
	default:
	}
}
func (j *NativeJob) Status() NativeJobStatus { j.mu.Lock(); defer j.mu.Unlock(); return j.status }
func (j *NativeJob) Done() <-chan struct{}   { return j.done }

// Stop cancels further work. Wait for Done before closing the driver.
// An in-flight signature must still be journaled and may need review.
func (j *NativeJob) Stop() { j.cancel() }
