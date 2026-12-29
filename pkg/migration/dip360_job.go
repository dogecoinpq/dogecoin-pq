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
	if parent == nil {
		return nil, ErrNativeDriver
	}
	if err := parent.Err(); err != nil {
		return nil, err
	}
	if poll != 0 && poll < time.Second || d.Observe == nil || d.Sign == nil || d.Submit == nil {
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
	go j.run(ctx, r, bytes.Clone(key), d, poll, release)
	return j, nil
}

func (j *NativeJob) run(ctx context.Context, r JournalRequest, key []byte, d NativeDriver, poll time.Duration, release func()) {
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
		progress, err := executeNative(ctx, r, key, d)
		j.mu.Lock()
		j.status.Passes++
		if err == nil {
			j.status.Progress = progress
		}
		j.status.Running = false
		j.mu.Unlock()
		if err != nil || progress.Complete {
			result = err
			return
		}
		if !progress.Waiting {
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
