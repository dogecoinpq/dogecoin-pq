package migration

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
)

// NativeActivity reports one requested transaction in the same order as
// Observe's IDs. Zero depth and absent from pool means unknown, never safe
// to resubmit. Observations are from a trusted, synchronized Regtest node.
type NativeActivity struct {
	TxID   string
	Depth  int64
	InPool bool
}

type NativeLive struct {
	Chain, Origin, Tip string
	Unspent            []Coin // exact remaining selection, including mempool exclusions
	Activity           []NativeActivity
}

// NativeDriver separates local observations, sign-only wallet access and
// explicit submission. No callback may retry, log secrets or sign and send.
type NativeDriver struct {
	Observe func(context.Context, []string) (NativeLive, error)
	Sign    func(context.Context, string) (string, error)
	Submit  func(context.Context, string) (string, error)
}

type NativeProgress struct {
	Confirmed int
	Waiting   bool
	Complete  bool
}

var ErrNativeDriver = errors.New("migration: Regtest wallet operation unavailable")
var ErrSubmissionUnknown = errors.New("migration: signed checkpoint saved; reconcile before taking further action")

func appendNative(c *NativeCheckpoint, r JournalRequest, key []byte, parent string) (*JournalStatus, error) {
	data, err := json.Marshal(c)
	if err != nil {
		return nil, ErrJournal
	}
	defer clear(data)
	r.Append = bytes.NewReader(data)
	return nativeJournal(r, key, nil, parent)
}

// Refresh only node-derived fields. Signatures, approved outputs and prior
// confirmation history always come from the authenticated record.
func refreshNative(c *NativeCheckpoint, live NativeLive) (bool, error) {
	if len(live.Tip) != 64 {
		return false, ErrBatchReview
	}
	tip, err := hex.DecodeString(live.Tip)
	if live.Chain != "regtest" || err != nil || [32]byte(tip) == [32]byte{} || !sameID(c.Inventory.Tip, live.Origin) {
		return false, ErrBatchReview
	}
	type point struct {
		id   string
		vout uint32
	}
	// A matching outpoint alone cannot establish the value and owner of
	// a still-unspent input. Check these even at a confirmation barrier.
	approved, err := nativeInputs(c.Inventory.Unspent)
	if err != nil {
		return false, ErrBatchReview
	}
	expected := make(map[point]Input, len(approved))
	for _, in := range approved {
		expected[point{in.TxID, in.Vout}] = in
	}
	set := make(map[point]bool)
	if len(live.Unspent) > 0 {
		rows, err := nativeInputs(live.Unspent)
		if err != nil {
			return false, ErrBatchReview
		}
		for _, in := range rows {
			p := point{in.TxID, in.Vout}
			if expected[p] != in {
				return false, ErrBatchReview
			}
			set[p] = true
		}
	}
	changed := false
	n := 0
	for i := range c.Observations {
		o := &c.Observations[i]
		if o.SignedHex != "" {
			if n >= len(live.Activity) {
				return false, ErrBatchReview
			}
			a := live.Activity[n]
			n++
			if !sameID(a.TxID, o.TxID) || a.Depth < 0 || a.InPool && a.Depth != 0 {
				return false, ErrBatchReview
			}
			// Do not use a journal record per newly mined block.
			depth := min(a.Depth, 1)
			was := *o.WasConfirmed || *o.Confirmations > 0 || depth > 0
			if *o.Confirmations != depth || *o.WasConfirmed != was || *o.InPool != a.InPool {
				changed = true
			}
			*o.Confirmations, *o.InPool, *o.WasConfirmed = depth, a.InPool, was
		}
		for _, input := range o.Inputs {
			p := point{strings.ToLower(input.TxID), *input.Vout}
			if *input.Available != set[p] {
				changed = true
			}
			*input.Available = set[p]
			delete(set, p)
		}
	}
	if n != len(live.Activity) || len(set) != 0 {
		return false, ErrBatchReview
	}
	return changed, nil
}

func observeNative(ctx context.Context, d NativeDriver, c *NativeCheckpoint) (NativeLive, error) {
	if err := ctx.Err(); err != nil {
		return NativeLive{}, err
	}
	var ids []string
	for _, o := range c.Observations {
		if o.SignedHex != "" {
			ids = append(ids, o.TxID)
		}
	}
	live, err := d.Observe(ctx, ids)
	if ctx.Err() != nil {
		return NativeLive{}, ctx.Err()
	}
	if err != nil {
		return NativeLive{}, ErrNativeDriver
	}
	return live, ctx.Err()
}

// ReconcileDIP360Regtest updates authenticated observations without
// requesting any signature or relay. It takes the same writer locks as
// execution. Zero progress with nil error means an unsigned plan is ready
// for separate review. Never treat an error as permission to resend.
func ReconcileDIP360Regtest(ctx context.Context, r JournalRequest, key []byte,
	observe func(context.Context, []string) (NativeLive, error)) (NativeProgress, error) {
	if ctx == nil || observe == nil {
		return NativeProgress{}, ErrNativeDriver
	}
	if err := ctx.Err(); err != nil {
		return NativeProgress{}, err
	}
	release, err := claimNative(r)
	if err != nil {
		return NativeProgress{}, err
	}
	defer release()
	pass, err := reconcileNative(ctx, r, key, NativeDriver{Observe: observe}, "")
	if err != nil {
		return NativeProgress{}, err
	}
	return pass.progress, nil
}

type nativePass struct {
	checkpoint *NativeCheckpoint
	status     *JournalStatus
	live       NativeLive
	progress   NativeProgress
}

// The caller owns both stores. Persist evidence of a lost confirmation
// before stopping, so a later restart cannot silently forget the reorg.
func reconcileNative(ctx context.Context, r JournalRequest, key []byte, d NativeDriver, parent string) (*nativePass, error) {
	c, status, err := ResumeDIP360Regtest(r, key)
	if err != nil {
		return nil, err
	}
	if parent != "" && !sameID(parent, status.Head) {
		return nil, ErrJournal
	}
	live, err := observeNative(ctx, d, c)
	if err != nil {
		return nil, err
	}
	changed, err := refreshNative(c, live)
	if err != nil {
		return nil, err
	}
	if changed {
		status, err = appendNative(c, r, key, status.Head)
		if err != nil {
			return nil, err
		}
	}
	progress, err := nativeProgress(status.Report)
	if err != nil {
		return nil, err
	}
	return &nativePass{c, status, live, progress}, nil
}

// SavedDIP360Progress returns only the last authenticated observations.
// It has no live node access. A stale result never authorizes a signature
// or relay. An unresolved signature or lost confirmation requires review.
func SavedDIP360Progress(r JournalRequest, key []byte) (NativeProgress, error) {
	_, status, err := ResumeDIP360Regtest(r, key)
	if err != nil {
		return NativeProgress{}, err
	}
	return nativeProgress(status.Report)
}

func nativeProgress(report *Report) (NativeProgress, error) {
	var progress NativeProgress
	for _, row := range report.Batches {
		if row.LostConfirmation {
			return NativeProgress{}, ErrBatchReview
		}
		switch row.State {
		case "confirmed":
			progress.Confirmed++
		case "mempool":
			progress.Waiting = true
		case "untracked_review":
		default:
			return NativeProgress{}, ErrBatchReview
		}
	}
	progress.Complete = report.AllConfirmed
	return progress, nil
}

// ExecuteDIP360Regtest drives a reviewed, anchored journal up to the next
// confirmation barrier. Invoke again on tip changes or restart. Only a newly
// recorded signature from this invocation can reach Submit. A signed but
// unseen transaction always requires independent reconciliation on resume.
func ExecuteDIP360Regtest(ctx context.Context, r JournalRequest, key []byte, d NativeDriver) (NativeProgress, error) {
	if ctx == nil {
		return NativeProgress{}, ErrNativeDriver
	}
	release, err := claimNative(r)
	if err != nil {
		return NativeProgress{}, err
	}
	defer release()
	return executeNative(ctx, r, key, d)
}

func executeNative(ctx context.Context, r JournalRequest, key []byte, d NativeDriver) (NativeProgress, error) {
	var progress NativeProgress
	if d.Observe == nil || d.Sign == nil || d.Submit == nil {
		return progress, ErrNativeDriver
	}
	for {
		if err := ctx.Err(); err != nil {
			return progress, err
		}
		pass, err := reconcileNative(ctx, r, key, d, "")
		if err != nil {
			return NativeProgress{}, err
		}
		progress = pass.progress
		if progress.Complete || progress.Waiting {
			return progress, nil
		}
		c, live, status := pass.checkpoint, pass.live, pass.status
		i, raw, err := NextDIP360Regtest(*c, r.PlanID, live.Origin, live.Unspent)
		if err != nil {
			return progress, err
		}
		if err := ctx.Err(); err != nil {
			return progress, err
		}
		signed, err := d.Sign(ctx, raw)
		if err != nil && signed == "" && ctx.Err() != nil {
			return progress, ctx.Err()
		}
		if err != nil || len(signed) > 4096 {
			return progress, ErrNativeDriver
		}
		wire, err := hex.DecodeString(signed)
		if err != nil {
			return progress, ErrNativeDriver
		}
		id := legacyDigest(wire)
		clear(wire)
		slices.Reverse(id[:])
		txid := hex.EncodeToString(id[:])
		c.Observations[i].SignedHex, c.Observations[i].TxID = signed, txid
		// The journal verifies every legacy signature and exact output before
		// publication. A stale writer cannot append against a different parent.
		saved, err := appendNative(c, r, key, status.Head)
		if err != nil {
			return progress, err
		}
		// Re-read both stores and refresh the entire unsigned suffix before
		// submitting. The temporary unsigned view is never persisted.
		checked, head, err := ResumeDIP360Regtest(r, key)
		if err != nil || !sameID(head.Head, saved.Head) {
			return progress, ErrSubmissionUnknown
		}

		latest, err := observeNative(ctx, d, checked)
		if err != nil || !sameID(live.Tip, latest.Tip) {
			return progress, ErrSubmissionUnknown
		}
		if changed, err := refreshNative(checked, latest); err != nil || changed {
			return progress, ErrSubmissionUnknown
		}
		checked.Observations[i].SignedHex, checked.Observations[i].TxID = "", ""
		next, again, err := NextDIP360Regtest(*checked, r.PlanID, latest.Origin, latest.Unspent)
		if err != nil || next != i || again != raw || ctx.Err() != nil {
			return progress, ErrSubmissionUnknown
		}
		sent, err := d.Submit(ctx, signed)
		if sent != "" && !sameID(sent, txid) {
			return progress, ErrSubmissionUnknown
		}
		if err != nil || sent == "" {
			// One observation, never another submission. Require the exact
			// durable parent and positive evidence for this signed group.
			if ctx.Err() != nil {
				return progress, ErrSubmissionUnknown
			}
			observed, e := reconcileNative(ctx, r, key, d, saved.Head)
			if e != nil {
				return progress, ErrSubmissionUnknown
			}
			row := observed.status.Report.Batches[i]
			if (row.State != "mempool" && row.State != "confirmed") || !sameID(observed.checkpoint.Observations[i].TxID, txid) {
				return progress, ErrSubmissionUnknown
			}
			// Do not start another signature during exception handling. If
			// already mined, advance the suffix on the next wake or poll.
			result := observed.progress
			result.Waiting = !result.Complete
			return result, nil
		}
	}
}
