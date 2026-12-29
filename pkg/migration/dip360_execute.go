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
	set := make(map[point]bool)
	if len(live.Unspent) > 0 {
		rows, err := nativeInputs(live.Unspent)
		if err != nil {
			return false, ErrBatchReview
		}
		for _, in := range rows {
			set[point{in.TxID, in.Vout}] = true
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

// ExecuteDIP360Regtest drives a reviewed, anchored journal up to the next
// confirmation barrier. Invoke again on tip changes or restart. Only a newly
// recorded signature from this invocation can reach Submit. A signed but
// unseen transaction always requires independent reconciliation on resume.
func ExecuteDIP360Regtest(ctx context.Context, r JournalRequest, key []byte, d NativeDriver) (NativeProgress, error) {
	release, err := claimNative(r.PlanID)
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
		c, status, err := ResumeDIP360Regtest(r, key)
		if err != nil {
			return progress, err
		}
		live, err := observeNative(ctx, d, c)
		if err != nil {
			return progress, err
		}
		changed, err := refreshNative(c, live)
		if err != nil {
			return progress, err
		}
		if changed {
			status, err = appendNative(c, r, key, status.Head)
			if err != nil {
				return progress, err
			}
		}
		progress = NativeProgress{}
		for _, row := range status.Report.Batches {
			if row.LostConfirmation {
				return progress, ErrBatchReview
			}
			switch row.State {
			case "confirmed":
				progress.Confirmed++
			case "mempool":
				progress.Waiting = true
			case "untracked_review":
			default:
				return progress, ErrBatchReview
			}
		}
		if status.Report.AllConfirmed {
			progress.Complete = true
			return progress, nil
		}
		if progress.Waiting {
			return progress, nil
		}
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
		if err != nil || !sameID(sent, txid) {
			return progress, ErrSubmissionUnknown
		}
	}
}
