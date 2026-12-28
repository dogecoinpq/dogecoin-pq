package migration

import (
	"errors"
	"io"
)

var ErrBatchReview = errors.New("migration: reconcile remaining batches and verify current wallet inventory")

// BatchRequest combines trusted observations from the latest checked
// checkpoint with a fresh Core listunspent selection for remaining inputs.
type BatchRequest struct {
	Checkpoint Checkpoint `json:"checkpoint"`
	Unspent    []Coin     `json:"unspent"`
}

// ReviewBatchRegtest returns one unsigned preview. It never authorizes a
// spend. Never infer absence of a prior signature from a missing record.
func ReviewBatchRegtest(r io.Reader, expected string, index int) (*Batch, error) {
	var req BatchRequest
	if len(expected) != 64 || index < 0 || readDocument(r, 20<<20, 6, &req) != nil {
		return nil, ErrBatchReview
	}
	c := &req.Checkpoint
	report, err := checkSnapshot(c, expected)
	if err != nil || index >= len(report.Batches) {
		return nil, ErrBatchReview
	}
	for i, b := range report.Batches {
		if (i < index && b.State != "confirmed") || (i >= index && b.State != "untracked_review") {
			return nil, ErrBatchReview
		}
	}
	// No automatic regrouping, reordering or change of target after a restart.
	// Reconstruct the complete original plan with the refreshed suffix so its
	// digest still covers each input amount, not just transaction output sums.
	original, err := PlanRegtest(c.Inventory, c.BatchSize, c.Fee)
	if err != nil {
		return nil, ErrBatchReview
	}
	refreshed, err := PlanRegtest(Inventory{Chain: c.Inventory.Chain, Unspent: req.Unspent, Targets: c.Inventory.Targets[index:]}, c.BatchSize, c.Fee)
	if err != nil || len(refreshed.Skipped) != 0 || len(refreshed.Batches) != len(original.Batches)-index {
		return nil, ErrBatchReview
	}
	copy(original.Batches[index:], refreshed.Batches)
	id, err := batchDigest(original.Batches)
	if err != nil || !sameID(id, expected) {
		return nil, ErrBatchReview
	}
	return &original.Batches[index], nil
}
