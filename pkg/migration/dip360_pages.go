package migration

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
)

const (
	// WalletPageSize bounds each submission and graphical review page.
	WalletPageSize   = 8
	maxWalletBatches = 128
)

type WalletProgress struct {
	Stage       string
	Done, Total int
}

type walletRun struct {
	limit  int
	notify func(WalletProgress)
}

func (r walletRun) emit(stage string, done, total int) {
	if r.notify != nil {
		r.notify(WalletProgress{stage, done, total})
	}
}

// WalletStatus is an observation of unspent outputs at one active tip.
// Unresolved includes transactions whose outputs have since been spent.
type WalletStatus struct {
	PlanID, Tip string
	Rows        []WalletObservation
}
type WalletObservation struct {
	TxID, State   string
	Confirmations int64
}

type sweepOutput struct {
	BestBlock     string
	Confirmations *int64
	Coinbase      *bool
	Value         json.RawMessage
	ScriptPubKey  struct{ Hex string }
}

func observeSweep(ctx context.Context, active UpgradeRPC, tip, id string, b UpgradeReview) (WalletObservation, error) {
	var empty WalletObservation
	var coin *sweepOutput
	if err := upgradeCall(ctx, active, "gettxout", &coin, id, 0, true); err != nil {
		return empty, err
	}
	row := WalletObservation{TxID: id, State: "unresolved"}
	if coin == nil {
		// Missing is ambiguous. Report availability only if every original
		// input still matches, without inferring that a retry would be safe.
		if err := (UpgradeWallets{Active: active}).checkUpgradeCoins(ctx, LegacySnapshot{tip, b.Inputs}); err == nil {
			row.State = "inputs-visible"
		} else if err != ErrCheckpoint {
			return empty, err
		}
		return row, nil
	}
	program, err := address.DecodeDIP360Regtest(b.Destination, 3)
	v, e := amount(coin.Value)
	if err != nil || e != nil || v != b.Transfer || coin.Coinbase == nil || *coin.Coinbase || coin.Confirmations == nil || *coin.Confirmations < 0 || !sameID(tip, coin.BestBlock) || !strings.EqualFold(coin.ScriptPubKey.Hex, "5320"+hex.EncodeToString(program[:])) {
		return empty, ErrCheckpoint
	}
	row.Confirmations = *coin.Confirmations
	row.State = "mempool"
	if row.Confirmations > 0 {
		row.State = "confirmed"
	}
	return row, nil
}

// ReconcileWalletRegtest needs only the active node and the authenticated
// attempt. It never signs, resubmits or treats a missing output as success.
func ReconcileWalletRegtest(ctx context.Context, active UpgradeRPC, dir string, key [32]byte, plan string, notify func(WalletProgress)) (WalletStatus, error) {
	var empty WalletStatus
	root, err := privateRoot(dir)
	if err != nil {
		return empty, err
	}
	defer root.Close()
	saved, err := loadWallet(root, key, plan)
	if err != nil {
		return empty, err
	}
	tip, err := upgradeTip(ctx, active)
	if err != nil {
		return empty, err
	}
	report := WalletStatus{Tip: tip, PlanID: saved.Plan.PlanID}
	for i, id := range saved.Attempt.TxIDs {
		row, err := observeSweep(ctx, active, tip, id, saved.Plan.Batches[i])
		if err != nil {
			return empty, err
		}
		report.Rows = append(report.Rows, row)
		if notify != nil {
			notify(WalletProgress{"checking", i + 1, len(saved.Attempt.TxIDs)})
		}
	}
	end, err := upgradeTip(ctx, active)
	if err != nil {
		return empty, err
	}
	if !sameID(tip, end) {
		return empty, ErrCheckpoint
	}
	return report, nil
}
