package migration

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"strings"
)

// MaxWalletFeeKoinu is the aggregate ceiling for one Regtest wallet plan.
const MaxWalletFeeKoinu int64 = 32 * 100_000_000

// WalletReview binds one approval to all batches, including the fee ceiling.
// All money is in koinu. Rate is per 1,000 bytes.
type WalletReview struct {
	Tip                         string
	Rate, MaxFee, Fee, Transfer int64
	Fallback                    bool
	Batches                     []UpgradeReview
	PlanID                      string
}

// WalletAttempt lists ALL signed IDs, including any not yet submitted.
type WalletAttempt struct {
	PlanID string
	TxIDs  []string
}

func (r WalletReview) digest() string {
	r.PlanID = ""
	data, _ := json.Marshal(r)
	h := sha256.Sum256(append([]byte("dogecoin-pq:regtest:dip360-wallet:v1\x00"), data...))
	return hex.EncodeToString(h[:])
}

func walletRate(ctx context.Context, rpc UpgradeRPC) (int64, bool, error) {
	var net struct{ RelayFee json.RawMessage }
	var pool struct{ MempoolMinFee json.RawMessage }
	var smart struct{ FeeRate json.RawMessage }
	if err := upgradeCall(ctx, rpc, "getnetworkinfo", &net); err != nil {
		return 0, false, err
	}
	if err := upgradeCall(ctx, rpc, "getmempoolinfo", &pool); err != nil {
		return 0, false, err
	}
	if err := upgradeCall(ctx, rpc, "estimatesmartfee", &smart, 6); err != nil {
		return 0, false, err
	}
	relay, e1 := amount(net.RelayFee)
	// Core 1.14 can report a zero rolling minimum and -1 for insufficient history.
	var floor, estimate int64
	var e2, e3 error
	switch string(pool.MempoolMinFee) {
	case "0", "0.0", "0.00000000":
	default:
		floor, e2 = amount(pool.MempoolMinFee)
	}
	fallback := string(smart.FeeRate) == "-1" || string(smart.FeeRate) == "-1.0" || string(smart.FeeRate) == "-1.00000000"
	if !fallback {
		estimate, e3 = amount(smart.FeeRate)
	}
	rate := max(relay, floor, estimate)
	if e1 != nil || e2 != nil || e3 != nil || rate > 1_000_000_000 {
		return 0, false, ErrInventory
	}
	return rate, fallback, nil
}

// No address filter for a sweep. Monitoring deliberately stays scoped to
// the approved sources, even after their last output disappears.
func walletView(ctx context.Context, rpc UpgradeRPC, sources []string) (LegacySnapshot, error) {
	var empty LegacySnapshot
	tip, err := upgradeTip(ctx, rpc)
	if err != nil {
		return empty, err
	}
	args := []any{1, 9999999}
	if len(sources) > 0 {
		args = append(args, sources)
	}
	var rows []Coin
	if err = upgradeCall(ctx, rpc, "listunspent", &rows, args...); err != nil {
		return empty, err
	}
	if rows == nil {
		return empty, ErrInventory
	}
	out := LegacySnapshot{Tip: tip, Inputs: []Input{}}
	if len(rows) > 0 {
		out.Inputs, err = nativeInputs(rows)
		if err != nil {
			return empty, err
		}
		slices.SortStableFunc(out.Inputs, func(a, b Input) int { return strings.Compare(a.Address, b.Address) })
	}
	owners := slices.Clone(sources)
	for _, in := range out.Inputs {
		if len(sources) > 0 && !slices.Contains(sources, in.Address) {
			return empty, ErrCheckpoint
		}
		if len(sources) == 0 && (len(owners) == 0 || owners[len(owners)-1] != in.Address) {
			owners = append(owners, in.Address)
		}
	}
	if len(owners) > 32 {
		return empty, ErrInventory
	}
	for _, source := range owners {
		var owner struct {
			IsMine       bool
			ScriptPubKey string
		}
		if err = upgradeCall(ctx, rpc, "validateaddress", &owner, source); err != nil {
			return empty, err
		}
		script := legacyScript(source)
		if !owner.IsMine || script == nil || !strings.EqualFold(owner.ScriptPubKey, hex.EncodeToString(script)) {
			return empty, ErrInventory
		}
	}
	end, err := upgradeTip(ctx, rpc)
	if err != nil {
		return empty, err
	}
	if !sameID(tip, end) {
		return empty, ErrCheckpoint
	}
	return out, nil
}

func (w UpgradeWallets) walletInventory(ctx context.Context) (LegacySnapshot, error) {
	view, err := walletView(ctx, w.Legacy, nil)
	if err != nil {
		return LegacySnapshot{}, err
	}
	tip, err := upgradeTip(ctx, w.Active)
	if err != nil {
		return LegacySnapshot{}, err
	}
	if len(view.Inputs) == 0 || !sameID(tip, view.Tip) {
		return LegacySnapshot{}, ErrCheckpoint
	}
	if err = w.checkUpgradeCoins(ctx, view); err != nil {
		return LegacySnapshot{}, err
	}
	return view, nil
}

// Partition by source first. Never fund one address's fees with another.
func walletGroups(view LegacySnapshot, rate, feeLimit int64) ([]Batch, error) {
	if rate <= 0 || rate > 1_000_000_000 || feeLimit <= 0 || feeLimit > MaxWalletFeeKoinu || len(view.Inputs) == 0 {
		return nil, ErrInventory
	}
	var groups []Batch
	var total int64
	for rest := view.Inputs; len(rest) > 0; {
		n := 1
		for n < len(rest) && n < 8 && rest[n].Address == rest[0].Address {
			n++
		}
		fee := (rate*int64(53+181*n) + 999) / 1000
		if len(groups) >= 32 || fee > feeLimit || fee > 100_000_000 {
			return nil, ErrInventory
		}
		feeLimit -= fee
		var value int64
		for _, in := range rest[:n] {
			if in.Value <= 0 || in.Value > maxNativeValue-total {
				return nil, ErrInventory
			}
			total += in.Value
			value += in.Value
		}
		if value-fee < 1_000_000 {
			return nil, ErrInventory
		}
		groups = append(groups, Batch{Inputs: rest[:n:n], Fee: fee, Transfer: value - fee})
		rest = rest[n:]
	}
	return groups, nil
}

func (w UpgradeWallets) prepareWallet(ctx context.Context, view LegacySnapshot, account uint32, feeLimit int64) (WalletReview, []Batch, error) {
	var empty WalletReview
	rate, fallback, err := walletRate(ctx, w.Active)
	if err != nil {
		return empty, nil, err
	}
	groups, err := walletGroups(view, rate, feeLimit)
	if err != nil {
		return empty, nil, err
	}
	first := LegacySnapshot{view.Tip, groups[0].Inputs}
	if err = w.preflight(ctx, account, first, groups[0].Fee); err != nil {
		return empty, nil, err
	}
	plan := WalletReview{Tip: view.Tip, Rate: rate, MaxFee: feeLimit, Fallback: fallback}
	for i, g := range groups {
		var dest upgradeDestination
		if err = upgradeCall(ctx, w.Active, "getnewdip360hdrecipient", &dest, account); err != nil {
			return empty, nil, err
		}
		r, b, err := upgradePlan(LegacySnapshot{view.Tip, g.Inputs}, dest, account, g.Fee)
		if err != nil {
			return empty, nil, err
		}
		for _, prior := range plan.Batches {
			if prior.Index >= r.Index || sameID(prior.RecipientID, r.RecipientID) {
				return empty, nil, ErrInventory
			}
		}
		groups[i] = b
		plan.Batches = append(plan.Batches, r)
		plan.Fee += b.Fee
		plan.Transfer += b.Transfer
	}
	plan.PlanID = plan.digest()
	return plan, groups, nil
}

// UpgradeWalletOnce requires a dedicated directory and independent random
// storage key. No legacy signing until every destination passes both proofs.
// Nothing is relayed until all signed bytes and the durable manifest agree.
func (w UpgradeWallets) UpgradeWalletOnce(ctx context.Context, dir string, key [32]byte, account uint32, feeLimit int64, confirm func(WalletReview) bool) (WalletAttempt, error) {
	var empty WalletAttempt
	if confirm == nil || key == [32]byte{} || feeLimit <= 0 || feeLimit > MaxWalletFeeKoinu {
		return empty, ErrInventory
	}
	root, err := privateRoot(dir)
	if err != nil {
		return empty, err
	}
	defer root.Close()
	lock, err := lockUpgradeRoot(root)
	if err != nil {
		return empty, err
	}
	defer lock.Close()
	for _, name := range []string{walletFile, watchFile, "upgrade-attempt.json"} {
		if _, err = root.Lstat(name); !os.IsNotExist(err) {
			return empty, ErrCheckpoint
		}
	}
	if _, err = upgradeTip(ctx, w.Restored); err != nil {
		return empty, err
	}
	view, err := w.walletInventory(ctx)
	if err != nil {
		return empty, err
	}
	plan, groups, err := w.prepareWallet(ctx, view, account, feeLimit)
	if err != nil {
		return empty, err
	}
	review := plan
	review.Batches = slices.Clone(plan.Batches)
	for i := range review.Batches {
		review.Batches[i].Inputs = slices.Clone(plan.Batches[i].Inputs)
	}
	if !confirm(review) {
		return empty, ErrCheckpoint
	}
	for _, r := range plan.Batches {
		r.PlanID = plan.PlanID
		if err = w.prove(ctx, r); err != nil {
			return empty, err
		}
	}
	fresh := func() error {
		live, err := w.walletInventory(ctx)
		if err != nil {
			return err
		}
		if !sameID(live.Tip, view.Tip) || !sameUpgradeInputs(live.Inputs, view.Inputs) {
			return ErrCheckpoint
		}
		rate, _, err := walletRate(ctx, w.Active)
		if err != nil || rate > plan.Rate {
			return ErrCheckpoint
		}
		return nil
	}
	if err = fresh(); err != nil {
		return empty, err
	}
	attempt := WalletAttempt{PlanID: plan.PlanID}
	var wires []string
	for _, b := range groups {
		receipt, wire, err := w.signUpgrade(ctx, plan.PlanID, b)
		if err != nil {
			return empty, err
		}
		wires = append(wires, wire)
		attempt.TxIDs = append(attempt.TxIDs, receipt.TxID)
	}
	if err = fresh(); err != nil {
		return empty, err
	}
	if err = saveWallet(root, key, plan, attempt); err != nil {
		return empty, err
	}
	for i, wire := range wires {
		// Earlier submissions may already have removed inputs from listunspent.
		// Only the untouched batch must still be spendable at the approved tip.
		r := plan.Batches[i]
		live, err := legacyView(ctx, w.Legacy, r.Source)
		if err != nil || !sameID(live.Tip, view.Tip) {
			return attempt, ErrUpgradeUncertain
		}
		for _, in := range r.Inputs {
			if !slices.ContainsFunc(live.Inputs, func(v Input) bool { return sameUpgradeInput(v, in) }) {
				return attempt, ErrUpgradeUncertain
			}
		}
		tip, err := upgradeTip(ctx, w.Active)
		if err != nil || !sameID(tip, view.Tip) || w.checkUpgradeCoins(ctx, LegacySnapshot{tip, r.Inputs}) != nil {
			return attempt, ErrUpgradeUncertain
		}
		rate, _, err := walletRate(ctx, w.Active)
		if err != nil || rate > plan.Rate {
			return attempt, ErrUpgradeUncertain
		}
		var id string
		if upgradeCall(ctx, w.Active, "sendrawtransaction", &id, wire) != nil || !sameID(id, attempt.TxIDs[i]) {
			return attempt, ErrUpgradeUncertain
		}
	}
	return attempt, nil
}
