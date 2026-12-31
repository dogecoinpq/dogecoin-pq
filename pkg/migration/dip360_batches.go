package migration

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"reflect"
	"slices"
	"strings"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
)

const maxNativeValue = 10_000_000_000 * 100_000_000

type NativeTarget struct {
	Destination, RecipientID, Change string
	Keep                             int64
}

// NativeInventory contains only explicitly selected outputs and one fresh
// recipient and legacy change address per group. Never silently skip a row.
type NativeInventory struct {
	Chain, Tip string
	Version    byte
	BatchSize  int
	Fee        int64
	Unspent    []Coin
	Targets    []NativeTarget
}

type NativeGroup struct {
	Inputs []Input
	NativeTarget
	Transfer, Fee int64
}

type NativePlan struct {
	Tip     string
	Version byte
	Groups  []NativeGroup
	PlanID  string
}

func nativeInput(c Coin) (Input, error) {
	if len(c.TxID) != 64 || len(c.Script) != 50 || len(c.Address) > 64 || c.Vout == nil || *c.Vout == math.MaxUint32 ||
		!c.Spendable || !c.Solvable || c.Confirmations < 1 || (c.Safe != nil && !*c.Safe) || c.RedeemScript != "" || len(c.Amount) > 20 {
		return Input{}, ErrInventory
	}
	id, err := hex.DecodeString(c.TxID)
	if err != nil || [32]byte(id) == [32]byte{} {
		return Input{}, ErrInventory
	}
	script, err := hex.DecodeString(c.Script)
	if err != nil || !bytes.Equal(script, legacyScript(c.Address)) {
		return Input{}, ErrInventory
	}
	value, err := amount(c.Amount)
	if err != nil || value > maxNativeValue {
		return Input{}, ErrInventory
	}
	return Input{hex.EncodeToString(id), *c.Vout, c.Address, value}, nil
}

func nativeOutput(v byte, t NativeTarget, total, fee int64) ([]byte, error) {
	const dust = 1_000_000
	if len(t.Change) > 64 || legacyScript(t.Change) == nil || fee <= 0 || fee > 100_000_000 ||
		t.Keep < dust || t.Keep > total-fee-dust {
		return nil, ErrInventory
	}
	p, err := address.DecodeDIP360Regtest(t.Destination, v)
	if err != nil {
		return nil, ErrInventory
	}
	script := append([]byte{0x50 + v, 32}, p[:]...)
	pin := sha256.Sum256(append([]byte("dogecoin-pq:regtest:dip360-recipient:v1\x00"), script...))
	if !sameID(hex.EncodeToString(pin[:]), t.RecipientID) {
		return nil, ErrInventory
	}
	return script, nil
}

func nativeInputs(rows []Coin) ([]Input, error) {
	return boundedNativeInputs(rows, 256)
}

func boundedNativeInputs(rows []Coin, limit int) ([]Input, error) {
	if len(rows) == 0 || len(rows) > limit {
		return nil, ErrInventory
	}
	list := make([]Input, len(rows))
	for i, c := range rows {
		in, err := nativeInput(c)
		if err != nil {
			return nil, err
		}
		list[i] = in
	}
	slices.SortFunc(list, func(a, b Input) int {
		if a.TxID != b.TxID {
			return strings.Compare(a.TxID, b.TxID)
		}
		return cmp.Compare(a.Vout, b.Vout)
	})
	for i := 1; i < len(list); i++ {
		if list[i-1].Vout == list[i].Vout && sameID(list[i-1].TxID, list[i].TxID) {
			return nil, ErrInventory
		}
	}
	return list, nil
}

// PlanDIP360Regtest groups the original inventory deterministically. Review
// the entire plan once, then recheck the live suffix before every signature.
func PlanDIP360Regtest(inv NativeInventory) (*NativePlan, error) {
	plan, _, err := nativeGroups(inv)
	return plan, err
}

func nativeGroups(inv NativeInventory) (*NativePlan, []Batch, error) {
	n := inv.BatchSize
	if inv.Chain != "regtest" || len(inv.Tip) != 64 || n < 1 || n > 8 || len(inv.Targets) > 32 ||
		len(inv.Targets) != (len(inv.Unspent)+n-1)/n {
		return nil, nil, ErrInventory
	}
	tip, err := hex.DecodeString(inv.Tip)
	if err != nil || [32]byte(tip) == [32]byte{} {
		return nil, nil, ErrInventory
	}
	coins, err := nativeInputs(inv.Unspent)
	if err != nil {
		return nil, nil, err
	}
	used := map[string]bool{}
	for _, in := range coins {
		used[in.Address] = true
	}
	p := &NativePlan{Tip: hex.EncodeToString(tip), Version: inv.Version}
	var batches []Batch
	for _, t := range inv.Targets {
		k := min(n, len(coins))
		inputs := coins[:k:k]
		coins = coins[k:]
		var total int64
		for _, in := range inputs {
			if in.Value > maxNativeValue-total {
				return nil, nil, ErrInventory
			}
			total += in.Value
		}
		script, err := nativeOutput(inv.Version, t, total, inv.Fee)
		if err != nil {
			return nil, nil, err
		}
		t.Destination = strings.ToLower(t.Destination)
		t.RecipientID = strings.ToLower(t.RecipientID)
		if used[t.Change] || used[t.Destination] {
			return nil, nil, ErrInventory
		}
		used[t.Change], used[t.Destination] = true, true
		b := Batch{Inputs: inputs, Target: Target{Change: t.Change, Keep: t.Keep}, Fee: inv.Fee, Transfer: total - t.Keep - inv.Fee}
		b.Unsigned = encodeBatch(b, script, legacyScript(t.Change))
		batches = append(batches, b)
		p.Groups = append(p.Groups, NativeGroup{inputs, t, b.Transfer, b.Fee})
	}
	data, err := json.Marshal(p)
	if err != nil {
		return nil, nil, err
	}
	digest := sha256.Sum256(append([]byte("dogecoin-pq:regtest:dip360-batches:v1\x00"), data...))
	p.PlanID = hex.EncodeToString(digest[:])
	return p, batches, nil
}

type NativeCheckpoint struct {
	Inventory    NativeInventory
	Observations []Observation
}

func (c *NativeCheckpoint) check(approved string) ([]Batch, *Report, error) {
	p, b, err := nativeGroups(c.Inventory)
	if err != nil || !sameID(p.PlanID, approved) {
		return nil, nil, ErrCheckpoint
	}
	report, err := checkObservations(b, c.Observations)
	if err != nil {
		return nil, nil, err
	}
	return b, report, nil
}

// StartDIP360Regtest builds the initial unsigned observations. Only use the
// original confirmed inventory after a fresh availability check.
func StartDIP360Regtest(inv NativeInventory, approved string) (*NativeCheckpoint, error) {
	p, err := PlanDIP360Regtest(inv)
	if err != nil || !sameID(p.PlanID, approved) {
		return nil, ErrCheckpoint
	}
	inv.Targets = slices.Clone(inv.Targets)
	inv.Unspent = slices.Clone(inv.Unspent)
	for i, row := range inv.Unspent {
		vout := *row.Vout
		inv.Unspent[i].Vout = &vout
		inv.Unspent[i].Amount = bytes.Clone(row.Amount)
		if row.Safe != nil {
			safe := *row.Safe
			inv.Unspent[i].Safe = &safe
		}
	}
	c := &NativeCheckpoint{Inventory: inv}
	for _, g := range p.Groups {
		o := Observation{InPool: new(bool), WasConfirmed: new(bool), Confirmations: new(int64)}
		for _, in := range g.Inputs {
			ok := true
			o.Inputs = append(o.Inputs, InputCheck{in.TxID, &in.Vout, &ok})
		}
		c.Observations = append(c.Observations, o)
	}
	return c, nil
}

// NextDIP360Regtest requires current trusted observations for all batches
// including the active block hash at the original inventory height,
// and an exact, fresh list of the remaining inputs. It never rebroadcasts.
func NextDIP360Regtest(c NativeCheckpoint, approved, activeOrigin string, fresh []Coin) (int, string, error) {
	if !sameID(activeOrigin, c.Inventory.Tip) {
		return -1, "", ErrBatchReview
	}
	batches, report, err := c.check(approved)
	if err != nil {
		return -1, "", err
	}
	i := 0
	for i < len(batches) && report.Batches[i].State == "confirmed" {
		i++
	}
	if i == len(batches) {
		return -1, "", ErrBatchReview
	}
	var expected []Input
	for j := i; j < len(batches); j++ {
		if report.Batches[j].State != "untracked_review" {
			return -1, "", ErrBatchReview
		}
		expected = append(expected, batches[j].Inputs...)
	}
	actual, err := nativeInputs(fresh)
	if err != nil || !slices.Equal(expected, actual) {
		return -1, "", ErrBatchReview
	}
	return i, batches[i].Unsigned, nil
}

// JournalDIP360Regtest requires an independent receipt directory. Begin
// with an unsigned snapshot. A new signature may extend only the confirmed
// prefix of both the previous and the current authenticated observations.
func JournalDIP360Regtest(req JournalRequest, key []byte) (*JournalStatus, error) {
	// Unlike the generic journal, native checkpoints always require
	// receipts. A pinned read can enroll missing receipts as well.
	if req.Anchor == "" || req.Head == "inspect" || req.Restore != "" {
		return nil, ErrAnchor
	}
	if req.Append != nil || len(req.Head) == 64 {
		release, err := claimNative(req)
		if err != nil {
			return nil, err
		}
		defer release()
	}
	return nativeJournal(req, key, nil, "")
}

// ResumeDIP360Regtest returns sensitive bytes in memory only after replaying
// the authenticated chain and checking the independent receipt store.
func ResumeDIP360Regtest(req JournalRequest, key []byte) (*NativeCheckpoint, *JournalStatus, error) {
	if req.Append != nil || req.Restore != "" || req.Head != "anchored" {
		return nil, nil, ErrJournal
	}
	var latest *NativeCheckpoint
	status, err := nativeJournal(req, key, &latest, "")
	if err != nil || latest == nil {
		return nil, nil, ErrJournal
	}
	return latest, status, nil
}

const nativeJournalDomain = "dogecoin-pq:journal:dip360-regtest:v1\x00"

func nativeJournal(req JournalRequest, key []byte, latest **NativeCheckpoint, parent string) (*JournalStatus, error) {
	if req.Anchor == "" || req.Restore != "" {
		return nil, ErrAnchor
	}
	return journal(req, key, parent, nativeJournalDomain, nativeValidator(req.PlanID, latest))
}

// Each journal or archive replay owns a fresh transition validator.
func nativeValidator(planID string, latest **NativeCheckpoint) func([]byte) (*Report, error) {
	var prev *NativeCheckpoint
	var prior *Report
	return func(raw []byte) (*Report, error) {
		var c NativeCheckpoint
		if readDocument(bytes.NewReader(raw), maxSnapshot, 6, &c) != nil {
			return nil, ErrJournal
		}
		_, report, err := c.check(planID)
		if err != nil || prev != nil && !reflect.DeepEqual(prev.Inventory, c.Inventory) {
			return nil, ErrJournal
		}
		ready := true
		for i, o := range c.Observations {
			if prev == nil {
				if o.SignedHex != "" {
					return nil, ErrJournal
				}
				continue
			}
			old := prev.Observations[i]
			if old.SignedHex != "" {
				if !sameID(old.TxID, o.TxID) || !strings.EqualFold(old.SignedHex, o.SignedHex) {
					return nil, ErrJournal
				}
			} else if o.SignedHex != "" && (!ready || prior.Batches[i].State != "untracked_review") {
				return nil, ErrJournal
			}
			if (*old.WasConfirmed || *old.Confirmations > 0) && !*o.WasConfirmed {
				return nil, ErrJournal
			}
			ready = ready && prior.Batches[i].State == "confirmed" && report.Batches[i].State == "confirmed"
		}
		prev, prior = &c, report
		if latest != nil {
			*latest = &c
		}
		return report, nil
	}
}
