package migration

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
)

// UpgradeRPC binds a trusted, local Regtest wallet session. Never retry
// signing or submission. The caller controls unlock, relock and transport.
type UpgradeRPC func(context.Context, string, any, ...any) error

type UpgradeWallets struct {
	Legacy, Active, Restored UpgradeRPC
}

// UpgradeReview covers every spendable, confirmed P2PKH input returned for
// one selected address. A successful transfer has no legacy change.
type UpgradeReview struct {
	Tip, Source, Destination, RecipientID string
	Account, Index                        uint32
	Inputs                                []Input
	Transfer, Fee                         int64
	PlanID                                string
}

type UpgradeReceipt struct{ PlanID, TxID string }

var ErrUpgradeProof = errors.New("migration: active or restored wallet proof rejected")
var ErrUpgradeUncertain = errors.New("migration: check the saved transaction ID before any further action")

func upgradeCall(ctx context.Context, rpc UpgradeRPC, method string, out any, args ...any) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if rpc == nil {
		return ErrNativeDriver
	}
	err := rpc(ctx, method, out, args...)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return ErrNativeDriver
	}
	return nil
}

func upgradeTip(ctx context.Context, rpc UpgradeRPC) (string, error) {
	var info struct{ Chain, BestBlockHash string }
	if err := upgradeCall(ctx, rpc, "getblockchaininfo", &info); err != nil {
		return "", err
	}
	if info.Chain != "regtest" || len(info.BestBlockHash) != 64 {
		return "", ErrInventory
	}
	hash, err := hex.DecodeString(info.BestBlockHash)
	if err != nil || [32]byte(hash) == [32]byte{} {
		return "", ErrInventory
	}
	return strings.ToLower(info.BestBlockHash), nil
}

// LegacySnapshot is a replacement view, including drops after spends and
// reorgs. It does not certify that a wallet has no immature or locked coins.
type LegacySnapshot struct {
	Tip    string
	Inputs []Input
}

func sameUpgradeInputs(a, b []Input) bool {
	return slices.EqualFunc(a, b, sameUpgradeInput)
}

func sameUpgradeInput(left, right Input) bool {
	return left.Vout == right.Vout && left.Value == right.Value && left.Address == right.Address && sameID(left.TxID, right.TxID)
}

func legacyView(ctx context.Context, rpc UpgradeRPC, source string) (LegacySnapshot, error) {
	var empty LegacySnapshot
	if len(source) > 64 || legacyScript(source) == nil {
		return empty, ErrInventory
	}
	tip, err := upgradeTip(ctx, rpc)
	if err != nil {
		return empty, err
	}
	var owner struct {
		IsMine       bool
		ScriptPubKey string
	}
	if err = upgradeCall(ctx, rpc, "validateaddress", &owner, source); err != nil {
		return empty, err
	}
	if !owner.IsMine || !strings.EqualFold(owner.ScriptPubKey, hex.EncodeToString(legacyScript(source))) {
		return empty, ErrInventory
	}
	var rows []Coin
	if err = upgradeCall(ctx, rpc, "listunspent", &rows, 1, 9999999, []string{source}); err != nil {
		return empty, err
	}
	if rows == nil {
		return empty, ErrInventory
	}
	live := LegacySnapshot{Tip: tip, Inputs: []Input{}}
	if len(rows) != 0 {
		live.Inputs, err = nativeInputs(rows)
		if err != nil {
			return empty, err
		}
		for _, in := range live.Inputs {
			if in.Address != source {
				return empty, ErrInventory
			}
		}
	}
	end, err := upgradeTip(ctx, rpc)
	if err != nil {
		return empty, err
	}
	if !sameID(end, tip) {
		return empty, ErrCheckpoint
	}
	return live, nil
}

// WatchLegacyDIP360Regtest emits the initial snapshot and each changed
// snapshot until cancellation or failure. Never signs or submits payments.
func WatchLegacyDIP360Regtest(ctx context.Context, legacy UpgradeRPC, source string, interval time.Duration, notify func(LegacySnapshot) error) error {
	if interval < time.Second {
		return ErrNativeDriver
	}
	return watchLegacy(ctx, legacy, source, interval, notify)
}

func watchLegacy(ctx context.Context, legacy UpgradeRPC, source string, interval time.Duration, notify func(LegacySnapshot) error) error {
	if notify == nil {
		return ErrNativeDriver
	}
	var previous LegacySnapshot
	for {
		live, err := legacyView(ctx, legacy, source)
		if err != nil {
			return err
		}
		if !sameID(live.Tip, previous.Tip) || !sameUpgradeInputs(live.Inputs, previous.Inputs) {
			previous = LegacySnapshot{live.Tip, slices.Clone(live.Inputs)}
			if err = notify(live); err != nil {
				return err
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}
	}
}

type upgradeDestination struct {
	Address string
	ID      string `json:"recipient_id"`
	Index   *uint32
}

// Reject clearly insufficient fees and an inaccessible or unrelated
// backup before consuming an index. The fresh proof still covers the
// exact address subsequently issued, including nonzero receive indices.
func (w UpgradeWallets) preflight(ctx context.Context, account uint32, view LegacySnapshot, fee int64) error {
	var net struct{ RelayFee json.RawMessage }
	if err := upgradeCall(ctx, w.Active, "getnetworkinfo", &net); err != nil {
		return err
	}
	rate, err := amount(net.RelayFee)
	// Version, counts, locktime and one v3 output plus at most 140
	// scriptSig bytes per input (including uncompressed public keys).
	size := int64(53 + 181*len(view.Inputs))
	if err != nil || rate > 1000000000 || fee < (rate*size+999)/1000 {
		return ErrInventory
	}
	var total int64
	for _, in := range view.Inputs {
		if in.Value > maxNativeValue-total {
			return ErrInventory
		}
		total += in.Value
	}
	if total-fee < 1000000 {
		return ErrInventory
	}
	var active, backup upgradeDestination
	if err = upgradeCall(ctx, w.Active, "getdip360hdrecipient", &active, account, 0, 0); err != nil {
		return err
	}
	if err = upgradeCall(ctx, w.Restored, "getdip360hdrecipient", &backup, account, 0, 0); err != nil {
		return err
	}
	if !sameID(active.ID, backup.ID) || active.Address != backup.Address {
		return ErrUpgradeProof
	}
	return nil
}

func (w UpgradeWallets) inventory(ctx context.Context, source string) (LegacySnapshot, error) {
	var empty LegacySnapshot
	tip, err := upgradeTip(ctx, w.Active)
	if err != nil {
		return empty, err
	}
	view, err := legacyView(ctx, w.Legacy, source)
	if err != nil {
		return empty, err
	}
	if !sameID(tip, view.Tip) || len(view.Inputs) == 0 || len(view.Inputs) > 8 {
		return empty, ErrInventory
	}
	if err := w.checkUpgradeCoins(ctx, view); err != nil {
		return empty, err
	}
	return view, nil
}

func (w UpgradeWallets) checkUpgradeCoins(ctx context.Context, view LegacySnapshot) error {
	for _, in := range view.Inputs {
		var coin struct {
			BestBlock     string
			Confirmations int64
			Coinbase      *bool
			Value         json.RawMessage
			ScriptPubKey  struct{ Hex string }
		}
		if err := upgradeCall(ctx, w.Active, "gettxout", &coin, in.TxID, in.Vout, true); err != nil {
			return err
		}
		script := legacyScript(in.Address)
		v, e := amount(coin.Value)
		if script == nil || e != nil || v != in.Value || coin.Confirmations < 1 || coin.Coinbase == nil || (*coin.Coinbase && coin.Confirmations < 60) || !sameID(view.Tip, coin.BestBlock) || !strings.EqualFold(coin.ScriptPubKey.Hex, hex.EncodeToString(script)) {
			return ErrCheckpoint
		}
	}
	return nil
}

func upgradePlan(view LegacySnapshot, dest upgradeDestination, account uint32, fee int64) (UpgradeReview, Batch, error) {
	var empty UpgradeReview
	if dest.Index == nil || *dest.Index >= 128 || fee <= 0 || fee > 100000000 || len(dest.Address) > 90 || len(view.Inputs) < 1 || len(view.Inputs) > 8 {
		return empty, Batch{}, ErrInventory
	}
	program, err := address.DecodeDIP360Regtest(dest.Address, 3)
	if err != nil {
		return empty, Batch{}, ErrInventory
	}
	script := append([]byte{0x53, 32}, program[:]...)
	pin := sha256.Sum256(append([]byte("dogecoin-pq:regtest:dip360-recipient:v1\x00"), script...))
	if !sameID(dest.ID, hex.EncodeToString(pin[:])) {
		return empty, Batch{}, ErrInventory
	}
	var total int64
	for _, in := range view.Inputs {
		if in.Value <= 0 || in.Value > maxNativeValue-total {
			return empty, Batch{}, ErrInventory
		}
		total += in.Value
	}
	if total-fee < 1000000 {
		return empty, Batch{}, ErrInventory
	}
	r := UpgradeReview{Tip: view.Tip, Source: view.Inputs[0].Address, Destination: strings.ToLower(dest.Address), RecipientID: strings.ToLower(dest.ID), Account: account, Index: *dest.Index, Inputs: view.Inputs, Transfer: total - fee, Fee: fee}
	raw, err := json.Marshal(r)
	if err != nil {
		return empty, Batch{}, ErrInventory
	}
	id := sha256.Sum256(append([]byte("dogecoin-pq:regtest:dip360-upgrade:v1\x00"), raw...))
	r.PlanID = hex.EncodeToString(id[:])
	b := Batch{Inputs: slices.Clone(r.Inputs), Fee: fee, Transfer: r.Transfer}
	b.Unsigned = encodeBatch(b, script, nil)
	return r, b, nil
}

type upgradeProof struct {
	Instance  string
	PublicKey string `json:"public_key"`
	Signature string
}

func (p upgradeProof) verify(program [32]byte, role byte, plan, nonce [32]byte) bool {
	if len(p.Instance) != 64 || len(p.PublicKey) != 2*mldsa44.PublicKeySize || len(p.Signature) != 2*mldsa44.SignatureSize {
		return false
	}
	instance, e1 := hex.DecodeString(p.Instance)
	pub, e2 := hex.DecodeString(p.PublicKey)
	sig, e3 := hex.DecodeString(p.Signature)
	if e1 != nil || e2 != nil || e3 != nil || [32]byte(instance) == [32]byte{} {
		return false
	}
	// External DIP-360 v3 ML-DSA-44 witness commitment, not local P2PQH.
	keyID := sha256.Sum256(append([]byte{1}, pub...))
	if subtle.ConstantTimeCompare(program[:], keyID[:]) != 1 {
		return false
	}
	h := sha256.New()
	h.Write([]byte("dogecoin-pq:regtest:dip360-upgrade-proof:v1\x00"))
	h.Write([]byte{role})
	h.Write(plan[:])
	h.Write(nonce[:])
	h.Write(instance)
	var pk mldsa44.PublicKey
	return pk.UnmarshalBinary(pub) == nil && mldsa44.Verify(&pk, h.Sum(nil), nil, sig)
}

func (w UpgradeWallets) prove(ctx context.Context, r UpgradeReview) error {
	program, err := address.DecodeDIP360Regtest(r.Destination, 3)
	id, e := hex.DecodeString(r.PlanID)
	if err != nil || e != nil || len(id) != 32 {
		return ErrUpgradeProof
	}
	var first string
	for i, rpc := range []UpgradeRPC{w.Active, w.Restored} {
		if _, err = upgradeTip(ctx, rpc); err != nil {
			return err
		}
		var p upgradeProof
		var nonce [32]byte
		rand.Read(nonce[:])
		role := byte(i + 1)
		if err = upgradeCall(ctx, rpc, "provedip360upgrade", &p, r.Account, r.Index, role, r.PlanID, hex.EncodeToString(nonce[:])); err != nil {
			return err
		}
		if !p.verify(program, role, [32]byte(id), nonce) || sameID(first, p.Instance) {
			return ErrUpgradeProof
		}
		first = p.Instance
	}
	// The backup can predate address issuance. Restore through the approved
	// receive index so a gap cannot hide the new output from discovery.
	var recovered struct {
		Count uint32 `json:"receive_count"`
	}
	if err = upgradeCall(ctx, w.Restored, "recoverdip360hd", &recovered, r.Account, r.Index+1, 0); err != nil {
		return err
	}
	if recovered.Count <= r.Index || recovered.Count > 128 {
		return ErrUpgradeProof
	}
	var restored upgradeDestination
	if err = upgradeCall(ctx, w.Restored, "getdip360hdrecipient", &restored, r.Account, 0, r.Index); err != nil {
		return err
	}
	if !strings.EqualFold(restored.Address, r.Destination) || !sameID(restored.ID, r.RecipientID) {
		return ErrUpgradeProof
	}
	return nil
}

// UpgradeDIP360Regtest issues a fresh receive path, requests one explicit
// confirmation, verifies both wallets and submits once. The host must
// durably reserve the source and save the receipt before permitting relay.
// A failed or cancelled preview may leave a receive index marked as used.
func (w UpgradeWallets) UpgradeDIP360Regtest(ctx context.Context, source string, account uint32, fee int64, confirm func(UpgradeReview) bool, save func(UpgradeReceipt) error) (UpgradeReceipt, error) {
	var empty UpgradeReceipt
	if confirm == nil || save == nil || fee <= 0 || fee > 100000000 {
		return empty, ErrInventory
	}
	if _, err := upgradeTip(ctx, w.Restored); err != nil {
		return empty, err
	}
	view, err := w.inventory(ctx, source)
	if err != nil {
		return empty, err
	}
	if err = w.preflight(ctx, account, view, fee); err != nil {
		return empty, err
	}
	var dest upgradeDestination
	if err = upgradeCall(ctx, w.Active, "getnewdip360hdrecipient", &dest, account); err != nil {
		return empty, err
	}
	r, b, err := upgradePlan(view, dest, account, fee)
	if err != nil {
		return empty, err
	}
	review := r
	review.Inputs = slices.Clone(r.Inputs)
	if !confirm(review) {
		return empty, ErrCheckpoint
	}
	if err = w.prove(ctx, r); err != nil {
		return empty, err
	}
	fresh := func() error {
		v, err := w.inventory(ctx, source)
		if err != nil {
			return err
		}
		if !sameID(v.Tip, r.Tip) || !sameUpgradeInputs(v.Inputs, b.Inputs) {
			return ErrCheckpoint
		}
		return nil
	}
	if err = fresh(); err != nil {
		return empty, err
	}
	receipt, wire, err := w.signUpgrade(ctx, r.PlanID, b)
	if err != nil {
		return empty, err
	}
	if err = fresh(); err != nil {
		return empty, err
	}
	if err = save(receipt); err != nil {
		return empty, ErrCheckpoint
	}
	var id string
	if err = upgradeCall(ctx, w.Active, "sendrawtransaction", &id, wire); err != nil || !sameID(id, receipt.TxID) {
		return receipt, ErrUpgradeUncertain
	}
	return receipt, nil
}

// UpgradeOnce uses one dedicated, stable 0700 directory for this source.
// Publication races are settled before relay. A receipt records an attempt,
// not confirmation. Reconcile it with Core before starting a different plan.
func (w UpgradeWallets) UpgradeOnce(ctx context.Context, dir, source string, account uint32, fee int64, confirm func(UpgradeReview) bool) (UpgradeReceipt, error) {
	root, err := privateRoot(dir)
	if err != nil {
		return UpgradeReceipt{}, ErrJournal
	}
	defer root.Close()
	const name = "upgrade-attempt.json"
	if _, err = root.Lstat(name); !os.IsNotExist(err) {
		return UpgradeReceipt{}, ErrCheckpoint
	}
	return w.UpgradeDIP360Regtest(ctx, source, account, fee, confirm, func(r UpgradeReceipt) error {
		data, err := json.Marshal(r)
		if err != nil {
			return err
		}
		return publishRecord(root, name, data)
	})
}

func (w UpgradeWallets) signUpgrade(ctx context.Context, planID string, b Batch) (UpgradeReceipt, string, error) {
	var signed struct {
		Complete bool
		Hex      string
	}
	if err := upgradeCall(ctx, w.Legacy, "signrawtransaction", &signed, b.Unsigned); err != nil {
		return UpgradeReceipt{}, "", err
	}
	if !signed.Complete || len(signed.Hex) > 4096 {
		return UpgradeReceipt{}, "", ErrCheckpoint
	}
	raw, err := hex.DecodeString(signed.Hex)
	if err != nil {
		return UpgradeReceipt{}, "", ErrCheckpoint
	}
	hash := legacyDigest(raw)
	slices.Reverse(hash[:])
	receipt := UpgradeReceipt{planID, hex.EncodeToString(hash[:])}
	if !matchesSignedBatch(b, signed.Hex, receipt.TxID) {
		return UpgradeReceipt{}, "", ErrCheckpoint
	}
	return receipt, signed.Hex, nil
}
