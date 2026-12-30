package migration

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
)

// NativeMigration describes one explicitly selected P2PKH coin. Obtain the
// tip and unspent row from a trusted Regtest node and check wallet ownership
// of the fresh legacy change address before review and again before signing.
type NativeMigration struct {
	Chain, Tip               string
	Source                   Coin
	Version                  byte
	Destination, RecipientID string
	Change                   string
	Keep, Fee                int64
}

// NativeReview links addresses and amounts. Keep it private.
type NativeReview struct {
	Tip                              string
	Input                            Input
	Destination, RecipientID, Change string
	Transfer, Keep, Fee              int64
	PlanID                           string
}

// PreviewDIP360Regtest always leaves a legacy output. It does not interpret
// dual scripts or assume that an address authenticates its recipient.
func PreviewDIP360Regtest(r NativeMigration) (NativeReview, error) {
	input, err := nativeInput(r.Source)
	if err != nil || r.Chain != "regtest" || len(r.Tip) != 64 || input.Address == r.Change {
		return NativeReview{}, ErrInventory
	}
	tip, err := hex.DecodeString(r.Tip)
	if err != nil || [32]byte(tip) == [32]byte{} {
		return NativeReview{}, ErrInventory
	}
	t := NativeTarget{r.Destination, r.RecipientID, r.Change, r.Keep}
	if _, err := nativeOutput(r.Version, t, input.Value, r.Fee); err != nil {
		return NativeReview{}, err
	}
	review := NativeReview{Tip: hex.EncodeToString(tip), Input: input, Destination: strings.ToLower(r.Destination),
		RecipientID: strings.ToLower(r.RecipientID), Change: r.Change, Transfer: input.Value - r.Fee - r.Keep, Keep: r.Keep, Fee: r.Fee}
	raw, err := json.Marshal(review)
	if err != nil {
		return NativeReview{}, err
	}
	digest := sha256.Sum256(append([]byte("dogecoin-pq:regtest:dip360-migration:v1\x00"), raw...))
	review.PlanID = hex.EncodeToString(digest[:])
	return review, nil
}

func nativeBatch(fresh NativeMigration, approved string) (Batch, error) {
	review, err := PreviewDIP360Regtest(fresh)
	if err != nil || !sameID(review.PlanID, approved) {
		return Batch{}, ErrCheckpoint
	}
	program, err := address.DecodeDIP360Regtest(review.Destination, fresh.Version)
	if err != nil {
		return Batch{}, ErrCheckpoint
	}
	batch := Batch{Inputs: []Input{review.Input}, Target: Target{Keep: review.Keep, Change: review.Change}, Fee: review.Fee, Transfer: review.Transfer}
	batch.Unsigned = encodeBatch(batch, append([]byte{0x50 + fresh.Version, 32}, program[:]...), legacyScript(review.Change))
	return batch, nil
}

// UnsignedDIP360Regtest recomputes the approved transfer from fresh observations.
func UnsignedDIP360Regtest(fresh NativeMigration, approved string) (string, error) {
	b, err := nativeBatch(fresh, approved)
	return b.Unsigned, err
}

// VerifyDIP360Regtest checks the exact signed transaction and returns its txid
// before relay. The caller remains responsible for a fresh node view.
func VerifyDIP360Regtest(fresh NativeMigration, approved, signed string) (string, error) {
	b, err := nativeBatch(fresh, approved)
	if err != nil || len(signed) > 4096 {
		return "", ErrCheckpoint
	}
	raw, err := hex.DecodeString(signed)
	if err != nil {
		return "", ErrCheckpoint
	}
	hash := legacyDigest(raw)
	slices.Reverse(hash[:])
	id := hex.EncodeToString(hash[:])
	if !matchesSignedBatch(b, signed, id) {
		return "", ErrCheckpoint
	}
	return id, nil
}
