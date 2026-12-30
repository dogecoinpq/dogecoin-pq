package migration

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"slices"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/dogecoinpq/dogecoin-pq/pkg/audit"
)

var ErrCheckpoint = errors.New("migration: inconsistent checkpoint or reviewed plan")

// Checkpoint combines an immutable original inventory and fresh, locally
// trusted Core observations. It is private and may contain signed transactions.
type Checkpoint struct {
	Inventory    Inventory     `json:"inventory"`
	BatchSize    int           `json:"batch_size"`
	Fee          int64         `json:"fee_koinu"`
	Observations []Observation `json:"observations"`
}

type InputCheck struct {
	TxID      string  `json:"txid"`
	Vout      *uint32 `json:"vout"`
	Available *bool   `json:"available"`
}

type Observation struct {
	Inputs        []InputCheck `json:"inputs"`
	SignedHex     string       `json:"signed_hex,omitempty"`
	TxID          string       `json:"txid,omitempty"`
	InPool        *bool        `json:"in_mempool"`
	Confirmations *int64       `json:"confirmations"`
	WasConfirmed  *bool        `json:"was_confirmed"`
}

type BatchStatus struct {
	Index            int    `json:"batch_index"`
	State            string `json:"state"`
	LostConfirmation bool   `json:"lost_confirmation"`
}

type Report struct {
	Batches      []BatchStatus `json:"batches"`
	AllConfirmed bool          `json:"all_confirmed"`
}

// ReconcileRegtest never emits spendable bytes or authorizes retransmission.
// The expected plan ID must come from an independent trusted record.
func ReconcileRegtest(r io.Reader, expected string) (*Report, error) {
	var c Checkpoint
	if len(expected) != 64 || readDocument(r, 16<<20, 5, &c) != nil {
		return nil, ErrCheckpoint
	}
	return checkSnapshot(&c, expected)
}

func checkSnapshot(c *Checkpoint, expected string) (*Report, error) {
	plan, err := PlanRegtest(c.Inventory, c.BatchSize, c.Fee)
	if err != nil || !sameID(expected, plan.Digest) || len(c.Observations) != len(plan.Batches) {
		return nil, ErrCheckpoint
	}
	return checkObservations(plan.Batches, c.Observations)
}

func checkObservations(batches []Batch, observations []Observation) (*Report, error) {
	if len(batches) == 0 || len(batches) != len(observations) {
		return nil, ErrCheckpoint
	}
	report := &Report{AllConfirmed: true}
	for i, b := range batches {
		o := observations[i]
		if len(o.Inputs) != len(b.Inputs) || o.InPool == nil || o.Confirmations == nil || o.WasConfirmed == nil {
			return nil, ErrCheckpoint
		}
		available := 0
		for j, in := range b.Inputs {
			check := o.Inputs[j]
			if check.Vout == nil || check.Available == nil || *check.Vout != in.Vout || !sameID(check.TxID, in.TxID) {
				return nil, ErrCheckpoint
			}
			if *check.Available {
				available++
			}
		}
		depth, pool := *o.Confirmations, *o.InPool
		if o.SignedHex == "" {
			if o.TxID != "" || depth != 0 || pool || *o.WasConfirmed {
				return nil, ErrCheckpoint
			}
		} else if !matchesSignedBatch(b, o.SignedHex, o.TxID) {
			return nil, ErrCheckpoint
		}
		if (depth < 0 && available == len(b.Inputs)) || (pool && depth != 0) || ((depth > 0 || pool) && available != 0) {
			return nil, ErrCheckpoint
		}
		row := BatchStatus{Index: i, LostConfirmation: *o.WasConfirmed && depth <= 0}
		switch {
		case depth > 0:
			row.State = "confirmed"
		case pool:
			row.State = "mempool"
		case depth < 0 || available < len(b.Inputs):
			row.State = "conflict_or_missing"
		case row.LostConfirmation:
			row.State = "reorg_review"
		case o.SignedHex != "":
			row.State = "signed_unseen"
		default:
			row.State = "untracked_review"
		}
		if depth <= 0 {
			report.AllConfirmed = false
		}
		report.Batches = append(report.Batches, row)
	}
	return report, nil
}

func sameID(a, b string) bool {
	if len(a) != 64 || len(b) != 64 {
		return false
	}
	x, err := hex.DecodeString(a)
	y, e := hex.DecodeString(b)
	return err == nil && e == nil && subtle.ConstantTimeCompare(x, y) == 1
}

// Legacy Core v2 txid and SIGHASH_ALL use the existing double-SHA256 wire
// convention. The planner builds only 1..8 final P2PKH inputs, single-byte
// counts, empty scripts and no witness. Compare every byte outside scriptSig.
func legacyDigest(b []byte) [32]byte {
	first := sha256.Sum256(b)
	return sha256.Sum256(first[:])
}
func matchesSignedBatch(batch Batch, signedHex, id string) bool {
	if len(signedHex) > 4096 || len(id) != 64 {
		return false
	}
	raw, err := hex.DecodeString(signedHex)
	if err != nil {
		return false
	}
	digest := legacyDigest(raw)
	slices.Reverse(digest[:])
	if !sameID(id, hex.EncodeToString(digest[:])) {
		return false
	}
	unsigned, err := hex.DecodeString(batch.Unsigned)
	if err != nil {
		return false
	}
	start := 0
	for i, in := range batch.Inputs {
		offset := 5 + 41*i + 36
		if len(raw) <= offset-start || !bytes.Equal(raw[:offset-start], unsigned[start:offset]) {
			return false
		}
		raw = raw[offset-start:]
		n := int(raw[0])
		if n < 1 || n > 140 || len(raw) < 1+n || !verifyLegacyInput(unsigned, offset, legacyScript(in.Address), raw[1:1+n]) {
			return false
		}
		raw = raw[1+n:]
		start = offset + 1
	}
	return bytes.Equal(raw, unsigned[start:])
}

func verifyLegacyInput(unsigned []byte, offset int, prev, script []byte) bool {
	n := int(script[0])
	if n < 9 || n > 73 || len(script) < n+2 || script[n] != 1 {
		return false
	}
	pub := script[n+2:]
	if int(script[n+1]) != len(pub) || (len(pub) != 33 && len(pub) != 65) || (len(pub) == 65 && pub[0] != 4) {
		return false
	}
	hash := audit.Hash160(pub)
	if len(prev) != 25 || subtle.ConstantTimeCompare(hash[:], prev[3:23]) != 1 {
		return false
	}
	key, err := secp256k1.ParsePubKey(pub)
	if err != nil {
		return false
	}
	sig, err := ecdsa.ParseDERSignature(script[1:n])
	if err != nil {
		return false
	}
	s := sig.S()
	if s.IsOverHalfOrder() || !bytes.Equal(sig.Serialize(), script[1:n]) {
		return false
	}
	preimage := append(bytes.Clone(unsigned[:offset]), byte(len(prev)))
	preimage = append(preimage, prev...)
	preimage = append(preimage, unsigned[offset+1:]...)
	digest := legacyDigest(append(preimage, 1, 0, 0, 0))
	return sig.Verify(digest[:], key)
}
