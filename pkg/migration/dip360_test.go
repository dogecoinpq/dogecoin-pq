package migration

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
)

func TestNativeMigrationReview(t *testing.T) {
	for _, v := range []byte{2, 3} {
		program := [32]byte{42}
		dest, err := address.EncodeDIP360Regtest(v, program)
		if err != nil {
			t.Fatal(err)
		}
		pin := sha256.Sum256(append([]byte("dogecoin-pq:regtest:dip360-recipient:v1\x00"), append([]byte{0x50 + v, 32}, program[:]...)...))
		inv := sample()
		r := NativeMigration{Chain: "regtest", Tip: strings.Repeat("ac", 32), Source: inv.Unspent[1], Version: v, Destination: dest,
			RecipientID: hex.EncodeToString(pin[:]), Change: inv.Targets[0].Change, Keep: 30_000_000, Fee: 1_000_000}
		p, err := PreviewDIP360Regtest(r)
		if err != nil || p.Transfer != 69_000_001 {
			t.Fatal("preview")
		}
		r.Destination = strings.ToUpper(dest)
		r.RecipientID = strings.ToUpper(r.RecipientID)
		raw, err := UnsignedDIP360Regtest(r, strings.ToUpper(p.PlanID))
		if err != nil || len(raw) != 256 {
			t.Fatalf("unsigned length %d: %v", len(raw), err)
		}
		if _, err := VerifyDIP360Regtest(r, p.PlanID, raw); err == nil {
			t.Fatal("unsigned accepted")
		}
		for _, edit := range []func(*NativeMigration){
			func(q *NativeMigration) { q.Chain = "main" },
			func(q *NativeMigration) { q.Version = 5 - v },
			func(q *NativeMigration) { q.Source.Confirmations = 0 },
			func(q *NativeMigration) { q.Source.Safe = new(bool) },
			func(q *NativeMigration) { q.Source.Spendable = false },
			func(q *NativeMigration) { q.Source.Solvable = false },
			func(q *NativeMigration) { q.Source.Script = "76a914" + strings.Repeat("02", 20) + "88ac" },
			func(q *NativeMigration) { q.Source.TxID = "" }, func(q *NativeMigration) { q.Source.Vout = nil },
			func(q *NativeMigration) { q.Source.Amount = json.RawMessage("10000000001") },
			func(q *NativeMigration) { q.Change = q.Source.Address },
			func(q *NativeMigration) { q.Destination = dest[:63] },
			func(q *NativeMigration) { q.RecipientID = strings.Repeat("00", 32) },
			func(q *NativeMigration) { q.Keep = 0 },
			func(q *NativeMigration) { q.Keep = 99_000_000 },
			func(q *NativeMigration) { q.Fee = 0 },
		} {
			q := r
			edit(&q)
			if _, err := PreviewDIP360Regtest(q); err == nil {
				t.Fatal("invalid migration")
			}
		}
		for _, edit := range []func(*NativeMigration){
			func(q *NativeMigration) { q.Tip = strings.Repeat("dc", 32) },
			func(q *NativeMigration) { q.Fee++ }, func(q *NativeMigration) { q.Keep++ },
			func(q *NativeMigration) { q.Source.Amount = json.RawMessage("2") },
			func(q *NativeMigration) { q.Source.TxID = strings.Repeat("bb", 32) },
		} {
			q := r
			edit(&q)
			if raw, err := UnsignedDIP360Regtest(q, p.PlanID); err == nil || raw != "" {
				t.Fatal("stale plan")
			}
		}
	}
}
