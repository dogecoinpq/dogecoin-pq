package regtest

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/dip360"
)

func TestDIP360ShuffledBatch(t *testing.T) {
	n, pass := durableWallet(t)
	const plan, hold, send = "plandip360payment", "reservedip360payment", "senddip360hdpayment"
	var src, dest []hdNativeRecipient
	var rows [][]any
	for i := 0; i < 3; i++ {
		src = append(src, hdNative(t, n, 3, 7, 0, i))
		d := hdNative(t, n, 3, 9, 0, i)
		dest = append(dest, d)
		rows = append(rows, []any{d.Address, d.ID, int64(testCoin / 2)})
	}
	parent := fundHDNative(t, n, src)
	for _, a := range []int{9, 11} {
		n.must(t, "indexdip360hd", nil, a)
	}
	scan := func(height, reused, removed int, paid, fees int64) {
		t.Helper()
		var id, tip string
		n.must(t, "getbestblockhash", &tip)
		n.must(t, "startdip360scan", &id, []int{9, 7, 11})
		got := scanResult(t, n, id)
		if got.State != "complete" || got.Width != 3 || got.Height != height || got.Reused != reused || got.Disconnected != removed || got.BestBlock != tip || !slices.Equal(got.Balances, []int64{paid, 12 * testCoin, 32*testCoin - paid - fees}) {
			t.Fatal("incremental history mismatch", got.State, got.Height, got.Reused, got.Disconnected)
		}
	}
	scan(62, 0, 0, 0, 0)
	scan(62, 62, 0, 0, 0)
	policy := map[string]any{"max_fee_koinu": testCoin, "selection": "shuffled_batch"}
	type quote struct {
		privateQuote
		Slots []int `json:"recipient_positions"`
	}
	preview := func() quote {
		t.Helper()
		var q quote
		n.must(t, plan, &q, 11, rows, policy)
		if q.Selection != "shuffled_batch" || len(q.Inputs) != 1 || q.Position == nil || len(q.Slots) != len(rows) {
			t.Fatal("incomplete permutation")
		}
		return q
	}
	// Find a nontrivial order without pinning a particular ephemeral root.
	var p quote
	for i := int64(0); i < 64; i++ {
		rows[0][2] = testCoin/2 + i
		p = preview()
		if !slices.IsSorted(p.Slots) {
			break
		}
	}
	if slices.IsSorted(p.Slots) || p.Change <= 0 {
		t.Fatal("missing shuffled change")
	}
	expectWalletError(t, n, -8, hold, 11, rows, map[string]any{"selection": "private_batch", "max_fee_koinu": testCoin}, p.ID)
	expectWalletError(t, n, -8, hold, 11, [][]any{rows[1], rows[0], rows[2]}, policy, p.ID)
	n = restartWallet(t, n, 62, false)
	n.must(t, "walletpassphrase", nil, pass, 300)
	scan(62, 0, 0, 0, 0)
	again := preview()
	if again.ID != p.ID || !slices.Equal(again.Slots, p.Slots) || *again.Position != *p.Position {
		t.Fatal("changed after restart")
	}
	sign := func(q quote) {
		t.Helper()
		var id, raw string
		n.must(t, hold, nil, 11, rows, policy, q.ID)
		n.must(t, send, &id, 11, rows, policy, q.ID)
		n.must(t, "getrawtransaction", &raw, id)
		wire, err := hex.DecodeString(raw)
		v := q.Inputs[0].Vout
		if err != nil || v < 3 || v >= 19 {
			t.Fatal("bad signed batch")
		}
		h := wireID(t, parent)
		var point dip360.OutPoint
		copy(point[:], h[:])
		binary.LittleEndian.PutUint32(point[32:], v)
		source := hdNative(t, n, 3, 11, 1, int(v-3))
		coins := map[dip360.OutPoint]dip360.Coin{point: {Koinu: 2 * testCoin, ScriptPubKey: source.program(t, 3)}}
		cost, err := dip360.VerifyTransaction(dip360.ProposedV3, wire, coins, 4000000, 28)
		if err != nil || cost.FeeKoinu != uint64(q.Fee) || (cost.Weight+3)/4 != uint64(q.VSize) {
			t.Fatal("independent verification", err)
		}
		count := len(rows)
		if q.Change > 0 {
			count++
		}
		if int(wire[48]) != count {
			t.Fatal("output count")
		}
		seen := make([]bool, count)
		check := func(slot int, amount int64, script []byte) {
			t.Helper()
			if slot < 0 || slot >= count || seen[slot] {
				t.Fatal("duplicate or missing position")
			}
			seen[slot] = true
			off := 49 + 43*slot
			if binary.LittleEndian.Uint64(wire[off:]) != uint64(amount) || !bytes.Equal(wire[off+9:off+43], script) {
				t.Fatal("output differs from preview")
			}
		}
		for i, slot := range q.Slots {
			check(slot, rows[i][2].(int64), dest[i].program(t, 3))
		}
		if q.Change > 0 {
			prog, err := address.DecodeDIP360Regtest(q.Address, 3)
			if err != nil {
				t.Fatal(err)
			}
			check(*q.Position, q.Change, append([]byte{0x53, 32}, prog[:]...))
		} else if *q.Position != -1 || q.Address != "" {
			t.Fatal("unexpected change")
		}
	}
	sign(p)
	paid := rows[0][2].(int64) + testCoin
	base := (p.Rate*1116 + 999) / 1000
	rows[0][2] = testCoin - base - 1
	policy["max_extra_fee_koinu"] = 1
	exact := preview()
	if exact.Change != 0 || exact.Extra != 1 || exact.Fee != base+1 {
		t.Fatal("no-change surplus")
	}
	policy["max_extra_fee_koinu"] = 2
	expectWalletError(t, n, -8, hold, 11, rows, policy, exact.ID)
	policy["max_extra_fee_koinu"] = 1
	sign(exact)
	paid += rows[0][2].(int64) + testCoin
	scan(62, 62, 0, 0, 0)
	block := mineBlocks(t, n, 1, 1)[0]
	scan(63, 62, 0, paid, p.Fee+exact.Fee)
	n.must(t, "invalidateblock", nil, block)
	scan(62, 62, 1, 0, 0)
	n.must(t, "reconsiderblock", nil, block)
	scan(63, 62, 0, paid, p.Fee+exact.Fee)
	n.must(t, "cleardip360blocks", nil)
	scan(63, 0, 0, paid, p.Fee+exact.Fee)
	t.Log("DIP360 shuffled: ordered requests bound, signed with and without change, cold/warm/restart, suffix, disconnect, reconnect and clear agree")
}
