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

type privateQuote struct {
	sizedPlan
	Position *int  `json:"change_position"`
	Extra    int64 `json:"extra_fee_koinu"`
}

func TestDIP360PrivateBatch(t *testing.T) {
	n, pass := durableWallet(t)
	const plan, hold, send = "plandip360payment", "reservedip360payment", "senddip360hdpayment"
	var src, dests []hdNativeRecipient
	var rows [][]any
	for i := 0; i < 3; i++ {
		src = append(src, hdNative(t, n, 3, 7, 0, i))
		d := hdNative(t, n, 3, 9, 0, i)
		dests = append(dests, d)
		rows = append(rows, []any{d.Address, d.ID, int64(testCoin / 2)})
	}
	parent := fundHDNative(t, n, src)
	accounts := []int{7, 11, 9, 2, 3, 4, 5, 6}
	for _, a := range accounts[1:] {
		n.must(t, "indexdip360hd", nil, a)
	}
	scan := func(want []int64) {
		t.Helper()
		var id, tip string
		n.must(t, "getbestblockhash", &tip)
		n.must(t, "startdip360scan", &id, accounts)
		s := scanResult(t, n, id)
		if s.State != "complete" || s.Width != 4 || s.BestBlock != tip || !slices.Equal(s.Balances, want) {
			t.Fatal("parallel account mismatch", s.State, s.Width)
		}
	}
	scan([]int64{12 * testCoin, 32 * testCoin, 0, 0, 0, 0, 0, 0})
	policy := map[string]any{"max_fee_koinu": testCoin, "selection": "private_batch"}
	quote := func(req [][]any, price any) privateQuote {
		t.Helper()
		var q privateQuote
		n.must(t, plan, &q, 11, req, price)
		return q
	}
	expectWalletError(t, n, -8, plan, 11, rows[:1], policy)
	expectWalletError(t, n, -8, plan, 11, rows, map[string]any{"max_fee_koinu": testCoin, "selection": "fewest_inputs", "max_extra_fee_koinu": 1})
	// Only a deliberately budgeted remainder may replace an uneconomic
	// change output. An extra koinu above either limit needs another input.
	rate := quote(rows, policy).Rate
	base := (rate*1116 + 999) / 1000
	extra := map[string]any{"max_fee_koinu": testCoin, "selection": "private_batch", "max_extra_fee_koinu": 1}
	rows[0][2] = testCoin - base - 1
	q := quote(rows, extra)
	if q.Position == nil || *q.Position != -1 || q.Extra != 1 || q.Change != 0 || q.Fee != base+1 || len(q.Inputs) != 1 || len(quote(rows, policy).Inputs) != 2 {
		t.Fatal("unapproved extra fee")
	}
	expectWalletError(t, n, -8, plan, 11, rows, map[string]any{"max_fee_koinu": base, "selection": "private_batch", "max_extra_fee_koinu": 1})
	rows[0][2] = testCoin - base - 2
	if len(quote(rows, extra).Inputs) != 2 {
		t.Fatal("extra limit ignored")
	}
	// Even a generous caller cap cannot pay more than the marginal output fee.
	marginal := (rate*1159+999)/1000 - base
	wider := map[string]any{"max_fee_koinu": testCoin, "selection": "private_batch", "max_extra_fee_koinu": marginal + 1}
	rows[0][2] = testCoin - base - marginal
	if q := quote(rows, wider); q.Extra != marginal || q.Change != 0 || len(q.Inputs) != 1 {
		t.Fatal("exact change cost rejected")
	}
	rows[0][2] = testCoin - base - marginal - 1
	if q := quote(rows, wider); q.Extra != 0 || q.Change <= 0 || len(q.Inputs) != 2 {
		t.Fatal("paid more than the change cost")
	}
	// Choose a fixture whose private slot is not last. Each account root is
	// freshly generated, so never require any particular slot on a single try.
	var batch privateQuote
	for i := int64(0); i < 48; i++ {
		rows[0][2] = testCoin/2 + i
		batch = quote(rows, policy)
		if batch.Position == nil || *batch.Position < 0 || *batch.Position > 3 {
			t.Fatal("missing change slot")
		}
		if *batch.Position != 3 {
			break
		}
	}
	if *batch.Position == 3 || batch.Change <= 0 || batch.Extra != 0 || batch.VSize != 1159 || len(batch.Inputs) != 1 || batch.Selection != "private_batch" {
		t.Fatal("batch preview")
	}
	expectWalletError(t, n, -8, hold, 11, rows, extra, batch.ID)
	expectWalletError(t, n, -8, hold, 11, [][]any{rows[1], rows[0], rows[2]}, policy, batch.ID)
	n = restartWallet(t, n, 62, false)
	n.must(t, "walletpassphrase", nil, pass, 300)
	again := quote(rows, policy)
	if again.ID != batch.ID || again.Position == nil || *again.Position != *batch.Position || again.Address != batch.Address {
		t.Fatal("slot changed on restart")
	}
	n.must(t, hold, nil, 11, rows, policy, batch.ID)
	// Spend the same payee amounts separately using three other equal-value
	// coins. Check serialized sizes, signatures and fees on both paths.
	sign := func(req [][]any, price any, p privateQuote) []byte {
		t.Helper()
		var id, raw string
		n.must(t, send, &id, 11, req, price, p.ID)
		n.must(t, "getrawtransaction", &raw, id)
		wire, err := hex.DecodeString(raw)
		if err != nil || len(p.Inputs) != 1 || p.Inputs[0].Vout < 3 || p.Inputs[0].Vout >= 19 {
			t.Fatal("unexpected input")
		}
		h := wireID(t, parent)
		var point dip360.OutPoint
		copy(point[:], h[:])
		binary.LittleEndian.PutUint32(point[32:], p.Inputs[0].Vout)
		source := hdNative(t, n, 3, 11, 1, int(p.Inputs[0].Vout-3))
		cost, err := dip360.VerifyTransaction(dip360.ProposedV3, wire, map[dip360.OutPoint]dip360.Coin{point: {Koinu: 2 * testCoin, ScriptPubKey: source.program(t, 3)}}, 4000000, 28)
		if err != nil || cost.FeeKoinu != uint64(p.Fee) || (cost.Weight+3)/4 != uint64(p.VSize) {
			t.Fatal("signed quote mismatch", err)
		}
		return wire
	}
	wire := sign(rows, policy, batch)
	change, err := address.DecodeDIP360Regtest(batch.Address, 3)
	if err != nil || len(wire) != 3967 || wire[48] != 4 {
		t.Fatal("wire size or count")
	}
	payee := 0
	for i := 0; i < 4; i++ {
		off := 49 + 43*i
		amount := batch.Change
		script := append([]byte{0x53, 32}, change[:]...)
		if i != *batch.Position {
			amount = rows[payee][2].(int64)
			script = dests[payee].program(t, 3)
			payee++
		}
		if binary.LittleEndian.Uint64(wire[off:]) != uint64(amount) || !bytes.Equal(wire[off+9:off+43], script) {
			t.Fatal("recipient or change mismatch")
		}
	}
	var fees, size int64
	single := map[string]any{"max_fee_koinu": testCoin, "selection": "fewest_inputs"}
	for _, row := range rows {
		req := [][]any{row}
		p := quote(req, single)
		if p.Address == batch.Address || p.Rate != rate || p.VSize != 1073 {
			t.Fatal("change reuse or rate mismatch")
		}
		sign(req, single, p)
		fees += p.Fee
		size += p.VSize
	}
	if fees <= batch.Fee || size != 3219 {
		t.Fatal("batch savings")
	}
	mineBlocks(t, n, 1, 1)
	paid := rows[0][2].(int64) + testCoin
	scan([]int64{12 * testCoin, 32*testCoin - 2*paid - fees - batch.Fee, 2 * paid, 0, 0, 0, 0, 0})
	t.Logf("DIP360 three recipients: %d -> %d vB, %d -> %d koinu at %d koinu/kvB, non-final private change verified after restart, eight indexed accounts in groups of four", size, batch.VSize, fees, batch.Fee, rate)
}
