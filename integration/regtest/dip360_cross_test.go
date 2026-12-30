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

// A sends a private batch while isolated. B loses its process and C
// builds a twelve-block branch that never saw the payment. Recovery
// must use only P2P blocks and must credit each output exactly once.
func TestDIP360CrossBatchReorg(t *testing.T) {
	const depth = 12
	a, _ := durableWallet(t)
	b, pass := durableWallet(t)
	c, _ := durableWallet(t)
	accounts := []int{7, 11, 9}
	for _, n := range []*node{a, b, c} {
		for _, account := range accounts[1:] {
			n.must(t, "indexdip360hd", nil, account)
		}
	}
	var src, dest []hdNativeRecipient
	var rows [][]any
	var amounts [2]int64
	for i := 0; i < 8; i++ {
		if i < 3 {
			src = append(src, hdNative(t, a, 3, 7, 0, i))
		}
		d := hdNative(t, []*node{b, c}[i%2], 3, 9, 0, i/2)
		dest = append(dest, d)
		value := int64(18*testCoin/10 + i)
		rows = append(rows, []any{d.Address, d.ID, value})
		amounts[i%2] += value
	}
	parent := fundHDNative(t, a, src)
	var tip string
	a.must(t, "getbestblockhash", &tip)
	connect := func() {
		b.must(t, "addnode", nil, a.peer, "onetry")
		awaitTip(t, b, tip)
		c.must(t, "addnode", nil, b.peer, "onetry")
		awaitTip(t, c, tip)
	}
	connect()
	scan := func(n *node, hash string, disconnected int, want ...int64) {
		t.Helper()
		var handle string
		n.must(t, "startdip360scan", &handle, accounts)
		got := scanResult(t, n, handle)
		if got.State != "complete" || got.Width != 3 || got.BestBlock != hash || got.Disconnected != disconnected || (disconnected > 0 && got.Reused != 62) || !slices.Equal(got.Balances, want) {
			t.Fatal("bad account state", got.State, got.Width, got.Disconnected)
		}
	}
	scan(a, tip, 0, 12*testCoin, 32*testCoin, 0)
	scan(b, tip, 0, 0, 0, 0)
	scan(c, tip, 0, 0, 0, 0)
	b.must(t, "setnetworkactive", nil, false)
	for _, n := range []*node{a, b, c} {
		awaitNode(t, "isolated", func() bool {
			var count int
			n.must(t, "getconnectioncount", &count)
			return count == 0
		})
	}
	policy := map[string]any{"selection": "shuffled_batch", "max_fee_koinu": testCoin}
	var q struct {
		privateQuote
		Slots []int `json:"recipient_positions"`
	}
	a.must(t, "plandip360payment", &q, 11, rows, policy)
	if len(q.Slots) != 8 || q.Position == nil || len(q.Inputs) != 8 || q.Change != 16*testCoin-amounts[0]-amounts[1]-q.Fee {
		t.Fatal("batch quote")
	}
	var id, raw string
	a.must(t, "reservedip360payment", nil, 11, rows, policy, q.ID)
	a.must(t, "senddip360hdpayment", &id, 11, rows, policy, q.ID)
	a.must(t, "getrawtransaction", &raw, id)
	// Version, witness marker/flags, compact count, eight empty-script inputs.
	const outputsAt = 4 + 2 + 1 + 8*41
	wire, err := hex.DecodeString(raw)
	if err != nil || len(wire) != 30663 || wire[6] != 8 || wire[outputsAt] != 9 {
		t.Fatal("batch length")
	}
	h := wireID(t, parent)
	coins := map[dip360.OutPoint]dip360.Coin{}
	for _, in := range q.Inputs {
		if in.Vout < 3 || in.Vout >= 19 {
			t.Fatal("source")
		}
		var pt dip360.OutPoint
		copy(pt[:], h[:])
		binary.LittleEndian.PutUint32(pt[32:], in.Vout)
		coins[pt] = dip360.Coin{Koinu: 2 * testCoin, ScriptPubKey: hdNative(t, a, 3, 11, 1, int(in.Vout-3)).program(t, 3)}
	}
	cost, err := dip360.VerifyTransaction(dip360.ProposedV3, wire, coins, 4000000, 10000)
	if err != nil || cost.FeeKoinu != uint64(q.Fee) || (cost.Weight+3)/4 != uint64(q.VSize) {
		t.Fatal("verify", err)
	}
	seen := make([]bool, 9)
	check := func(slot int, value int64, script []byte) {
		if slot < 0 || slot >= 9 || seen[slot] {
			t.Fatal("mapping")
		}
		seen[slot] = true
		off := outputsAt + 1 + 43*slot
		if binary.LittleEndian.Uint64(wire[off:]) != uint64(value) || !bytes.Equal(wire[off+9:off+43], script) {
			t.Fatal("mapping mismatch")
		}
	}
	for i, d := range dest {
		check(q.Slots[i], rows[i][2].(int64), d.program(t, 3))
	}
	ch, err := address.DecodeDIP360Regtest(q.Address, 3)
	if err != nil {
		t.Fatal(err)
	}
	check(*q.Position, q.Change, append([]byte{0x53, 32}, ch[:]...))
	if inPool(t, b, id) || inPool(t, c, id) {
		t.Fatal("payment leaked across partition")
	}
	short := mineBlocks(t, c, depth, 1)
	scan(c, short[depth-1], 0, 0, 0, 0)
	long := mineBlocks(t, a, depth+1, 1)
	tip = long[depth]
	var block struct{ Tx []string }
	a.must(t, "getblock", &block, long[0])
	if !slices.Contains(block.Tx, id) || short[0] == long[0] {
		t.Fatal("winning block")
	}
	peer := b.peer
	b = restartWallet(t, b, 62, false)
	b = restartWallet(t, b, 62, true)
	b.peer = peer
	b.must(t, "walletpassphrase", nil, pass, 300)
	connect()
	for i := 0; i < 2; i++ {
		scan(a, tip, 0, 12*testCoin, 16*testCoin+q.Change, 0)
		scan(b, tip, 0, 0, 0, amounts[0])
		scan(c, tip, depth*(1-i), 0, 0, amounts[1])
		for _, n := range []*node{a, b, c} {
			if inPool(t, n, id) {
				t.Fatal("mined payment still in pool")
			}
		}
	}
	t.Logf("DIP360 three wallets, payment isolated to A; 8 inputs, 8 verified recipient slots and change; B restarted, C disconnected 12 nonpayment blocks and reused 62; P2P catch-up and repeat scan agree, B=%d C=%d change=%d fee=%d koinu", amounts[0], amounts[1], q.Change, q.Fee)
}
