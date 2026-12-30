package regtest

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

type dualRecipient struct {
	Script string
	ID     string `json:"recipient_id"`
}

func (r dualRecipient) checked(t *testing.T) []byte {
	t.Helper()
	script, err := hex.DecodeString(r.Script)
	sum := sha256.Sum256(append([]byte("dogecoin-pq:regtest:dual-recipient:v1\x00"), script...))
	if err != nil || len(script) != 68 || r.ID != hex.EncodeToString(sum[:]) {
		t.Fatal("invalid public payment request")
	}
	return script
}

func paymentTarget(t *testing.T, n *node, path []int) dualRecipient {
	t.Helper()
	var r dualRecipient
	n.must(t, "getdualrecipient", &r, path)
	r.checked(t)
	return r
}

func checkRange(t *testing.T, n *node, path []int, count int, confirmed, available int64, id string, index int, locked, pending bool) {
	t.Helper()
	var result struct {
		Block     string `json:"bestblock"`
		Confirmed int64  `json:"confirmed_koinu"`
		Available int64  `json:"available_koinu"`
		Outputs   []struct {
			Txid        string
			Vout, Index int
			Value       int64 `json:"value_koinu"`
			Locked      bool
			Pending     bool `json:"pending_spend"`
		}
	}
	n.must(t, "getdualbalance", &result, path, count)
	var tip string
	n.must(t, "getbestblockhash", &tip)
	if result.Block != tip || result.Confirmed != confirmed || result.Available != available {
		t.Fatal("incorrect tip or dual balance")
	}
	if id == "" {
		if len(result.Outputs) != 0 {
			t.Fatal("unexpected owned outputs")
		}
		return
	}
	if len(result.Outputs) != 1 {
		t.Fatal("expected one owned output")
	}
	coin := result.Outputs[0]
	if coin.Txid != id || coin.Vout != 0 || coin.Index != index || coin.Value != confirmed || coin.Locked != locked || coin.Pending != pending {
		t.Fatal("incorrect path, outpoint or availability")
	}
}

func TestNativeHDPayment(t *testing.T) {
	bin := os.Getenv("DOGECOIND_NATIVE_WALLET")
	if bin == "" {
		t.Skip("requires wallet-enabled Core overlay")
	}
	off := startNode(t, bin, options{wallet: true, pq: true, dual: true, custody: true})
	for _, method := range []string{"initdualhd", "getdualrecipient", "getdualbalance", "signdualpayment"} {
		expectWalletError(t, off, -32601, method)
	}
	opts := options{wallet: true, pq: true, dual: true, custody: true, nativePreview: true, hdPayments: true}
	newWallet := func() (*node, string) {
		plain := startNode(t, bin, opts)
		expectWalletError(t, plain, -15, "initdualhd")
		pass := rand.Text()
		encryptedBackup(t, plain, pass)
		cfg := opts
		cfg.restore = plain
		n := startNode(t, bin, cfg)
		expectWalletError(t, n, -13, "initdualhd")
		n.must(t, "walletpassphrase", nil, pass, 180)
		expectWalletError(t, n, -4, "getdualrecipient", []int{0, 0, 0})
		var first dualRecipient
		n.must(t, "initdualhd", &first)
		expectWalletError(t, n, -4, "initdualhd")
		if paymentTarget(t, n, []int{0, 0, 0}) != first {
			t.Fatal("HD root changed")
		}
		return n, pass
	}
	alice, _ := newWallet()
	bob, pass := newWallet()
	// Bob's only backup precedes both derivation of the paid path and funding.
	bob.must(t, "walletlock", nil)
	bob.must(t, "backupwallet", nil, backupName)
	checkDamagedSlots(t, bin, bob, pass, true)
	bob.must(t, "walletpassphrase", nil, pass, 180)
	slot := []int{7}
	incoming := []int{41, 0, 257}
	change := []int{7, 1, 5}
	var legacySlot string
	alice.must(t, "createdualkey", &legacySlot, 7)
	origin := paymentTarget(t, alice, slot)
	receive := paymentTarget(t, bob, incoming)
	back := paymentTarget(t, alice, change)
	if origin.Script != legacySlot || receive == paymentTarget(t, alice, incoming) ||
		receive == paymentTarget(t, bob, []int{41, 1, 257}) || receive == paymentTarget(t, bob, []int{42, 0, 257}) {
		t.Fatal("slot, wallet, branch or account isolation failed")
	}
	for _, bad := range []any{[]int{256}, []int{0, 2, 0}, []int{0, 0, 2048}, []int{-1, 0, 0}, []int{1, 1}, []any{0, 0, 0.25}, []uint64{1 << 32, 0, 0}} {
		expectWalletError(t, bob, -8, "getdualrecipient", bad)
	}
	for _, count := range []int{0, 65} {
		expectWalletError(t, bob, -8, "getdualbalance", incoming, count)
	}
	expectWalletError(t, bob, -8, "getdualbalance", []int{0, 0, 2047}, 2)
	expectWalletError(t, alice, -8, "getdualbalance", slot, 2)
	expectWalletError(t, alice, -8, "getdualkeyscript", 256)
	expectWalletError(t, alice, -8, "createdualkey", 256)
	checkRange(t, bob, []int{0, 1, 1984}, 64, 0, 0, "", 0, false, false)
	var source, legacyChange string
	alice.must(t, "getnewaddress", &source)
	alice.must(t, "getrawchangeaddress", &legacyChange)
	var history []string
	alice.must(t, "generatetoaddress", &history, 1, source, 1000000, 0)
	var block struct{ Tx []string }
	alice.must(t, "getblock", &block, history[0], 1)
	history = append(history, mineBlocks(t, alice, 18, 0)...)
	history = append(history, mineBlocks(t, alice, 42, 1)...)
	var plan struct {
		Unsigned string `json:"unsigned_hex"`
	}
	alice.must(t, "previewdualmigration", &plan, block.Tx[0], 0, origin.Script, legacyChange, 10*testCoin, testCoin)
	var parent string
	alice.must(t, "sendrawtransaction", &parent, signLegacy(t, alice, plan.Unsigned))
	history = append(history, mineBlocks(t, alice, 1, 1)...)
	checkRange(t, alice, slot, 1, migrated, migrated, parent, 7, false, false)
	args := []any{parent, 0, slot, receive.Script, receive.ID, migrated, testCoin}
	const pay = "signdualpayment"
	for _, bad := range []struct {
		i int
		v any
	}{{2, change}, {3, back.Script}, {3, "00" + receive.Script[2:]}, {4, strings.Repeat("0", 64)}, {4, "00"}, {5, migrated - 1}, {6, 0}, {6, 1000 * testCoin}} {
		altered := append([]any(nil), args...)
		altered[bad.i] = bad.v
		expectWalletError(t, alice, -8, pay, altered...)
	}
	coins := []map[string]any{{"txid": parent, "vout": 0}}
	alice.must(t, "lockunspent", nil, false, coins)
	checkRange(t, alice, slot, 1, migrated, 0, parent, 7, true, false)
	expectWalletError(t, alice, -8, pay, args...)
	alice.must(t, "lockunspent", nil, true, coins)
	const sent = migrated - testCoin
	var signed, id string
	alice.must(t, pay, &signed, args...)
	checkCustodySpend(t, signed, dualFixture{program: origin.checked(t), outpoint: wireID(t, parent), destination: receive.checked(t), outputValue: sent}, migrated)
	checkRange(t, alice, slot, 1, migrated, migrated, parent, 7, false, false)
	alice.must(t, "sendrawtransaction", &id, signed)
	checkRange(t, alice, slot, 1, migrated, 0, parent, 7, false, true)
	expectWalletError(t, alice, -8, pay, args...)
	history = append(history, mineBlocks(t, alice, 1, 1)...)
	checkRange(t, alice, slot, 1, 0, 0, "", 0, false, false)
	checkRange(t, alice, incoming, 1, 0, 0, "", 0, false, false)
	opts.restore = bob
	opts.savedBackup = true
	restored := startNode(t, bin, opts)
	transfer(t, alice, restored, history)
	rangeStart := []int{41, 0, 255}
	expectWalletError(t, restored, -13, "getdualbalance", rangeStart, 4)
	restored.must(t, "walletpassphrase", nil, pass, 180)
	if paymentTarget(t, restored, incoming) != receive {
		t.Fatal("backup did not recover later path")
	}
	checkRange(t, restored, rangeStart, 2, 0, 0, "", 0, false, false)
	checkRange(t, restored, rangeStart, 4, sent, sent, id, 257, false, false)
	tip := history[len(history)-1]
	restored.must(t, "invalidateblock", nil, tip)
	checkRange(t, restored, rangeStart, 4, 0, 0, "", 0, false, false)
	restored.must(t, "reconsiderblock", nil, tip)
	checkRange(t, restored, rangeStart, 4, sent, sent, id, 257, false, false)
	returnArgs := []any{id, 0, incoming, back.Script, back.ID, sent, testCoin}
	restored.must(t, "walletlock", nil)
	expectWalletError(t, restored, -13, pay, returnArgs...)
	restored.must(t, "walletpassphrase", nil, pass, 180)
	restored.must(t, pay, &signed, returnArgs...)
	const returned = sent - testCoin
	checkCustodySpend(t, signed, dualFixture{program: receive.checked(t), outpoint: wireID(t, id), destination: back.checked(t), outputValue: returned}, sent)
	var child string
	restored.must(t, "sendrawtransaction", &child, signed)
	transfer(t, restored, alice, mineBlocks(t, restored, 1, 1))
	checkRange(t, restored, rangeStart, 4, 0, 0, "", 0, false, false)
	checkRange(t, alice, []int{7, 1, 0}, 6, returned, returned, child, 5, false, false)
	checkCoin(t, alice, parent, 1, ownedScript(t, alice, legacyChange), 10)
	t.Log("pre-issuance encrypted backup recovered index 257; balances followed locks, mempool, disconnect and reconnect; two independent wallets confirmed both payments")
}
