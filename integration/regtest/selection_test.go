package regtest

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"os"
	"slices"
	"strings"
	"testing"
)

type paymentRequest struct {
	Script string `json:"script"`
	ID     string `json:"recipient_id"`
	Amount int64  `json:"amount_koinu"`
}

type selectedPayment struct {
	ID           string `json:"plan_id"`
	Unsigned     string `json:"unsigned_hex"`
	Signed       string `json:"signed_hex"`
	ChangeScript string `json:"change_script"`
	ChangeIndex  *int   `json:"change_index"`
	Fee          int64  `json:"fee_koinu"`
	Rate         int64  `json:"rate_koinu_per_kb"`
	Limit        int    `json:"max_bytes"`
	Change       int64  `json:"change_koinu"`
	Inputs       []struct {
		Txid string
		Vout int
	}
}

type discoveredAccount struct {
	Seen      [][]int `json:"seen_paths"`
	Confirmed int64   `json:"confirmed_koinu"`
	Available int64   `json:"available_koinu"`
}

func discover(t *testing.T, n *node, account int, confirmed, available int64) discoveredAccount {
	t.Helper()
	var d discoveredAccount
	n.must(t, "discoverdualhd", &d, account)
	if d.Confirmed != confirmed || d.Available != available {
		t.Fatal("discovery balance mismatch")
	}
	return d
}

// Independently serialize the two-prevout transaction. For each legacy
// SIGHASH_ALL, only the current input contains the previous output script.
func checkSelectedWire(t *testing.T, p selectedPayment, parent string, prev [2][]byte, payments []paymentRequest) ([]byte, int) {
	t.Helper()
	le := binary.LittleEndian
	id := wireID(t, parent)
	wire := func(scripts [2][]byte) []byte {
		b := le.AppendUint32(nil, 2)
		b = append(b, 2)
		for i, s := range scripts {
			b = append(b, id[:]...)
			b = le.AppendUint32(b, uint32(i))
			if len(s) < 253 {
				b = append(b, byte(len(s)))
			} else {
				b = le.AppendUint16(append(b, 253), uint16(len(s)))
			}
			b = append(b, s...)
			b = le.AppendUint32(b, 0xffffffff)
		}
		b = append(b, 3)
		outs := append(slices.Clone(payments), paymentRequest{Script: p.ChangeScript, Amount: p.Change})
		for _, out := range outs {
			script, err := hex.DecodeString(out.Script)
			if err != nil || len(script) != 68 {
				t.Fatal("expected dual output")
			}
			b = le.AppendUint64(b, uint64(out.Amount))
			b = append(b, 68)
			b = append(b, script...)
		}
		return le.AppendUint32(b, 0)
	}
	if hex.EncodeToString(wire([2][]byte{})) != p.Unsigned {
		t.Fatal("unexpected unsigned bytes")
	}
	tx, err := hex.DecodeString(p.Signed)
	if err != nil || len(tx) > p.Limit {
		t.Fatal("invalid signed size")
	}
	var proofs [2][]byte
	offset, second := 5, 0
	for i, value := range []int64{migrated, 10 * testCoin} {
		offset += 36
		if offset+3 > len(tx) || tx[offset] != 253 {
			t.Fatal("missing script size")
		}
		size := int(le.Uint16(tx[offset+1:]))
		offset += 3
		if size < 3800 || offset+size > len(tx) {
			t.Fatal("bad script size")
		}
		proofs[i] = tx[offset : offset+size]
		var scripts [2][]byte
		scripts[i] = prev[i]
		verifyDualInput(t, proofs[i], prev[i], value, hash256(le.AppendUint32(wire(scripts), 1)))
		if i == 1 {
			second = offset + 150
		}
		offset += size + 4
	}
	if !bytes.Equal(tx, wire(proofs)) {
		t.Fatal("unexpected signed bytes")
	}
	return tx, second
}

func TestAutomaticDualPayment(t *testing.T) {
	bin := os.Getenv("DOGECOIND_NATIVE_WALLET")
	if bin == "" {
		t.Skip("requires the wallet-enabled Regtest overlay")
	}
	old := startNode(t, bin, options{wallet: true, pq: true, dual: true, custody: true, hdPayments: true})
	for _, method := range []string{"discoverdualhd", "plandualpayment", "signdualplan"} {
		expectWalletError(t, old, -32601, method)
	}
	opts := options{wallet: true, pq: true, dual: true, custody: true, hdPayments: true, multiDual: true}
	newHD := func(zeroDust bool) (*node, string) {
		plain := startNode(t, bin, opts)
		pass := rand.Text()
		encryptedBackup(t, plain, pass)
		cfg := opts
		cfg.restore = plain
		cfg.zeroDust = zeroDust
		w := startNode(t, bin, cfg)
		w.must(t, "walletpassphrase", nil, pass, 300)
		w.must(t, "initdualhd", nil)
		return w, pass
	}
	issuer, pass := newHD(true)
	bob, _ := newHD(false)
	var src string
	issuer.must(t, "getnewaddress", &src)
	issuer.must(t, "backupwallet", nil, backupName)
	first := paymentTarget(t, issuer, []int{7, 0, 257})
	second := paymentTarget(t, issuer, []int{7, 1, 0})
	r1 := paymentTarget(t, bob, []int{41, 0, 0})
	r2 := paymentTarget(t, bob, []int{41, 0, 2047})
	var history []string
	issuer.must(t, "generatetoaddress", &history, 1, src, 1000000, 0)
	var block struct{ Tx []string }
	issuer.must(t, "getblock", &block, history[0], 1)
	history = append(history, mineBlocks(t, issuer, 18, 0)...)
	history = append(history, mineBlocks(t, issuer, 42, 1)...)
	prev := [2][]byte{first.checked(t), second.checked(t)}
	funding := migrationTemplate(wireID(t, block.Tx[0]), prev[0], prev[1])
	var parent string
	issuer.must(t, "sendrawtransaction", &parent, signLegacy(t, issuer, funding))
	history = append(history, mineBlocks(t, issuer, 1, 1)...)
	cfg := opts
	cfg.restore = issuer
	cfg.savedBackup = true
	alice := startNode(t, bin, cfg)
	stock := startCore(t)
	for _, peer := range []*node{alice, bob, old, stock} {
		transfer(t, issuer, peer, history)
	}
	expectWalletError(t, alice, -13, "discoverdualhd", 7)
	alice.must(t, "walletpassphrase", nil, pass, 300)
	const total = migrated + 10*testCoin
	d := discover(t, alice, 7, total, total)
	if len(d.Seen) != 2 || !slices.Equal(d.Seen[0], []int{0, 257}) || !slices.Equal(d.Seen[1], []int{1, 0}) {
		t.Fatal("wrong HD discovery")
	}
	const plan, sign = "plandualpayment", "signdualplan"
	const cap = testCoin
	requests := []paymentRequest{{r1.Script, r1.ID, migrated}, {r2.Script, r2.ID, 2 * testCoin}}
	for _, bad := range [][]paymentRequest{nil, {requests[0], requests[0]}, {{r1.Script, r2.ID, testCoin}}, {{r1.Script, r1.ID, 1}}, {{r1.Script, r1.ID, 1 << 62}}} {
		expectWalletError(t, alice, -8, plan, 7, bad, cap)
	}
	expectWalletError(t, alice, -8, plan, 7, requests, 1)
	var single selectedPayment
	small := []paymentRequest{{r1.Script, r1.ID, testCoin}}
	alice.must(t, plan, &single, 7, small, cap)
	if len(single.Inputs) != 1 || single.Inputs[0].Vout != 1 || single.Change != 9*testCoin-single.Fee {
		t.Fatal("smallest single coin not selected")
	}
	exact := []paymentRequest{{r1.Script, r1.ID, 10*testCoin - (single.Rate*(10+3907+77)+999)/1000}}
	var noChange selectedPayment
	alice.must(t, plan, &noChange, 7, exact, cap)
	if noChange.ChangeIndex != nil || noChange.Change != 0 || noChange.Fee+exact[0].Amount != 10*testCoin || len(noChange.Inputs) != 1 {
		t.Fatal("exact payment produced change")
	}
	// Even with every dust threshold at zero, a remainder equal to the
	// estimated two-output fee must not create an unreserved zero output.
	boundary := []paymentRequest{{r1.Script, r1.ID, 10*testCoin - single.Fee}}
	var zero selectedPayment
	issuer.must(t, plan, &zero, 7, boundary, cap)
	if zero.Limit != 10+3907+77 || zero.Change != 0 || zero.ChangeIndex != nil || zero.Fee != single.Fee {
		t.Fatalf("zero-dust boundary: max bytes %d, change %d, fee %d", zero.Limit, zero.Change, zero.Fee)
	}
	var p selectedPayment
	alice.must(t, plan, &p, 7, requests, cap)
	if p.Signed != "" || p.Rate <= 0 || p.Limit != 10+2*3907+3*77 || p.Fee != (int64(p.Limit)*p.Rate+999)/1000 ||
		len(p.Inputs) != 2 || p.Change != 8*testCoin-p.Fee || p.ChangeIndex == nil || *p.ChangeIndex != 1 ||
		p.ChangeScript != paymentTarget(t, alice, []int{7, 1, 1}).Script {
		t.Fatal("unexpected fee, selection or change")
	}
	altered := slices.Clone(requests)
	altered[0].Amount--
	expectWalletError(t, alice, -8, sign, 7, altered, cap, p.ID)
	coins := []map[string]any{{"txid": parent, "vout": 1}}
	alice.must(t, "lockunspent", nil, false, coins)
	expectWalletError(t, alice, -8, sign, 7, requests, cap, p.ID)
	alice.must(t, "lockunspent", nil, true, coins)
	var signed selectedPayment
	alice.must(t, sign, &signed, 7, requests, cap, strings.ToUpper(p.ID))
	if signed.ID != p.ID || signed.Unsigned != p.Unsigned {
		t.Fatal("signed a different plan")
	}
	raw, pos := checkSelectedWire(t, signed, parent, prev, requests)
	expectWalletError(t, alice, -8, sign, 7, requests, cap, p.ID)
	bad := bytes.Clone(raw)
	bad[pos] ^= 1
	rejectSpend(t, alice, bad, "bad-pq-signature")
	rejectSpend(t, old, raw, "bad-pq-shape")
	var pool []string
	alice.must(t, "getrawmempool", &pool)
	if len(pool) != 0 {
		t.Fatal("implicit broadcast")
	}
	var id string
	alice.must(t, "sendrawtransaction", &id, signed.Signed)
	discover(t, alice, 7, total, 0)
	mined := mineBlocks(t, alice, 1, 1)
	transfer(t, alice, bob, mined)
	transfer(t, alice, stock, mined)
	checkCoin(t, stock, id, 1, r2.checked(t), 2)
	after := discover(t, alice, 7, p.Change, p.Change)
	if len(after.Seen) != 3 {
		t.Fatal("spent path history lost")
	}
	incoming := discover(t, bob, 41, migrated+2*testCoin, migrated+2*testCoin)
	if len(incoming.Seen) != 2 || !slices.Equal(incoming.Seen[1], []int{0, 2047}) {
		t.Fatal("missed last recipient")
	}
	alice.must(t, "invalidateblock", nil, mined[0])
	discover(t, alice, 7, total, 0)
	alice.must(t, "reconsiderblock", nil, mined[0])
	discover(t, alice, 7, p.Change, p.Change)
	t.Logf("restored sparse HD account, verified two dual inputs, two payments and change; %d bytes <= %d, %d koinu fee; stock block and reorg confirmed", len(raw), p.Limit, p.Fee)
}
