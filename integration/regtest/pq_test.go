package regtest

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
	"github.com/dogecoinpq/dogecoin-pq/pkg/txv3"
)

func expectCode(t *testing.T, n *node, method string, arg string, code int) {
	t.Helper()
	err := n.call(method, nil, arg)
	if e, ok := err.(*rpcError); !ok || e.Code != code {
		t.Fatalf("%s: expected RPC %d, got %v", method, code, err)
	}
}

// Drive the two nodes over loopback RPC. No P2P peers or public networks.
func transfer(t *testing.T, from, to *node, blocks []string) {
	t.Helper()
	for _, hash := range blocks {
		var raw string
		from.must(t, "getblock", &raw, hash, 0)
		var result any
		to.must(t, "submitblock", &result, raw)
		if result != nil {
			t.Fatalf("block transfer rejected: %v", result)
		}
		var tip string
		to.must(t, "getbestblockhash", &tip)
		if tip != hash {
			t.Fatal("receiving node tip mismatch")
		}
	}
}

type checkResult struct {
	SignatureValid    bool `json:"signature_valid"`
	Mature            bool `json:"coinbase_mature_next_block"`
	Tip, TxID, Digest string
}

func TestPQCoreInterop(t *testing.T) {
	binary := os.Getenv("DOGECOIND_PQ")
	if binary == "" {
		t.Skip("set DOGECOIND_PQ and DOGECOIND to run the dual-node test")
	}
	if os.Getenv("DOGECOIND") == "" {
		t.Fatal("DOGECOIND must point to the stock daemon")
	}
	stock := startCore(t)
	disabled := launchCore(t, binary, false)
	dualOnly := startNode(t, binary, options{dual: true})
	for _, n := range []*node{stock, disabled, dualOnly} {
		expectCode(t, n, "generatepqfixture", "00", -32601)
		expectCode(t, n, "checkpqinput", "00", -32601)
	}
	pq := launchCore(t, binary, true)
	for _, n := range []*node{stock, disabled, dualOnly, pq} {
		expectCode(t, n, "generatedualfixture", "00", -32601)
	}
	expectCode(t, pq, "generatepqfixture", "00", -8)
	kp, err := pqc.GenerateKey(pqc.AlgMLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	commitment, err := address.PubKeyHash(kp.Algorithm, kp.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	spk, err := txv3.P2PQHScriptPubKey(kp.Algorithm, commitment)
	if err != nil {
		t.Fatal(err)
	}
	var first []string
	pq.must(t, "generatepqfixture", &first, hex.EncodeToString(commitment[:]))
	if len(first) != 1 {
		t.Fatal("missing fixture block")
	}
	transfer(t, pq, stock, first)
	var block struct{ Tx []string }
	stock.must(t, "getblock", &block, first[0], 1)
	if len(block.Tx) != 1 {
		t.Fatal("expected coinbase only")
	}
	id, err := hex.DecodeString(block.Tx[0])
	if err != nil || len(id) != 32 {
		t.Fatal("invalid coinbase id")
	}
	slices.Reverse(id)
	const amount int64 = 500000 * 100000000
	for _, n := range []*node{stock, pq} {
		var coin struct {
			Value        json.Number
			ScriptPubKey struct{ Hex string }
		}
		n.must(t, "gettxout", &coin, block.Tx[0], 0, false)
		if coin.Value.String() != "500000.00000000" || coin.ScriptPubKey.Hex != hex.EncodeToString(spk) {
			t.Fatal("fixture UTXO mismatch")
		}
	}
	prev := []txv3.TxOut{{ValueKoinu: amount, ScriptPubKey: spk}}
	tx := &txv3.Tx{Version: 3, Inputs: []txv3.TxIn{{PrevTxID: [32]byte(id), Sequence: 0xfffffffe}}, Outputs: []txv3.TxOut{{ValueKoinu: amount - 100000000, ScriptPubKey: spk}}, LockTime: 1}
	sign := func(network address.Network) []byte {
		t.Helper()
		if err := txv3.SignP2PQHInput(tx, prev, 0, network, txv3.SigHashAll, kp); err != nil {
			t.Fatal(err)
		}
		if err := txv3.VerifyAllP2PQHInputs(tx, prev, network); err != nil {
			t.Fatal(err)
		}
		raw, err := tx.SerializeFull()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	wrongNetwork := sign(address.Testnet)
	full := sign(address.Regtest)
	digest, err := txv3.PQSigHash(tx, prev, 0, txv3.SigHashAll, kp.Algorithm)
	if err != nil {
		t.Fatal(err)
	}
	txid, err := tx.TxID()
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(txid[:])
	stripped, err := tx.SerializeStripped()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []*node{stock, pq} {
		var decoded struct{ TxID string }
		n.must(t, "decoderawtransaction", &decoded, hex.EncodeToString(stripped))
		if decoded.TxID != hex.EncodeToString(txid[:]) {
			t.Fatal("stripped txid mismatch")
		}
		expectCode(t, n, "decoderawtransaction", hex.EncodeToString(full), -22)
	}
	check := func(raw []byte, valid, mature bool, tip string) {
		t.Helper()
		var got checkResult
		pq.must(t, "checkpqinput", &got, hex.EncodeToString(raw))
		if got.SignatureValid != valid || got.Mature != mature || got.Tip != tip || got.Digest != hex.EncodeToString(digest[:]) || got.TxID != hex.EncodeToString(txid[:]) {
			t.Fatalf("unexpected signature-only result: %+v", got)
		}
	}
	check(full, true, false, first[0])
	check(wrongNetwork, false, false, first[0])
	modified := bytes.Clone(full)
	modified[len(full)-4-len(tx.Witnesses[0].Signature)] ^= 1
	check(modified, false, false, first[0])
	wrongKey := bytes.Clone(full)
	keyOffset := bytes.Index(full, kp.PublicKey)
	if keyOffset < 0 {
		t.Fatal("missing serialized key")
	}
	wrongKey[keyOffset] ^= 1
	expectCode(t, pq, "checkpqinput", hex.EncodeToString(wrongKey), -26)
	for _, raw := range [][]byte{stripped, full[:len(full)-1], append(bytes.Clone(full), 0), append([]byte{3, 0, 0, 0, 0, 2, 0xfd, 1, 0}, full[7:]...)} {
		expectCode(t, pq, "checkpqinput", hex.EncodeToString(raw), -22)
	}
	t.Log("stock accepted the commitment block; C++ matched Go txid, digest and signature. Both transaction decoders rejected the extended wire format")
	// Exercise the regtest transition to AuxPoW at height 20 and maturity for
	// a hypothetical next-block spend of the height-one coinbase.
	mine := func(count, aux int) string {
		t.Helper()
		var blocks []string
		stock.must(t, "generatetoaddress", &blocks, count, "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn", 1000000, aux)
		if len(blocks) != count {
			t.Fatal("unexpected mined block count")
		}
		transfer(t, stock, pq, blocks)
		return blocks[len(blocks)-1]
	}
	mine(18, 0)
	h59 := mine(40, 1)
	check(full, true, false, h59)
	h60 := mine(1, 1)
	check(full, true, true, h60)
	for _, n := range []*node{stock, pq} {
		var pool []string
		n.must(t, "getrawmempool", &pool)
		if len(pool) != 0 {
			t.Fatal("signature check changed the mempool")
		}
	}
	pq.must(t, "invalidateblock", nil, first[0])
	expectCode(t, pq, "checkpqinput", hex.EncodeToString(full), -25)
	pq.must(t, "reconsiderblock", nil, first[0])
	check(full, true, true, h60)
	t.Log("60 blocks exchanged via RPC including 41 AuxPoW blocks; maturity, disconnect, reconnect and empty mempools verified")
}

func TestPQCoreHybrid0x11Interop(t *testing.T) {
	binary := os.Getenv("DOGECOIND_PQ")
	if binary == "" {
		t.Skip("set DOGECOIND_PQ and DOGECOIND to run the dual-node Hybrid 0x11 test")
	}
	if os.Getenv("DOGECOIND") == "" {
		t.Fatal("DOGECOIND must point to the stock daemon")
	}
	stock := startCore(t)
	pq := launchCore(t, binary, true)

	kp, err := pqc.GenerateKey(pqc.AlgHybridSecp256k1MLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	commitment, err := address.PubKeyHash(kp.Algorithm, kp.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	spk, err := txv3.P2PQHScriptPubKey(kp.Algorithm, commitment)
	if err != nil {
		t.Fatal(err)
	}

	// Reject unsupported algorithm IDs on generatepqfixture
	if err := pq.call("generatepqfixture", nil, hex.EncodeToString(commitment[:]), 2); err == nil {
		t.Fatal("expected unsupported algorithm ID 2 to fail")
	}

	var first []string
	pq.must(t, "generatepqfixture", &first, hex.EncodeToString(commitment[:]), int(pqc.AlgHybridSecp256k1MLDSA44))
	if len(first) != 1 {
		t.Fatal("missing hybrid fixture block")
	}
	transfer(t, pq, stock, first)

	var block struct{ Tx []string }
	stock.must(t, "getblock", &block, first[0], 1)
	if len(block.Tx) != 1 {
		t.Fatal("expected coinbase only")
	}
	id, err := hex.DecodeString(block.Tx[0])
	if err != nil || len(id) != 32 {
		t.Fatal("invalid coinbase id")
	}
	slices.Reverse(id)
	const amount int64 = 500000 * 100000000
	prev := []txv3.TxOut{{ValueKoinu: amount, ScriptPubKey: spk}}
	tx := &txv3.Tx{
		Version:  txv3.Version3,
		Inputs:   []txv3.TxIn{{PrevTxID: [32]byte(id), Sequence: 0xfffffffe}},
		Outputs:  []txv3.TxOut{{ValueKoinu: amount - 100000000, ScriptPubKey: spk}},
		LockTime: 1,
	}

	sign := func(network address.Network) []byte {
		t.Helper()
		if err := txv3.SignP2PQHInput(tx, prev, 0, network, txv3.SigHashAll, kp); err != nil {
			t.Fatal(err)
		}
		if err := txv3.VerifyAllP2PQHInputs(tx, prev, network); err != nil {
			t.Fatal(err)
		}
		raw, err := tx.SerializeFull()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	wrongNetwork := sign(address.Testnet)
	full := sign(address.Regtest)

	digest, err := txv3.PQSigHash(tx, prev, 0, txv3.SigHashAll, kp.Algorithm)
	if err != nil {
		t.Fatal(err)
	}
	txid, err := tx.TxID()
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(txid[:])
	stripped, err := tx.SerializeStripped()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []*node{stock, pq} {
		var decoded struct{ TxID string }
		n.must(t, "decoderawtransaction", &decoded, hex.EncodeToString(stripped))
		if decoded.TxID != hex.EncodeToString(txid[:]) {
			t.Fatal("hybrid stripped txid mismatch")
		}
		expectCode(t, n, "decoderawtransaction", hex.EncodeToString(full), -22)
	}

	check := func(raw []byte, valid bool) {
		t.Helper()
		var got checkResult
		pq.must(t, "checkpqinput", &got, hex.EncodeToString(raw))
		if got.SignatureValid != valid || got.Mature != false || got.Tip != first[0] ||
			got.Digest != hex.EncodeToString(digest[:]) || got.TxID != hex.EncodeToString(txid[:]) {
			t.Fatalf("unexpected hybrid checkpqinput result: %+v (want valid=%v)", got, valid)
		}
	}

	// 1. Valid Hybrid 0x11 signature passes both Core CPubKey/secp256k1 AND OpenSSL 3.5+ ML-DSA-44
	check(full, true)
	// 2. Wrong network context fails
	check(wrongNetwork, false)

	sigOffset := len(full) - 4 - len(tx.Witnesses[0].Signature)
	// 3. Tamper ONLY classical secp256k1 ECDSA half (ML-DSA-44 intact) -> must fail
	tamperEC := bytes.Clone(full)
	tamperEC[sigOffset+5] ^= 0x01
	check(tamperEC, false)

	// 4. Tamper ONLY ML-DSA-44 half (ECDSA intact) -> must fail
	tamperPQ := bytes.Clone(full)
	tamperPQ[sigOffset+64+100] ^= 0x01
	check(tamperPQ, false)

	// 5. Malleate canonical low-S into high-S (N - s) -> C++ must reject high-S
	highS := bytes.Clone(full)
	var s secp256k1.ModNScalar
	if s.SetByteSlice(highS[sigOffset+32 : sigOffset+64]) {
		t.Fatal("unexpected scalar overflow")
	}
	s.Negate()
	if !s.IsOverHalfOrder() {
		t.Fatal("expected high-S after negation")
	}
	negBytes := s.Bytes()
	copy(highS[sigOffset+32:sigOffset+64], negBytes[:])
	check(highS, false)

	// 6. Tampered public key breaks commitment check (-26)
	wrongKey := bytes.Clone(full)
	keyOffset := bytes.Index(full, kp.PublicKey)
	if keyOffset < 0 {
		t.Fatal("missing hybrid pubkey in serialized tx")
	}
	wrongKey[keyOffset] ^= 0x01
	expectCode(t, pq, "checkpqinput", hex.EncodeToString(wrongKey), -26)

	for _, n := range []*node{stock, pq} {
		var pool []string
		n.must(t, "getrawmempool", &pool)
		if len(pool) != 0 {
			t.Fatal("hybrid signature check changed the mempool")
		}
	}
	t.Log("Go (secp256k1/v4 + CIRCL) Hybrid 0x11 verified in Core C++ (libsecp256k1 + OpenSSL 3.5+); single-component tamper & high-S rejected")
}
