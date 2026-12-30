package regtest

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/audit"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

const (
	benchCoin       = int64(100_000_000)
	benchSlotAmount = int64(10_000) * benchCoin
	benchFee        = int64(1) * benchCoin
	benchBatchSize  = 10
	regtestP2PKHVer = byte(0x6f)
)

const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

func encodeBase58Check(version byte, payload []byte) string {
	data := make([]byte, 0, 1+len(payload)+4)
	data = append(data, version)
	data = append(data, payload...)
	chk := hash256(data)
	data = append(data, chk[:4]...)

	num := new(big.Int).SetBytes(data)
	base := big.NewInt(58)
	mod := new(big.Int)
	var encoded []byte
	for num.Sign() > 0 {
		num.DivMod(num, base, mod)
		encoded = append(encoded, base58Alphabet[mod.Int64()])
	}
	for _, b := range data {
		if b != 0 {
			break
		}
		encoded = append(encoded, base58Alphabet[0])
	}
	slices.Reverse(encoded)
	return string(encoded)
}

func appendCompactSize(dst []byte, n uint64) []byte {
	le := binary.LittleEndian
	switch {
	case n < 0xfd:
		return append(dst, byte(n))
	case n <= 0xffff:
		return le.AppendUint16(append(dst, 0xfd), uint16(n))
	case n <= 0xffffffff:
		return le.AppendUint32(append(dst, 0xfe), uint32(n))
	default:
		return le.AppendUint64(append(dst, 0xff), n)
	}
}

func p2pkhScript(pubKeyCompressed []byte) []byte {
	h := audit.Hash160(pubKeyCompressed)
	spk := make([]byte, 0, 25)
	spk = append(spk, 0x76, 0xa9, 20)
	spk = append(spk, h[:]...)
	spk = append(spk, 0x88, 0xac)
	return spk
}

func dualScriptFromKeys(ec *secp256k1.PrivateKey, pq *pqc.KeyPair) ([]byte, error) {
	pqHash, err := address.PubKeyHash(pq.Algorithm, pq.PublicKey)
	if err != nil {
		return nil, err
	}
	ecHash := audit.Hash160(ec.PubKey().SerializeCompressed())
	spk := append([]byte{37, 'D', 'P', 'Q', 'H', 1}, pqHash[:]...)
	spk = append(spk, 0x75, 0x6d, 0x6d, 0x6d, 0x6d, 0x76, 0xa9, 20)
	spk = append(spk, ecHash[:]...)
	spk = append(spk, 0x88, 0xac)
	return spk, nil
}

type txOutV2 struct {
	value  int64
	script []byte
}

func encodeSingleInputTxV2(prevTxID [32]byte, prevVout uint32, scriptSig []byte, outs []txOutV2) []byte {
	le := binary.LittleEndian
	b := le.AppendUint32(nil, 2)
	b = append(b, 1) // 1 input
	b = append(b, prevTxID[:]...)
	b = le.AppendUint32(b, prevVout)
	b = appendCompactSize(b, uint64(len(scriptSig)))
	b = append(b, scriptSig...)
	b = le.AppendUint32(b, 0xffffffff)
	b = appendCompactSize(b, uint64(len(outs)))
	for _, out := range outs {
		b = le.AppendUint64(b, uint64(out.value))
		b = appendCompactSize(b, uint64(len(out.script)))
		b = append(b, out.script...)
	}
	return le.AppendUint32(b, 0)
}

func signLegacyP2PKHSpend(prevTxID [32]byte, prevVout uint32, ec *secp256k1.PrivateKey, prevSpk []byte, outs []txOutV2) []byte {
	le := binary.LittleEndian
	preimage := le.AppendUint32(encodeSingleInputTxV2(prevTxID, prevVout, prevSpk, outs), 1) // SIGHASH_ALL
	digest := hash256(preimage)
	sig := append(ecdsa.Sign(ec, digest[:]).Serialize(), 1)
	pub := ec.PubKey().SerializeCompressed()
	scriptSig := make([]byte, 0, 1+len(sig)+1+len(pub))
	scriptSig = append(scriptSig, byte(len(sig)))
	scriptSig = append(scriptSig, sig...)
	scriptSig = append(scriptSig, byte(len(pub)))
	scriptSig = append(scriptSig, pub...)
	return encodeSingleInputTxV2(prevTxID, prevVout, scriptSig, outs)
}

func signDualSpendVout(t *testing.T, prevTxID [32]byte, prevVout uint32, prevAmount int64, ec *secp256k1.PrivateKey, pq *pqc.KeyPair, prevSpk, destSpk []byte, outAmount int64) []byte {
	t.Helper()
	le := binary.LittleEndian
	outs := []txOutV2{{value: outAmount, script: destSpk}}
	legacy := hash256(le.AppendUint32(encodeSingleInputTxV2(prevTxID, prevVout, prevSpk, outs), 1))
	classical := append(ecdsa.Sign(ec, legacy[:]).Serialize(), 1)

	pre := append([]byte("dogecoin-pq:dual-spend:v1\x00"), legacy[:]...)
	pre = le.AppendUint64(pre, uint64(prevAmount))
	pre = append(pre, byte(len(classical)))
	digest := sha256.Sum256(append(pre, classical...))

	pqSig, err := pqc.Sign(pq.Algorithm, pq.PrivateKey, digest[:], []byte("dogecoin-pq:dual:regtest:v1"))
	if err != nil {
		t.Fatalf("pqc.Sign: %v", err)
	}
	scriptSig := append([]byte{byte(len(classical))}, classical...)
	scriptSig = append(scriptSig, 33)
	scriptSig = append(scriptSig, ec.PubKey().SerializeCompressed()...)
	for _, run := range [][]byte{pqSig, pq.PublicKey} {
		for len(run) > 0 {
			size := min(len(run), 520)
			scriptSig = le.AppendUint16(append(scriptSig, 0x4d), uint16(size))
			scriptSig = append(scriptSig, run[:size]...)
			run = run[size:]
		}
	}
	return encodeSingleInputTxV2(prevTxID, prevVout, scriptSig, outs)
}

func TestP2PBenchHelpers(t *testing.T) {
	// Verify Base58Check encoding matches Dogecoin Core's regtest P2PKH prefix 0x6f.
	ec, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer ec.Zero()
	h := audit.Hash160(ec.PubKey().SerializeCompressed())
	addr := encodeBase58Check(regtestP2PKHVer, h[:])
	if len(addr) < 26 || len(addr) > 35 || (addr[0] != 'm' && addr[0] != 'n') {
		t.Fatalf("unexpected regtest P2PKH address %q", addr)
	}
	pq, err := pqc.GenerateKey(pqc.AlgMLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(pq.PrivateKey)
	dualSpk, err := dualScriptFromKeys(ec, pq)
	if err != nil || len(dualSpk) != 68 {
		t.Fatalf("unexpected dual script len=%d err=%v", len(dualSpk), err)
	}
	legSpk := p2pkhScript(ec.PubKey().SerializeCompressed())
	if len(legSpk) != 25 {
		t.Fatalf("unexpected P2PKH script len=%d", len(legSpk))
	}
	legTx := signLegacyP2PKHSpend([32]byte{1}, 3, ec, legSpk, []txOutV2{{value: benchSlotAmount - benchFee, script: legSpk}})
	dualTx := signDualSpendVout(t, [32]byte{1}, 17, benchSlotAmount, ec, pq, dualSpk, dualSpk, benchSlotAmount-benchFee)
	if len(legTx) >= 260 || len(dualTx) <= 3900 {
		t.Fatalf("unexpected wire sizes: legacy=%dB dual=%dB", len(legTx), len(dualTx))
	}
}

type workloadMetrics struct {
	name            string
	pqCount         int
	legacyCount     int
	totalTxBytes    int
	blockWireBytes  int
	admitDuration   time.Duration
	relayDuration   time.Duration
	mineDuration    time.Duration
	propDuration    time.Duration
	blockHash       string
	txIDs           []string
	expectedOutSpks [][]byte
}

// TestDualP2PWorkloadMetrics runs a real 3-node loopback P2P workload comparison
// (enforcerA [-pqdual=1] <-> stockRelay [unmodified Core 1.14.9] <-> enforcerB [-pqdual=1])
// measuring mempool admission, 2-hop P2P relay across an unmodified stock peer,
// AuxPoW block wire bytes, ConnectBlock propagation, and multi-tx reorg recovery
// across 0% PQ, 50% PQ, and 100% PQ blocks (advancing Issue #16).
func TestDualP2PWorkloadMetrics(t *testing.T) {
	patched := os.Getenv("DOGECOIND_PQ")
	if patched == "" {
		t.Skip("set DOGECOIND_PQ and DOGECOIND to run multi-node P2P workload measurements")
	}
	stockBin := os.Getenv("DOGECOIND")
	if stockBin == "" {
		t.Fatal("DOGECOIND must point to the stock Dogecoin Core 1.14.9 daemon")
	}

	// Topology: enforcerA <-> stockRelay <-> enforcerB (no direct link A <-> B).
	enforcerA := startNode(t, patched, options{pq: true, dual: true, listen: true})
	stockRelay := startNode(t, stockBin, options{listen: true})
	enforcerB := startNode(t, patched, options{pq: true, dual: true, listen: true})

	// 1. Fund a disposable Go-owned P2PKH coinbase on enforcerA and mature it past AuxPoW height.
	fundKey, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer fundKey.Zero()
	fundPub := fundKey.PubKey().SerializeCompressed()
	fundHash := audit.Hash160(fundPub)
	fundAddr := encodeBase58Check(regtestP2PKHVer, fundHash[:])
	fundSpk := p2pkhScript(fundPub)

	var first []string
	enforcerA.must(t, "generatetoaddress", &first, 1, fundAddr, 1000000, 0)
	if len(first) != 1 {
		t.Fatal("expected 1 funding block")
	}
	var firstBlock struct{ Tx []string }
	enforcerA.must(t, "getblock", &firstBlock, first[0], 1)
	if len(firstBlock.Tx) != 1 {
		t.Fatal("expected coinbase-only funding block")
	}
	coinbaseWireID := wireID(t, firstBlock.Tx[0])

	mineBlocks(t, enforcerA, 18, 0)
	parent := mineBlocks(t, enforcerA, 42, 1)[41]

	// 2. Prepare 15 independent legacy P2PKH slots + 15 independent dual-signature slots
	//    so 0% (10 legacy), 50% (5 legacy + 5 dual), and 100% (10 dual) blocks share zero UTXOs.
	const legacySlots = 15
	const dualSlots = 15

	type legSlot struct {
		vout uint32
		ec   *secp256k1.PrivateKey
		spk  []byte
		dest []byte
	}
	type pqSlot struct {
		vout uint32
		ec   *secp256k1.PrivateKey
		pq   *pqc.KeyPair
		spk  []byte
		dest []byte
	}

	legUTXOs := make([]legSlot, legacySlots)
	dualUTXOs := make([]pqSlot, dualSlots)
	fanOut := make([]txOutV2, 0, legacySlots+dualSlots+1)

	for i := 0; i < legacySlots; i++ {
		k, err := secp256k1.GeneratePrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(k.Zero)
		d, err := secp256k1.GeneratePrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(d.Zero)
		spk := p2pkhScript(k.PubKey().SerializeCompressed())
		dest := p2pkhScript(d.PubKey().SerializeCompressed())
		legUTXOs[i] = legSlot{vout: uint32(len(fanOut)), ec: k, spk: spk, dest: dest}
		fanOut = append(fanOut, txOutV2{value: benchSlotAmount, script: spk})
	}
	for i := 0; i < dualSlots; i++ {
		ec, err := secp256k1.GeneratePrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(ec.Zero)
		pq, err := pqc.GenerateKey(pqc.AlgMLDSA44)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { clear(pq.PrivateKey) })
		spk, err := dualScriptFromKeys(ec, pq)
		if err != nil {
			t.Fatal(err)
		}
		destEC, err := secp256k1.GeneratePrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(destEC.Zero)
		destPQ, err := pqc.GenerateKey(pqc.AlgMLDSA44)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { clear(destPQ.PrivateKey) })
		destSpk, err := dualScriptFromKeys(destEC, destPQ)
		if err != nil {
			t.Fatal(err)
		}
		dualUTXOs[i] = pqSlot{vout: uint32(len(fanOut)), ec: ec, pq: pq, spk: spk, dest: destSpk}
		fanOut = append(fanOut, txOutV2{value: benchSlotAmount, script: spk})
	}
	fanOutChange := fixtureAmount - int64(legacySlots+dualSlots)*benchSlotAmount - 10*benchCoin
	fanOut = append(fanOut, txOutV2{value: fanOutChange, script: fundSpk})

	fanOutRaw := signLegacyP2PKHSpend(coinbaseWireID, 0, fundKey, fundSpk, fanOut)
	var fanOutTxID string
	enforcerA.must(t, "sendrawtransaction", &fanOutTxID, hex.EncodeToString(fanOutRaw))
	fanOutBlock := mineBlocks(t, enforcerA, 1, 1)[0]
	fanOutWireID := wireID(t, fanOutTxID)

	// Connect 3-node loopback P2P chain (enforcerA <-> stockRelay <-> enforcerB) and sync.
	stockRelay.must(t, "addnode", nil, enforcerA.peer, "onetry")
	awaitTip(t, stockRelay, fanOutBlock)
	enforcerB.must(t, "addnode", nil, stockRelay.peer, "onetry")
	awaitTip(t, enforcerB, fanOutBlock)
	_ = parent

	runScenario := func(name string, legIndices []int, dualIndices []int) workloadMetrics {
		t.Helper()
		rawTxs := make([][]byte, 0, len(legIndices)+len(dualIndices))
		outSpks := make([][]byte, 0, len(legIndices)+len(dualIndices))
		totalBytes := 0

		for _, idx := range legIndices {
			s := legUTXOs[idx]
			raw := signLegacyP2PKHSpend(fanOutWireID, s.vout, s.ec, s.spk, []txOutV2{{value: benchSlotAmount - benchFee, script: s.dest}})
			rawTxs = append(rawTxs, raw)
			outSpks = append(outSpks, s.dest)
			totalBytes += len(raw)
		}
		for _, idx := range dualIndices {
			s := dualUTXOs[idx]
			raw := signDualSpendVout(t, fanOutWireID, s.vout, benchSlotAmount, s.ec, s.pq, s.spk, s.dest, benchSlotAmount-benchFee)
			rawTxs = append(rawTxs, raw)
			outSpks = append(outSpks, s.dest)
			totalBytes += len(raw)
		}

		// 1. Measure mempool admission on enforcerA.
		txIDs := make([]string, len(rawTxs))
		tAdmit := time.Now()
		for i, raw := range rawTxs {
			enforcerA.must(t, "sendrawtransaction", &txIDs[i], hex.EncodeToString(raw))
		}
		admitDur := time.Since(tAdmit)

		// 2. Measure 2-hop loopback P2P relay: enforcerA -> stockRelay -> enforcerB.
		tRelay := time.Now()
		awaitNode(t, name+" P2P mempool relay", func() bool {
			var poolStock, poolB []string
			stockRelay.must(t, "getrawmempool", &poolStock)
			enforcerB.must(t, "getrawmempool", &poolB)
			if len(poolStock) < len(txIDs) || len(poolB) < len(txIDs) {
				return false
			}
			for _, id := range txIDs {
				if !slices.Contains(poolStock, id) || !slices.Contains(poolB, id) {
					return false
				}
			}
			return true
		})
		relayDur := time.Since(tRelay)

		// 3. Measure AuxPoW block mining on enforcerA and verify all 10 spends were included.
		tMine := time.Now()
		blockHash := mineBlocks(t, enforcerA, 1, 1)[0]
		mineDur := time.Since(tMine)

		var blk struct{ Tx []string }
		enforcerA.must(t, "getblock", &blk, blockHash, 1)
		if len(blk.Tx) != 1+len(txIDs) {
			t.Fatalf("%s: expected %d txs in block, got %d", name, 1+len(txIDs), len(blk.Tx))
		}
		for _, id := range txIDs {
			if !slices.Contains(blk.Tx, id) {
				t.Fatalf("%s: missing tx %s in mined block", name, id)
			}
		}
		var rawBlockHex string
		enforcerA.must(t, "getblock", &rawBlockHex, blockHash, 0)
		blockBytes := len(rawBlockHex) / 2

		// 4. Measure 2-hop P2P block propagation & ConnectBlock on stockRelay and enforcerB.
		tProp := time.Now()
		awaitTip(t, stockRelay, blockHash)
		awaitTip(t, enforcerB, blockHash)
		propDur := time.Since(tProp)

		// Confirm every output is live in enforcerB's UTXO set.
		for i, id := range txIDs {
			checkCoin(t, enforcerB, id, 0, outSpks[i], (benchSlotAmount-benchFee)/benchCoin)
		}

		return workloadMetrics{
			name:            name,
			pqCount:         len(dualIndices),
			legacyCount:     len(legIndices),
			totalTxBytes:    totalBytes,
			blockWireBytes:  blockBytes,
			admitDuration:   admitDur,
			relayDuration:   relayDur,
			mineDuration:    mineDur,
			propDuration:    propDur,
			blockHash:       blockHash,
			txIDs:           txIDs,
			expectedOutSpks: outSpks,
		}
	}

	m0 := runScenario("0pct_pq", []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, nil)
	m50 := runScenario("50pct_pq", []int{10, 11, 12, 13, 14}, []int{0, 1, 2, 3, 4})
	m100 := runScenario("100pct_pq", nil, []int{5, 6, 7, 8, 9, 10, 11, 12, 13, 14})

	// Strict wire-size monotonicity across real mined AuxPoW blocks.
	if !(m0.blockWireBytes < m50.blockWireBytes && m50.blockWireBytes < m100.blockWireBytes) {
		t.Fatalf("expected block wire bytes 0%% (%d) < 50%% (%d) < 100%% (%d)",
			m0.blockWireBytes, m50.blockWireBytes, m100.blockWireBytes)
	}
	if !(m0.totalTxBytes < m50.totalTxBytes && m50.totalTxBytes < m100.totalTxBytes) {
		t.Fatalf("expected tx wire bytes 0%% (%d) < 50%% (%d) < 100%% (%d)",
			m0.totalTxBytes, m50.totalTxBytes, m100.totalTxBytes)
	}

	// Verify multi-tx 100% PQ block disconnect & reconnect parity on enforcerB.
	tReorg := time.Now()
	enforcerB.must(t, "invalidateblock", nil, m100.blockHash)
	awaitTip(t, enforcerB, m50.blockHash)
	for i, id := range m100.txIDs {
		checkCoin(t, enforcerB, id, 0, nil, 0)
		checkCoin(t, enforcerB, fanOutTxID, int(dualUTXOs[5+i].vout), dualUTXOs[5+i].spk, benchSlotAmount/benchCoin)
	}
	enforcerB.must(t, "reconsiderblock", nil, m100.blockHash)
	awaitTip(t, enforcerB, m100.blockHash)
	reorgDur := time.Since(tReorg)
	for i, id := range m100.txIDs {
		checkCoin(t, enforcerB, id, 0, m100.expectedOutSpks[i], (benchSlotAmount-benchFee)/benchCoin)
	}

	for _, m := range []workloadMetrics{m0, m50, m100} {
		avgTx := m.totalTxBytes / benchBatchSize
		t.Logf("MEASURED %s | legacy=%d pq=%d | tx_total=%dB (avg=%dB) | auxpow_block=%dB | admit=%s | relay_2hop=%s | mine=%s | block_prop_2hop=%s",
			m.name, m.legacyCount, m.pqCount, m.totalTxBytes, avgTx, m.blockWireBytes,
			m.admitDuration.Round(time.Millisecond), m.relayDuration.Round(time.Millisecond),
			m.mineDuration.Round(time.Millisecond), m.propDuration.Round(time.Millisecond))
	}
	t.Logf("MEASURED 100pct_pq_reorg | txs=%d | invalidate_and_reconsider=%s | all_utxos_consistent=true",
		len(m100.txIDs), reorgDur.Round(time.Millisecond))

	// Sanity check: all 3 peers converged on the final 100% PQ tip with empty mempools.
	for _, n := range []*node{enforcerA, stockRelay, enforcerB} {
		awaitTip(t, n, m100.blockHash)
		var pool []string
		n.must(t, "getrawmempool", &pool)
		if len(pool) != 0 {
			t.Fatalf("expected empty mempool after 100%% PQ confirmation, got %d txs", len(pool))
		}
	}
	// Ensure no accidental byte-slice mutation across dual outputs.
	if bytes.Equal(m100.expectedOutSpks[0], m100.expectedOutSpks[1]) {
		t.Fatal("expected distinct dual destination scripts")
	}
}
