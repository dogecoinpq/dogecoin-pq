package regtest

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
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
	stressCoin       = int64(100_000_000)
	stressSlotAmount = int64(2_000) * stressCoin
	stressFee        = int64(1) * stressCoin
	stressTxCount    = 200 // 200 * ~3,992 B ≈ 798 KB > Core 1.14.9 default 750 KB block-template cap
	stressRegtestVer = byte(0x6f)
)

func stressBase58Check(version byte, payload []byte) string {
	const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	data := make([]byte, 0, 1+len(payload)+4)
	data = append(data, version)
	data = append(data, payload...)
	chk := hash256(data)
	data = append(data, chk[:4]...)

	num := new(big.Int).SetBytes(data)
	base := big.NewInt(58)
	mod := new(big.Int)
	var out []byte
	for num.Sign() > 0 {
		num.DivMod(num, base, mod)
		out = append(out, alphabet[mod.Int64()])
	}
	for _, b := range data {
		if b != 0 {
			break
		}
		out = append(out, alphabet[0])
	}
	slices.Reverse(out)
	return string(out)
}

func stressCompactSize(dst []byte, n uint64) []byte {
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

func stressP2PKHScript(pub33 []byte) []byte {
	h := audit.Hash160(pub33)
	spk := make([]byte, 0, 25)
	spk = append(spk, 0x76, 0xa9, 20)
	spk = append(spk, h[:]...)
	spk = append(spk, 0x88, 0xac)
	return spk
}

func stressDualScript(ec *secp256k1.PrivateKey, pq *pqc.KeyPair) ([]byte, error) {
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

type stressTxOut struct {
	value  int64
	script []byte
}

func stressEncodeTxV2(prevTxID [32]byte, prevVout uint32, scriptSig []byte, outs []stressTxOut) []byte {
	le := binary.LittleEndian
	b := le.AppendUint32(nil, 2)
	b = append(b, 1)
	b = append(b, prevTxID[:]...)
	b = le.AppendUint32(b, prevVout)
	b = stressCompactSize(b, uint64(len(scriptSig)))
	b = append(b, scriptSig...)
	b = le.AppendUint32(b, 0xffffffff)
	b = stressCompactSize(b, uint64(len(outs)))
	for _, out := range outs {
		b = le.AppendUint64(b, uint64(out.value))
		b = stressCompactSize(b, uint64(len(out.script)))
		b = append(b, out.script...)
	}
	return le.AppendUint32(b, 0)
}

func stressSignLegacy(prevTxID [32]byte, prevVout uint32, ec *secp256k1.PrivateKey, prevSpk []byte, outs []stressTxOut) []byte {
	le := binary.LittleEndian
	digest := hash256(le.AppendUint32(stressEncodeTxV2(prevTxID, prevVout, prevSpk, outs), 1))
	sig := append(ecdsa.Sign(ec, digest[:]).Serialize(), 1)
	pub := ec.PubKey().SerializeCompressed()
	scriptSig := make([]byte, 0, 1+len(sig)+1+len(pub))
	scriptSig = append(scriptSig, byte(len(sig)))
	scriptSig = append(scriptSig, sig...)
	scriptSig = append(scriptSig, byte(len(pub)))
	scriptSig = append(scriptSig, pub...)
	return stressEncodeTxV2(prevTxID, prevVout, scriptSig, outs)
}

func stressSignDual(t *testing.T, prevTxID [32]byte, prevVout uint32, prevAmount int64, ec *secp256k1.PrivateKey, pq *pqc.KeyPair, prevSpk, destSpk []byte, outAmount int64) []byte {
	t.Helper()
	le := binary.LittleEndian
	outs := []stressTxOut{{value: outAmount, script: destSpk}}
	legacy := hash256(le.AppendUint32(stressEncodeTxV2(prevTxID, prevVout, prevSpk, outs), 1))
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
	return stressEncodeTxV2(prevTxID, prevVout, scriptSig, outs)
}

func TestStressHelpers(t *testing.T) {
	ec, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer ec.Zero()
	h := audit.Hash160(ec.PubKey().SerializeCompressed())
	addr := stressBase58Check(stressRegtestVer, h[:])
	if len(addr) < 26 || (addr[0] != 'm' && addr[0] != 'n') {
		t.Fatalf("unexpected regtest address %q", addr)
	}
	pq, err := pqc.GenerateKey(pqc.AlgMLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(pq.PrivateKey)
	spk, err := stressDualScript(ec, pq)
	if err != nil || len(spk) != 68 {
		t.Fatalf("unexpected dual script len=%d err=%v", len(spk), err)
	}
	tx := stressSignDual(t, [32]byte{9}, 199, stressSlotAmount, ec, pq, spk, spk, stressSlotAmount-stressFee)
	if len(tx) < 3950 || len(tx) > 4100 {
		t.Fatalf("unexpected dual tx wire size %d", len(tx))
	}
}

type chainTelemetry struct {
	SizeOnDisk      int64
	UTXOSetBytes    int64
	UTXOCount       int64
	TxCount         int64
	TotalAmountDOGE string
}

func readChainTelemetry(t *testing.T, n *node) chainTelemetry {
	t.Helper()
	var chain struct {
		SizeOnDisk int64 `json:"size_on_disk"`
	}
	n.must(t, "getblockchaininfo", &chain)
	var utxo struct {
		Transactions    int64       `json:"transactions"`
		TxOuts          int64       `json:"txouts"`
		BytesSerialized int64       `json:"bytes_serialized"`
		TotalAmount     json.Number `json:"total_amount"`
	}
	n.must(t, "gettxoutsetinfo", &utxo)
	return chainTelemetry{
		SizeOnDisk:      chain.SizeOnDisk,
		UTXOSetBytes:    utxo.BytesSerialized,
		UTXOCount:       utxo.TxOuts,
		TxCount:         utxo.Transactions,
		TotalAmountDOGE: utxo.TotalAmount.String(),
	}
}

// TestDualSaturatedBlockTelemetry exercises Dogecoin Core 1.14.9's default
// block-template saturation ceiling (750 KB DEFAULT_BLOCK_MAX_SIZE / 1 MB consensus cap)
// with 200 independent dual-signature (ECDSA + ML-DSA-44) transactions (~798 KB total):
//   - Measures real mempool admission throughput (tx/s) across 200 dual spends
//   - Proves real block-template saturation & spillover into a second AuxPoW block
//   - Measures 2-hop P2P block propagation & ConnectBlock verification across an
//     unmodified stock Core 1.14.9 relay to a second enforcing peer
//   - Records real on-disk block storage growth (size_on_disk) and UTXO set bytes
//   - Verifies full invalidateblock + reconsiderblock reorg of the saturated block
func TestDualSaturatedBlockTelemetry(t *testing.T) {
	patched := os.Getenv("DOGECOIND_PQ")
	if patched == "" {
		t.Skip("set DOGECOIND_PQ and DOGECOIND to run saturated-block telemetry")
	}
	stockBin := os.Getenv("DOGECOIND")
	if stockBin == "" {
		t.Fatal("DOGECOIND must point to the stock Dogecoin Core 1.14.9 daemon")
	}

	enforcerA := startNode(t, patched, options{pq: true, dual: true, listen: true})
	stockRelay := startNode(t, stockBin, options{listen: true})
	enforcerB := startNode(t, patched, options{pq: true, dual: true, listen: true})

	// 1. Fund a disposable P2PKH coinbase on enforcerA and mature it past AuxPoW height.
	fundKey, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer fundKey.Zero()
	fundPub := fundKey.PubKey().SerializeCompressed()
	fundHash := audit.Hash160(fundPub)
	fundAddr := stressBase58Check(stressRegtestVer, fundHash[:])
	fundSpk := stressP2PKHScript(fundPub)

	var first []string
	enforcerA.must(t, "generatetoaddress", &first, 1, fundAddr, 1000000, 0)
	var firstBlk struct{ Tx []string }
	enforcerA.must(t, "getblock", &firstBlk, first[0], 1)
	coinbaseWireID := wireID(t, firstBlk.Tx[0])

	mineBlocks(t, enforcerA, 18, 0)
	mineBlocks(t, enforcerA, 42, 1)

	// 2. Fan out 200 independent dual-signature UTXOs in a single funding block (~15.5 KB tx).
	type slot struct {
		vout uint32
		ec   *secp256k1.PrivateKey
		pq   *pqc.KeyPair
		spk  []byte
		dest []byte
	}
	slots := make([]slot, stressTxCount)
	fanOut := make([]stressTxOut, 0, stressTxCount+1)

	tGen := time.Now()
	for i := 0; i < stressTxCount; i++ {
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
		spk, err := stressDualScript(ec, pq)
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
		destSpk, err := stressDualScript(destEC, destPQ)
		if err != nil {
			t.Fatal(err)
		}
		slots[i] = slot{vout: uint32(i), ec: ec, pq: pq, spk: spk, dest: destSpk}
		fanOut = append(fanOut, stressTxOut{value: stressSlotAmount, script: spk})
	}
	fanOutChange := fixtureAmount - int64(stressTxCount)*stressSlotAmount - 10*stressCoin
	fanOut = append(fanOut, stressTxOut{value: fanOutChange, script: fundSpk})
	genDur := time.Since(tGen)

	fanOutRaw := stressSignLegacy(coinbaseWireID, 0, fundKey, fundSpk, fanOut)
	var fanOutTxID string
	enforcerA.must(t, "sendrawtransaction", &fanOutTxID, hex.EncodeToString(fanOutRaw))
	fanOutBlock := mineBlocks(t, enforcerA, 1, 1)[0]
	fanOutWireID := wireID(t, fanOutTxID)

	// Connect 3-node loopback P2P chain (enforcerA <-> stockRelay <-> enforcerB) and sync.
	stockRelay.must(t, "addnode", nil, enforcerA.peer, "onetry")
	awaitTip(t, stockRelay, fanOutBlock)
	enforcerB.must(t, "addnode", nil, stockRelay.peer, "onetry")
	awaitTip(t, enforcerB, fanOutBlock)

	beforeTel := readChainTelemetry(t, enforcerB)

	// 3. Pre-sign all 200 dual-signature spends in Go and measure admission into enforcerA.
	tSign := time.Now()
	signedHex := make([]string, stressTxCount)
	totalSpendWireBytes := 0
	for i, s := range slots {
		raw := stressSignDual(t, fanOutWireID, s.vout, stressSlotAmount, s.ec, s.pq, s.spk, s.dest, stressSlotAmount-stressFee)
		totalSpendWireBytes += len(raw)
		signedHex[i] = hex.EncodeToString(raw)
	}
	signDur := time.Since(tSign)

	txIDs := make([]string, stressTxCount)
	tAdmit := time.Now()
	for i, h := range signedHex {
		enforcerA.must(t, "sendrawtransaction", &txIDs[i], h)
	}
	admitDur := time.Since(tAdmit)

	// 4. Mine AuxPoW blocks on enforcerA until all 200 dual spends confirm.
	//    Block 1 saturates Core 1.14.9's default 750 KB template limit; block 2 drains spillover.
	var minedBlocks []string
	var blockTxCounts []int
	var blockBytes []int
	tMine := time.Now()
	for len(minedBlocks) < 5 {
		var pool []string
		enforcerA.must(t, "getrawmempool", &pool)
		if len(pool) == 0 {
			break
		}
		h := mineBlocks(t, enforcerA, 1, 1)[0]
		var blk struct{ Tx []string }
		enforcerA.must(t, "getblock", &blk, h, 1)
		var rawHex string
		enforcerA.must(t, "getblock", &rawHex, h, 0)
		minedBlocks = append(minedBlocks, h)
		blockTxCounts = append(blockTxCounts, len(blk.Tx)-1) // exclude coinbase
		blockBytes = append(blockBytes, len(rawHex)/2)
	}
	mineDur := time.Since(tMine)

	if len(minedBlocks) < 2 {
		t.Fatalf("expected 200 dual txs (~%d B) to saturate block 1 and spill into block 2, got %d block(s): counts=%v bytes=%v",
			totalSpendWireBytes, len(minedBlocks), blockTxCounts, blockBytes)
	}
	totalConfirmed := 0
	for _, c := range blockTxCounts {
		totalConfirmed += c
	}
	if totalConfirmed != stressTxCount {
		t.Fatalf("expected %d confirmed dual txs across %d blocks, got %d (per-block=%v)",
			stressTxCount, len(minedBlocks), totalConfirmed, blockTxCounts)
	}
	if blockBytes[0] < 700_000 || blockBytes[0] > 1_000_000 {
		t.Fatalf("unexpected saturated block 1 wire size: %d B (expected 700KB..1MB)", blockBytes[0])
	}

	// 5. Measure 2-hop P2P propagation & ConnectBlock verification across stockRelay -> enforcerB.
	finalTip := minedBlocks[len(minedBlocks)-1]
	tProp := time.Now()
	awaitTip(t, stockRelay, finalTip)
	awaitTip(t, enforcerB, finalTip)
	propDur := time.Since(tProp)

	afterTel := readChainTelemetry(t, enforcerB)
	diskDelta := afterTel.SizeOnDisk - beforeTel.SizeOnDisk
	if diskDelta < int64(totalSpendWireBytes) {
		t.Fatalf("expected on-disk growth >= %d B, got %d B", totalSpendWireBytes, diskDelta)
	}

	// Spot-check first, middle, and last confirmed dual outputs on both stockRelay and enforcerB.
	for _, idx := range []int{0, stressTxCount / 2, stressTxCount - 1} {
		for _, n := range []*node{stockRelay, enforcerB} {
			checkCoin(t, n, txIDs[idx], 0, slots[idx].dest, (stressSlotAmount-stressFee)/stressCoin)
		}
	}

	// 6. Disconnect & reconsider the saturated block 1 (reorging all mined blocks) on enforcerB.
	tReorg := time.Now()
	enforcerB.must(t, "invalidateblock", nil, minedBlocks[0])
	awaitTip(t, enforcerB, fanOutBlock)
	checkCoin(t, enforcerB, txIDs[0], 0, nil, 0)
	checkCoin(t, enforcerB, fanOutTxID, 0, slots[0].spk, stressSlotAmount/stressCoin)
	enforcerB.must(t, "reconsiderblock", nil, minedBlocks[0])
	awaitTip(t, enforcerB, finalTip)
	reorgDur := time.Since(tReorg)
	checkCoin(t, enforcerB, txIDs[0], 0, slots[0].dest, (stressSlotAmount-stressFee)/stressCoin)
	checkCoin(t, enforcerB, txIDs[stressTxCount-1], 0, slots[stressTxCount-1].dest, (stressSlotAmount-stressFee)/stressCoin)

	admitTPS := float64(stressTxCount) / admitDur.Seconds()
	t.Logf("SATURATED_TELEMETRY | txs=%d total_tx_wire=%dB | go_keygen=%s go_sign=%s | core_admit=%s (%.1f tx/s) | blocks=%d per_block_txs=%v per_block_bytes=%v mine=%s | prop_2hop_connect=%s | disk_delta=%dB (before=%dB after=%dB) | utxo_bytes_before=%dB after=%dB | reorg_all=%s",
		stressTxCount, totalSpendWireBytes,
		genDur.Round(time.Millisecond), signDur.Round(time.Millisecond),
		admitDur.Round(time.Millisecond), admitTPS,
		len(minedBlocks), blockTxCounts, blockBytes, mineDur.Round(time.Millisecond),
		propDur.Round(time.Millisecond),
		diskDelta, beforeTel.SizeOnDisk, afterTel.SizeOnDisk,
		beforeTel.UTXOSetBytes, afterTel.UTXOSetBytes,
		reorgDur.Round(time.Millisecond))
}
