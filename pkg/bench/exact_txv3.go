package bench

import (
	"math"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
	"github.com/dogecoinpq/dogecoin-pq/pkg/txv3"
)

// ExactTxV3Result captures exact serialized byte, weight, and block-fit metrics
// for a real signed 1-input, 2-output native P2PQH DIP-PQ-0003 Tx v3 transaction,
// accounting for a v3 coinbase transaction carrying a 0xFE witness nonce and
// 38-byte "dpqw" commitment output.
type ExactTxV3Result struct {
	Algorithm             pqc.AlgorithmID `json:"alg_id"`
	Name                  string          `json:"name"`
	BaseBytes             int             `json:"base_bytes"`
	FullWireBytes         int             `json:"full_wire_bytes"`
	WitnessBytes          int             `json:"witness_bytes"`
	WeightWU              int             `json:"weight_wu"`
	PQSigOps              int             `json:"pq_sigops"`
	CoinbaseBaseBytes     int             `json:"coinbase_base_bytes"`
	CoinbaseWeightWU      int             `json:"coinbase_weight_wu"`
	MaxTxPer8MWUBlock     int             `json:"max_tx_per_8m_wu_block"`
	LimitingResource      string          `json:"limiting_resource"`
	MaxBlockFullWireBytes int             `json:"max_block_full_wire_bytes"`
	MaxTPS60s             float64         `json:"max_tps_60s"`
	ModelWeightDeltaWU    int             `json:"model_weight_delta_wu"`
}

func makeReferenceCoinbase() (*txv3.Tx, error) {
	// Representative v3 coinbase: 1 null-outpoint input with BIP-34 height scriptSig,
	// 1 P2PKH reward output (25B), 1 38-byte "dpqw" OP_RETURN commitment output,
	// and a single 0xFE 32-byte witness nonce.
	p2pkhReward := make([]byte, 25)
	p2pkhReward[0], p2pkhReward[1], p2pkhReward[2] = 0x76, 0xa9, 0x14
	p2pkhReward[23], p2pkhReward[24] = 0x88, 0xac
	commitScript := txv3.BuildCoinbaseCommitmentScript([32]byte{}, [32]byte{0x42})
	return &txv3.Tx{
		Version: txv3.Version3,
		Inputs: []txv3.TxIn{{
			PrevTxID:  [32]byte{},
			PrevVout:  math.MaxUint32,
			ScriptSig: []byte{0x03, 0x00, 0x50, 0x00}, // 4-byte height push
			Sequence:  0xffffffff,
		}},
		Outputs: []txv3.TxOut{
			{ValueKoinu: 1_000_000_000_000, ScriptPubKey: p2pkhReward},
			{ValueKoinu: 0, ScriptPubKey: commitScript},
		},
		Witnesses: []txv3.PQWitnessEntry{{
			Type:  txv3.WitnessCoinbaseNonce,
			Nonce: [32]byte{0x42},
		}},
	}, nil
}

// MeasureExactTxV3 signs a real 1-input, 2-output native P2PQH DIP-PQ-0003 Tx v3
// for every supported algorithm and computes exact wire bytes, WU, and block
// capacity after reserving space for a v3 coinbase with a dpqw commitment.
//
// Note: This models transaction payload and coinbase weight only; it does not
// include the 80-byte block header, transaction-count CompactSize, AuxPoW
// headers, P2P relay framing, or disk/UTXO overhead.
func MeasureExactTxV3() ([]ExactTxV3Result, error) {
	cb, err := makeReferenceCoinbase()
	if err != nil {
		return nil, err
	}
	cbWeight, cbBase, cbFull, err := cb.Weight()
	if err != nil {
		return nil, err
	}

	algs := pqc.Supported()
	out := make([]ExactTxV3Result, 0, len(algs))
	for _, alg := range algs {
		spec, err := pqc.SpecOf(alg)
		if err != nil {
			return nil, err
		}
		kp, err := pqc.GenerateKey(alg)
		if err != nil {
			return nil, err
		}
		pkHash, err := address.PubKeyHash(alg, kp.PublicKey)
		if err != nil {
			clear(kp.PrivateKey)
			return nil, err
		}
		spk, err := txv3.P2PQHScriptPubKey(alg, pkHash)
		if err != nil {
			clear(kp.PrivateKey)
			return nil, err
		}
		prevouts := []txv3.TxOut{{ValueKoinu: 500_000_000, ScriptPubKey: spk}}
		tx := &txv3.Tx{
			Version: txv3.Version3,
			Inputs:  []txv3.TxIn{{PrevTxID: [32]byte{0x01}, PrevVout: 0, Sequence: 0xffffffff}},
			Outputs: []txv3.TxOut{
				{ValueKoinu: 300_000_000, ScriptPubKey: spk},
				{ValueKoinu: 199_000_000, ScriptPubKey: spk},
			},
			LockTime: 0,
		}
		err = txv3.SignP2PQHInput(tx, prevouts, 0, address.Mainnet, txv3.SigHashAll, kp)
		clear(kp.PrivateKey)
		if err != nil {
			return nil, err
		}
		if err := txv3.VerifyP2PQHInput(tx, prevouts, 0, address.Mainnet); err != nil {
			return nil, err
		}

		weight, baseBytes, fullBytes, err := tx.Weight()
		if err != nil {
			return nil, err
		}
		sigOps, err := tx.PQSigOps()
		if err != nil {
			return nil, err
		}

		byWeight := (txv3.MaxBlockWeight - cbWeight) / weight
		byBase := (txv3.MaxBlockBaseBytes - cbBase) / baseBytes
		bySigOps := txv3.MaxBlockPQSigOps / sigOps

		maxTx := byWeight
		limiting := "weight_wu"
		if byBase < maxTx {
			maxTx = byBase
			limiting = "base_bytes"
		}
		if bySigOps < maxTx {
			maxTx = bySigOps
			limiting = "pq_sigops"
		}

		modelWeight := 4*BaseTxOverheadBytes + (PQWitnessEntryOverheadBytes + spec.PubKeyBytes + spec.SigBytes)
		out = append(out, ExactTxV3Result{
			Algorithm:             alg,
			Name:                  spec.Name,
			BaseBytes:             baseBytes,
			FullWireBytes:         fullBytes,
			WitnessBytes:          fullBytes - baseBytes,
			WeightWU:              weight,
			PQSigOps:              sigOps,
			CoinbaseBaseBytes:     cbBase,
			CoinbaseWeightWU:      cbWeight,
			MaxTxPer8MWUBlock:     maxTx,
			LimitingResource:      limiting,
			MaxBlockFullWireBytes: cbFull + maxTx*fullBytes,
			MaxTPS60s:             float64(maxTx) / DogecoinBlockIntervalSec,
			ModelWeightDeltaWU:    weight - modelWeight,
		})
	}
	return out, nil
}
