// Package bench measures real PQC keygen/sign/verify latency and estimates
// Dogecoin 1 MB legacy vs. DIP-PQ-0003 8 MB PQ-weight block throughput.
package bench

import (
	"time"

	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

const (
	// DogecoinLegacyMaxBlockBytes is Dogecoin Core's current 1 MB block limit.
	DogecoinLegacyMaxBlockBytes = 1_000_000
	// DIP0003MaxBlockWeightWU is the proposed 8,000,000 WU block weight budget (DIP-PQ-0003).
	DIP0003MaxBlockWeightWU = 8_000_000
	// DIP0003MaxBlockPQSigOps is the per-block PQ SigOps DoS cap (DIP-PQ-0003).
	DIP0003MaxBlockPQSigOps = 4_000
	// DogecoinBlockIntervalSec is Dogecoin's 60-second target block interval.
	DogecoinBlockIntervalSec = 60.0
	// BaseTxOverheadBytes approximates a 1-in, 2-out Dogecoin transaction without pubkey/sig.
	BaseTxOverheadBytes = 120
	// PQWitnessEntryOverheadBytes is entry_type(1) + alg_id(1) + sighash(1) + varints(~6).
	PQWitnessEntryOverheadBytes = 9
)

// Result summarizes measured CPU cost and Dogecoin block impact for one algorithm.
type Result struct {
	Name               string  `json:"name"`
	Standard           string  `json:"standard"`
	PubKeyBytes        int     `json:"pubkey_bytes"`
	SigBytes           int     `json:"sig_bytes"`
	EstTxBytes         int     `json:"est_tx_bytes"`
	Legacy1MBTxBlock   int     `json:"legacy_1mb_tx_per_block"`
	Legacy1MBTPS       float64 `json:"legacy_1mb_tps"`
	PQWeight8MBTxBlock int     `json:"pq_8mb_tx_per_block"`
	PQWeight8MBTPS     float64 `json:"pq_8mb_tps"`
	Exceeds520BPush    bool    `json:"exceeds_520b_script_limit"`
	KeyGenMs           float64 `json:"keygen_ms"`
	SignMs             float64 `json:"sign_ms"`
	VerifyMs           float64 `json:"verify_ms"`
}

// Run benchmarks all supported PQC schemes and includes the legacy secp256k1 reference row.
func Run(iterations int) ([]Result, error) {
	if iterations <= 0 {
		iterations = 5
	}
	msg := []byte("dogecoin-pq block capacity benchmark sighash 32B")
	ctx := []byte(pqc.DefaultContext)

	// Reference baseline: legacy secp256k1 (33B compressed pubkey + ~72B DER sig)
	ecdsaTx := BaseTxOverheadBytes + 33 + 72
	ecdsaPerBlock := DogecoinLegacyMaxBlockBytes / ecdsaTx
	out := []Result{{
		Name:               "secp256k1 (Legacy)",
		Standard:           "ECDSA (Vulnerable)",
		PubKeyBytes:        33,
		SigBytes:           72,
		EstTxBytes:         ecdsaTx,
		Legacy1MBTxBlock:   ecdsaPerBlock,
		Legacy1MBTPS:       float64(ecdsaPerBlock) / DogecoinBlockIntervalSec,
		PQWeight8MBTxBlock: ecdsaPerBlock, // Legacy base capped at 1 MB
		PQWeight8MBTPS:     float64(ecdsaPerBlock) / DogecoinBlockIntervalSec,
		Exceeds520BPush:    false,
	}}

	for _, alg := range pqc.Supported() {
		spec, err := pqc.SpecOf(alg)
		if err != nil {
			return nil, err
		}
		iters := iterations
		if alg == pqc.AlgSLHDSASHA2128s && iters > 2 {
			// SLH-DSA-128s signing is intentionally slow (cold-storage profile).
			iters = 2
		}

		var kp *pqc.KeyPair
		t0 := time.Now()
		for i := 0; i < iters; i++ {
			kp, err = pqc.GenerateKey(alg)
			if err != nil {
				return nil, err
			}
		}
		keygenMs := float64(time.Since(t0).Microseconds()) / 1000.0 / float64(iters)

		var sig []byte
		t1 := time.Now()
		for i := 0; i < iters; i++ {
			sig, err = pqc.Sign(alg, kp.PrivateKey, msg, ctx)
			if err != nil {
				return nil, err
			}
		}
		signMs := float64(time.Since(t1).Microseconds()) / 1000.0 / float64(iters)

		t2 := time.Now()
		for i := 0; i < iters; i++ {
			ok, err := pqc.Verify(alg, kp.PublicKey, msg, sig, ctx)
			if err != nil || !ok {
				return nil, pqc.ErrInvalidSignature
			}
		}
		verifyMs := float64(time.Since(t2).Microseconds()) / 1000.0 / float64(iters)

		txBytes := BaseTxOverheadBytes + spec.PubKeyBytes + spec.SigBytes
		perBlockLegacy := DogecoinLegacyMaxBlockBytes / txBytes

		// DIP-PQ-0003: Weight = 4*BaseBytes + 1*PQWitnessBytes, also bounded by MAX_BLOCK_PQ_SIGOPS
		txWeight := 4*BaseTxOverheadBytes + (PQWitnessEntryOverheadBytes + spec.PubKeyBytes + spec.SigBytes)
		perBlockByWeight := DIP0003MaxBlockWeightWU / txWeight
		perBlockBySigOps := DIP0003MaxBlockPQSigOps / spec.SigOpsWeight
		perBlockPQ := perBlockByWeight
		if perBlockBySigOps < perBlockPQ {
			perBlockPQ = perBlockBySigOps
		}

		out = append(out, Result{
			Name:               spec.Name,
			Standard:           spec.Standard,
			PubKeyBytes:        spec.PubKeyBytes,
			SigBytes:           spec.SigBytes,
			EstTxBytes:         txBytes,
			Legacy1MBTxBlock:   perBlockLegacy,
			Legacy1MBTPS:       float64(perBlockLegacy) / DogecoinBlockIntervalSec,
			PQWeight8MBTxBlock: perBlockPQ,
			PQWeight8MBTPS:     float64(perBlockPQ) / DogecoinBlockIntervalSec,
			Exceeds520BPush:    spec.PubKeyBytes > 520 || spec.SigBytes > 520,
			KeyGenMs:           keygenMs,
			SignMs:             signMs,
			VerifyMs:           verifyMs,
		})
	}
	return out, nil
}
