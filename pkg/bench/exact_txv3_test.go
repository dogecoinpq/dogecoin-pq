package bench

import (
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
	"github.com/dogecoinpq/dogecoin-pq/pkg/txv3"
)

func TestMeasureExactTxV3MatchesRealSerializationAndBudgets(t *testing.T) {
	rows, err := MeasureExactTxV3()
	if err != nil {
		t.Fatalf("MeasureExactTxV3: %v", err)
	}
	if len(rows) != len(pqc.Supported()) {
		t.Fatalf("got %d rows, want %d", len(rows), len(pqc.Supported()))
	}

	// Exact 1-input (empty scriptSig), 2-output (36B P2PQH each) stripped base size:
	//   4 (version) + 1 (inCount) + 41 (in0) + 1 (outCount) + 2*(8+1+36) (outs) + 4 (locktime) = 141 bytes
	const wantBaseBytes = 141

	for _, r := range rows {
		if r.BaseBytes != wantBaseBytes {
			t.Errorf("%s: BaseBytes = %d, want %d", r.Name, r.BaseBytes, wantBaseBytes)
		}
		if r.WeightWU != 4*r.BaseBytes+r.WitnessBytes {
			t.Errorf("%s: WeightWU=%d != 4*%d + %d", r.Name, r.WeightWU, r.BaseBytes, r.WitnessBytes)
		}
		if r.MaxTxPer8MWUBlock <= 0 {
			t.Errorf("%s: non-positive MaxTxPer8MWUBlock=%d", r.Name, r.MaxTxPer8MWUBlock)
		}
		// Exact block totals for MaxTxPer8MWUBlock MUST stay within all 3 DIP-PQ-0003 caps,
		// and MaxTxPer8MWUBlock+1 MUST exceed at least one cap.
		totalWeight := r.CoinbaseWeightWU + r.MaxTxPer8MWUBlock*r.WeightWU
		totalBase := r.CoinbaseBaseBytes + r.MaxTxPer8MWUBlock*r.BaseBytes
		totalSigOps := r.MaxTxPer8MWUBlock * r.PQSigOps
		if totalWeight > txv3.MaxBlockWeight || totalBase > txv3.MaxBlockBaseBytes || totalSigOps > txv3.MaxBlockPQSigOps {
			t.Errorf("%s: max block exceeds DIP-PQ-0003 caps (w=%d b=%d so=%d)", r.Name, totalWeight, totalBase, totalSigOps)
		}
		overWeight := r.CoinbaseWeightWU + (r.MaxTxPer8MWUBlock+1)*r.WeightWU
		overBase := r.CoinbaseBaseBytes + (r.MaxTxPer8MWUBlock+1)*r.BaseBytes
		overSigOps := (r.MaxTxPer8MWUBlock + 1) * r.PQSigOps
		if overWeight <= txv3.MaxBlockWeight && overBase <= txv3.MaxBlockBaseBytes && overSigOps <= txv3.MaxBlockPQSigOps {
			t.Errorf("%s: MaxTxPer8MWUBlock=%d is not tight", r.Name, r.MaxTxPer8MWUBlock)
		}
		t.Logf("alg=%s base=%dB witness=%dB full=%dB weight=%dWU(delta_vs_model=%+dWU) sigops=%d max_tx=%d(%s) wire=%.2fMB tps=%.2f",
			r.Name, r.BaseBytes, r.WitnessBytes, r.FullWireBytes, r.WeightWU, r.ModelWeightDeltaWU,
			r.PQSigOps, r.MaxTxPer8MWUBlock, r.LimitingResource, float64(r.MaxBlockFullWireBytes)/(1024*1024), r.MaxTPS60s)
	}
}
