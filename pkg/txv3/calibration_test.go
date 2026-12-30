package txv3

import (
	"errors"
	"math"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

// The two witness versions discussed in dogecoin/dogecoin#4139 are
// foreign scripts, even if the outer transaction happens to be v3.
func TestDIP360ScriptBoundary(t *testing.T) {
	for _, op := range []byte{0x52, 0x53} {
		script := append([]byte{op, 32}, make([]byte, 32)...)
		if _, _, ok := ParseP2PQHScriptPubKey(script); ok {
			t.Fatal("foreign witness classified as P2PQH")
		}
		tx := &Tx{Version: Version3, Inputs: []TxIn{{PrevTxID: [32]byte{1}}}, Outputs: []TxOut{{ValueKoinu: 1, ScriptPubKey: script}}, Witnesses: []PQWitnessEntry{{Type: WitnessP2PQH}}}
		if err := VerifyAllP2PQHInputs(tx, []TxOut{{ValueKoinu: 2, ScriptPubKey: script}}, address.Regtest); !errors.Is(err, ErrInvalidWitnessEntry) {
			t.Fatalf("foreign witness error = %v", err)
		}
	}
}

type calibrationBatch struct {
	spends        []*Tx
	prevouts      [][]TxOut
	units, weight int
}

func signedBatch(t testing.TB, algorithms []pqc.AlgorithmID) calibrationBatch {
	t.Helper()
	var set calibrationBatch
	nonce := [32]byte{1}
	cb := &Tx{Version: Version3, Inputs: []TxIn{{PrevVout: math.MaxUint32, ScriptSig: []byte{1, 1}, Sequence: math.MaxUint32}},
		Witnesses: []PQWitnessEntry{{Type: WitnessCoinbaseNonce, Nonce: nonce}}}
	ids := [][32]byte{{}}
	for i := 0; i < 8; i++ {
		alg := algorithms[i%len(algorithms)]
		key, err := pqc.GenerateKey(alg)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := address.PubKeyHash(alg, key.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		script, err := P2PQHScriptPubKey(alg, digest)
		if err != nil {
			t.Fatal(err)
		}
		prev := []TxOut{{ValueKoinu: 200000000, ScriptPubKey: script}}
		tx := &Tx{Version: Version3, Inputs: []TxIn{{PrevTxID: [32]byte{byte(i + 1)}, Sequence: math.MaxUint32}},
			Outputs: []TxOut{{ValueKoinu: 100000000, ScriptPubKey: script}}}
		if err := SignP2PQHInput(tx, prev, 0, address.Regtest, SigHashAll, key); err != nil {
			t.Fatal(err)
		}
		id, err := tx.WTxID()
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
		set.prevouts = append(set.prevouts, prev)
		set.spends = append(set.spends, tx)
	}
	cb.Outputs = []TxOut{{ScriptPubKey: BuildCoinbaseCommitmentScript(ComputeWitnessMerkleRoot(ids), nonce)}}
	block := append([]*Tx{cb}, set.spends...)
	if err := ValidateBlockV3(block); err != nil {
		t.Fatal(err)
	}
	for _, tx := range block {
		w, _, _, err := tx.Weight()
		if err != nil {
			t.Fatal(err)
		}
		ops, err := tx.PQSigOps()
		if err != nil {
			t.Fatal(err)
		}
		set.units += ops
		set.weight += w
	}
	return set
}

func (s calibrationBatch) verify() (int, error) {
	for i, tx := range s.spends {
		if err := VerifyAllP2PQHInputs(tx, s.prevouts[i], address.Regtest); err != nil {
			return i, err
		}
	}
	return len(s.spends), nil
}

func TestMixedBlockCalibration(t *testing.T) {
	s := signedBatch(t, pqc.Supported())
	if n, err := s.verify(); err != nil || n != 8 || s.units != 16 {
		t.Fatalf("verified=%d units=%d err=%v", n, s.units, err)
	}
	s.spends[7].Outputs[0].ValueKoinu--
	if n, err := s.verify(); n != 7 || !errors.Is(err, ErrSignatureVerifyFail) {
		t.Fatalf("late rejection at %d: %v", n, err)
	}
}

// Only input checks are timed. The malformed case changes the final
// signed output after setup, so this is not a full block acceptance path.
func BenchmarkBlockInputVerification(b *testing.B) {
	run := func(name string, algorithms []pqc.AlgorithmID) {
		b.Run(name, func(b *testing.B) {
			s := signedBatch(b, algorithms)
			for _, invalid := range []bool{false, true} {
				label := "valid"
				if invalid {
					label = "invalid-last"
					s.spends[7].Outputs[0].ValueKoinu--
				}
				b.Run(label, func(b *testing.B) {
					b.ReportAllocs()
					for b.Loop() {
						n, err := s.verify()
						if invalid {
							if n != 7 || !errors.Is(err, ErrSignatureVerifyFail) {
								b.Fatalf("wrong rejection at %d: %v", n, err)
							}
						} else if n != 8 || err != nil {
							b.Fatalf("verification failed at %d: %v", n, err)
						}
					}
					b.ReportMetric(float64(s.weight), "WU/batch")
					b.ReportMetric(float64(s.units), "units/batch")
					b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/float64(s.units), "ns/unit")
				})
			}
		})
	}
	for _, alg := range pqc.Supported() {
		spec, err := pqc.SpecOf(alg)
		if err != nil {
			b.Fatal(err)
		}
		run(spec.Name, []pqc.AlgorithmID{alg})
	}
	run("mixed", pqc.Supported())
}
