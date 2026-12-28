package bench

import "testing"

func TestRunBenchmarkIncludesAllSchemes(t *testing.T) {
	rows, err := Run(1)
	if err != nil {
		t.Fatalf("bench.Run(1): %v", err)
	}
	// Legacy secp256k1 + Hybrid-0x11 + ML-DSA-44 + ML-DSA-65 + SLH-DSA-128s
	if len(rows) != 5 {
		t.Fatalf("got %d rows, want 5", len(rows))
	}
	for _, r := range rows {
		if r.EstTxBytes <= 0 || r.Legacy1MBTxBlock <= 0 || r.PQWeight8MBTxBlock <= 0 {
			t.Fatalf("invalid capacity stats for %s: %+v", r.Name, r)
		}
		if r.Name != "secp256k1 (Legacy)" && !r.Exceeds520BPush {
			t.Fatalf("expected %s to exceed 520B script push limit", r.Name)
		}
	}
}
