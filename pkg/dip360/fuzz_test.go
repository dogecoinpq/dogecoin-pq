package dip360

import (
	"errors"
	"testing"
)

func FuzzVerifyTransaction(f *testing.F) {
	raw, coins, _ := readInterop(f)
	f.Add(byte(ProposedV3), raw)
	f.Add(byte(OriginalV2), raw)
	f.Add(byte(ProposedV3), raw[:len(raw)-1])
	f.Add(byte(ProposedV3), []byte{2, 0, 0, 0, 0, 1, 0xfd, 0xff, 0xff})
	f.Add(byte(ProposedV3), []byte{2, 0, 0, 0, 0, 1, 0xff})
	f.Add(byte(ProposedV3), []byte{})

	f.Fuzz(func(t *testing.T, verByte byte, wire []byte) {
		if len(wire) > 64*1024 {
			return
		}
		v := Version(verByte)
		got, err := VerifyTransaction(v, wire, coins, maxWeight, 1000)
		if err != nil {
			if got != (Cost{}) {
				t.Fatalf("VerifyTransaction returned non-zero Cost %+v on error %v", got, err)
			}
			return
		}
		if v != OriginalV2 && v != ProposedV3 {
			t.Fatalf("VerifyTransaction accepted invalid version %d", v)
		}
		if got.Weight == 0 || got.Weight > maxWeight || got.Units == 0 {
			t.Fatalf("unexpected Cost %+v for accepted tx", got)
		}
		// Exact boundary enforcement: 1 WU or 1 unit short must reject.
		if _, err := VerifyTransaction(v, wire, coins, got.Weight-1, got.Units); !errors.Is(err, ErrWeight) {
			t.Fatalf("weight-1=%d: got err=%v, want ErrWeight", got.Weight-1, err)
		}
		if _, err := VerifyTransaction(v, wire, coins, got.Weight, got.Units-1); !errors.Is(err, ErrBudget) {
			t.Fatalf("units-1=%d: got err=%v, want ErrBudget", got.Units-1, err)
		}
	})
}
