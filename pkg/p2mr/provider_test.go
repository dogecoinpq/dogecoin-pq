//go:build !p2mrinterop

package p2mr

import (
	"errors"
	"testing"
)

// These negative cases contain no valid signatures. Check that the
// default build stops at the missing provider for every PQ policy.
func TestMissingProviders(t *testing.T) {
	raw, point, coin := sample(t)
	tx, err := parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		suites []byte
		depth  int
		units  int64
	}{
		{[]byte{shrincsID}, 0, 750},
		{[]byte{shrincsID}, 1, 200},
		{[]byte{shrincsID}, 255, 200},
		{[]byte{falconID}, 0, 350},
		{[]byte{shrincsID, falconID}, 0, 1100},
		{[]byte{falconID, shrincsID}, 0, 0},
	} {
		body := []byte{0, byte(len(tc.suites))}
		stack := [][]byte{nil}
		for _, suite := range tc.suites {
			item := make([]byte, 1+1793+1280)
			if suite == shrincsID {
				size := map[int]int{0: 5777, 1: 548, 255: 4619}[tc.depth]
				item = make([]byte, 1+48+size)
				item[49] = byte(255 - tc.depth)
			}
			c, _, err := shape(suite, item)
			if err != nil {
				t.Fatal(err)
			}
			body = append(body, suite, 1, 1)
			body = append(body, c.commitment[:]...)
			stack = append(stack, item)
		}
		tx.inputs[0].witness = append(stack, body, []byte{0xd3})
		check := func(want error) {
			t.Helper()
			root := tagged("TapLeaf", field([]byte{0xd2}, body))
			coin.Script = append([]byte{0x52, 32}, root[:]...)
			if want == ErrProvider {
				policy, e := decodeSpend(tx.inputs[0].witness, root[:])
				if e != nil || policy.units != tc.units {
					t.Fatal(tc, e, policy.units)
				}
			}
			got, e := VerifyRegtest(tx.encode(true), map[OutPoint]Coin{point: coin}, 120)
			if !errors.Is(e, want) || got.Policies != nil || got.Units != 0 || got.FeeKoinu != 0 {
				t.Fatal(tc, got, e, want)
			}
		}
		if tc.units == 0 {
			check(ErrPolicy)
			continue
		}
		check(ErrProvider)
		for _, i := range []int{0, 1, 3, 4} {
			body[i] ^= 1
			check(ErrPolicy)
			body[i] ^= 1
		}
	}
}
