package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestSimulator(t *testing.T) {
	for _, s := range []string{"approve", "decline", "wrong-pin"} {
		t.Run(s, func(t *testing.T) {
			var buf bytes.Buffer
			if err := simulate(s, &buf); err != nil {
				t.Fatal(err)
			}
			out := buf.String()
			if s == "wrong-pin" {
				if strings.Contains(out, "rdq1") || strings.Contains(out, "koinu") {
					t.Fatal("unexpected display")
				}
			} else if !strings.Contains(out, "fee_koinu=10000000") || !strings.Contains(out, "koinu=190000000 verified_change=true") || !strings.Contains(out, "koinu=300000000 verified_change=false") {
				t.Fatal("incomplete display")
			}
		})
	}
}
