package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestOfflineCommand(t *testing.T) {
	data, e := os.ReadFile("../../pkg/p2mr/testdata/spend-a.txt")
	if e != nil {
		t.Fatal(e)
	}
	s := string(data)
	rows := strings.Split(s, "\n")
	a := "address dcrt1zusyg6j7z3329677pde8j5aueffa47apj8kwh9j4y5tmuxzm7k29qq6x7v5"
	for in, part := range map[string]string{s: "policies A, units 2650, fee 10000000", a: "5220e4088d4bc28c545d7bc1"} {
		var b bytes.Buffer
		if e := run(strings.NewReader(in), &b); e != nil || !strings.Contains(b.String(), part) {
			t.Fatal(e)
		}
	}
	for _, in := range []string{"", a + "\nmore", a + "q", rows[0], s + rows[1], s + "\n", s + "not-a-coin", strings.Replace(s, "120 ", "119 ", 1), strings.Repeat("0", 900000)} {
		var b bytes.Buffer
		if e := run(strings.NewReader(in), &b); e == nil || b.Len() != 0 {
			t.Fatal("unexpected success")
		}
	}
}
