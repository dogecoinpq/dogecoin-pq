//go:build dip360regtest

package main

import (
	"os"
	"os/exec"
	"runtime/debug"
	"testing"
)

func TestPeerHeapPolicy(t *testing.T) {
	if os.Getenv("DIP360_HEAP_CHILD") == "1" {
		before := debug.SetMemoryLimit(-1)
		tuneHeap()
		if debug.SetMemoryLimit(-1) != before {
			t.Fatal("changed target")
		}
		want := 100
		switch os.Getenv("DIP360_WANT") {
		case "normal":
		case "tight":
			want = 40
		case "custom":
			want = 80
		case "off":
			want = -1
		default:
			t.Fatal("unknown scenario")
		}
		if got := debug.SetGCPercent(want); got != want {
			t.Fatalf("got %d, want %d", got, want)
		}
		return
	}
	for _, tc := range []struct{ limit, gc, want string }{
		{"", "", "normal"}, {"off", "", "normal"}, {"301989889B", "", "normal"},
		{"288MiB", "100", "normal"}, {"384MiB", "", "normal"}, {"289MiB", "", "normal"},
		{"288MiB", "", "tight"}, {"256MiB", "", "tight"}, {"288MiB", "80", "custom"}, {"256MiB", "off", "off"},
	} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestPeerHeapPolicy$")
		cmd.Env = []string{"DIP360_HEAP_CHILD=1", "DIP360_WANT=" + tc.want}
		if tc.limit != "" {
			cmd.Env = append(cmd.Env, "GOMEMLIMIT="+tc.limit)
		}
		if tc.gc != "" {
			cmd.Env = append(cmd.Env, "GOGC="+tc.gc)
		}
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%+v: %v %s", tc, err, b)
		}
	}
}
