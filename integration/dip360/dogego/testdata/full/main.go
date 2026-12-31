//go:build dip360regtest

// No production CLI, wallet, discovery or RPC startup.
package main

import (
	"fmt"
	"os"
	"runtime/debug"

	"dogego/node"
)

// Keep this policy in the dedicated peer process, never in the node
// package. A soft runtime limit alone can leave too much transient heap
// between collection cycles while a large stream is being sealed.
func tuneHeap() {
	if _, explicit := os.LookupEnv("GOGC"); !explicit && debug.SetMemoryLimit(-1) <= 288<<20 {
		debug.SetGCPercent(40)
	}
}

func main() {
	tuneHeap()
	if err := node.RunDIP360Regtest(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
