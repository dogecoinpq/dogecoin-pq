//go:build dip360regtest

// No production CLI, wallet, discovery or RPC startup.
package main

import (
	"fmt"
	"os"

	"dogego/node"
)

func main() {
	if err := node.RunDIP360Regtest(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
