//go:build linux || darwin

package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && (os.Args[1] == "--signer-child" || os.Args[1] == "revoke") {
		main()
		return
	}
	os.Exit(m.Run())
}

func TestIndependentProcess(t *testing.T) {
	for _, scenario := range []string{"approve", "decline", "revoke"} {
		t.Run(scenario, func(t *testing.T) {
			var out, screen bytes.Buffer
			if err := control([]string{"process", scenario}, &out, &screen); err != nil {
				t.Fatal(err)
			}
			if strings.Count(screen.String(), "Simulated display") != 1 || !strings.Contains(screen.String(), "verified_change=true") ||
				strings.Contains(out.String(), "rdq1") || !strings.Contains(out.String(), "Independent signer: "+scenario) ||
				(strings.Contains(out.String(), "response bytes=0") != (scenario == "decline")) {
				t.Fatal("unexpected simulated host or display")
			}
			if scenario == "revoke" && !strings.Contains(out.String(), "reconnect blocked before TLS") {
				t.Fatal("missing revocation")
			}
		})
	}
}
