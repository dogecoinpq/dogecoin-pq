//go:build linux || darwin

package main

import (
	"bytes"
	"crypto/rand"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "--signer-child", "rotate", "report-lost", "recover-lost", "revoke", "pair", "paired", "export-pin", "provision":
			main()
			return
		}
	}
	os.Exit(m.Run())
}

func isolatedEnv(t *testing.T) []string {
	t.Helper()
	if testing.CoverMode() != "" && os.Getenv("GOCOVERDIR") == "" {
		t.Setenv("GOCOVERDIR", t.TempDir())
	}
	return childEnv()
}

func TestIndependentProcess(t *testing.T) {
	isolatedEnv(t)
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

func TestPersistentSignerProcesses(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dev, reg := t.TempDir(), t.TempDir()
	for _, dir := range []string{dev, reg} {
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	key := make([]byte, 32)
	rand.Read(key)
	env := isolatedEnv(t)
	run := func(ok bool, data []byte, args ...string) ([]byte, string) {
		t.Helper()
		cmd := exec.Command(exe, args...)
		cmd.Env = env
		cmd.Stdin = bytes.NewReader(data)
		var screen bytes.Buffer
		cmd.Stderr = &screen
		out, err := cmd.Output()
		if ok != (err == nil) || (!ok && (len(out) != 0 || strings.Contains(screen.String(), "Simulated display"))) {
			t.Fatalf("unexpected result of %s: %v", args[0], err)
		}
		return out, strings.TrimSpace(screen.String())
	}
	pin, fp := run(true, key, "provision", dev)
	if len(fp) != 64 || len(pin) == 0 {
		t.Fatal("missing pin")
	}
	again, fp2 := run(true, key, "export-pin", dev)
	if !bytes.Equal(pin, again) || fp != fp2 {
		t.Fatal("identity changed on restart")
	}
	run(false, key, "paired", "approve", dev, reg, fp)
	run(false, append(bytes.Clone(pin), pin...), "pair", reg, fp)
	run(false, pin, "pair", reg, strings.Repeat("0", 64))
	run(true, pin, "pair", reg, fp)
	other := t.TempDir()
	if err := os.Chmod(other, 0700); err != nil {
		t.Fatal(err)
	}
	run(false, key, "provision", dev)
	run(true, key, "provision", other)
	run(false, key, "paired", "approve", other, reg, fp)
	wrong := make([]byte, 32)
	rand.Read(wrong)
	run(false, wrong, "paired", "approve", dev, reg, fp)
	run(false, key[:31], "paired", "approve", dev, reg, fp)
	for _, mode := range []string{"approve", "decline", "approve"} {
		out, screen := run(true, key, "paired", mode, dev, reg, fp)
		if strings.Count(screen, "Simulated display") != 1 || !bytes.Contains(out, []byte("Independent signer: "+mode)) || bytes.Contains(out, []byte("response bytes=0")) != (mode == "decline") {
			t.Fatal("bad paired response")
		}
	}
	replacement := t.TempDir()
	if err := os.Chmod(replacement, 0700); err != nil {
		t.Fatal(err)
	}
	newPin, newFP := run(true, wrong, "provision", replacement)
	run(false, key, "rotate", replacement, reg, fp, newFP)
	run(false, wrong, "rotate", replacement, reg, fp, fp)
	run(true, key, "paired", "approve", dev, reg, fp)
	output, display := run(true, wrong, "rotate", replacement, reg, strings.ToUpper(fp), strings.ToUpper(newFP))
	if !bytes.Contains(output, []byte("Previous device revoked")) || display != "" {
		t.Fatal("unexpected rotation output")
	}
	run(true, wrong, "rotate", replacement, reg, fp, newFP)
	run(false, key, "paired", "approve", dev, reg, fp)
	run(false, pin, "pair", reg, fp)
	run(true, wrong, "paired", "approve", replacement, reg, newFP)
	run(true, nil, "revoke", reg, newFP)
	run(false, wrong, "rotate", replacement, reg, fp, newFP)
	run(false, newPin, "pair", reg, newFP)
	run(false, wrong, "paired", "approve", replacement, reg, newFP)
	lossRegistry := t.TempDir()
	if err := os.Chmod(lossRegistry, 0700); err != nil {
		t.Fatal(err)
	}
	run(true, pin, "pair", lossRegistry, fp)
	run(false, wrong, "recover-lost", replacement, lossRegistry, fp, newFP)
	run(true, nil, "report-lost", lossRegistry, fp)
	run(false, key, "paired", "approve", dev, lossRegistry, fp)
	run(false, key, "recover-lost", replacement, lossRegistry, fp, newFP)
	run(true, wrong, "recover-lost", replacement, lossRegistry, fp, newFP)
	run(true, wrong, "paired", "approve", replacement, lossRegistry, newFP)
	run(false, key, "paired", "approve", dev, lossRegistry, fp)
	run(true, nil, "revoke", reg, fp)
	run(false, key, "paired", "approve", dev, reg, fp)
	run(false, pin, "pair", reg, fp)
}

func TestInvalidKeyInput(t *testing.T) {
	for _, n := range []int{0, 31, 33, 512} {
		if _, err := wrappingKey(bytes.NewReader(make([]byte, n))); err == nil {
			t.Fatal("invalid wrapping key accepted")
		}
	}
	if exportPin("export-pin", "", nil, nil, nil) == nil {
		t.Fatal("silent fallback to ephemeral identity")
	}
}
