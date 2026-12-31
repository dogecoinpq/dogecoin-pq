//go:build linux || darwin

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/dogecoinpq/dogecoin-pq/pkg/psbtpq"
)

var errProcess = errors.New("device-sim: isolated signer or pairing failed")

// The inherited one-way bootstrap pipe models a trusted pairing step.
// Only public pairing material and a synthetic unsigned envelope cross it.
type bootstrap struct {
	Pin         psbtpq.DevicePin
	Fingerprint string
	Unsigned    []byte
}

func control(args []string, out, screen io.Writer) error {
	if len(args) == 2 && (args[0] == "provision" || args[0] == "export-pin") {
		return exportPin(args[0], args[1], os.Stdin, out, screen)
	}
	if len(args) == 3 && args[0] == "pair" {
		return pair(args[1], args[2], os.Stdin)
	}
	if len(args) == 5 && args[0] == "paired" && args[2] != "" && (args[1] == "approve" || args[1] == "decline") {
		return runSigner(args[1], out, screen, args[2], args[3], args[4], "")
	}
	if len(args) == 5 && (args[0] == "rotate" || args[0] == "recover-lost") && args[1] != "" && args[3] != "" {
		return runSigner(args[0], out, screen, args[1], args[2], args[4], args[3])
	}
	if len(args) == 3 && args[0] == "--signer-child" && args[2] != "" && (args[1] == "approve" || args[1] == "decline" || args[1] == "rotate" || args[1] == "recover-lost") {
		return childSigner(args[1], screen, args[2])
	}
	if len(args) == 3 && args[0] == "report-lost" {
		return psbtpq.PairStore(args[1]).ReportLost(args[2])
	}
	if len(args) == 3 && args[0] == "revoke" {
		return psbtpq.PairStore(args[1]).Revoke(args[2])
	}
	if len(args) != 2 || (args[1] != "approve" && args[1] != "decline" && args[1] != "revoke") {
		return errProcess
	}
	switch args[0] {
	case "process":
		return isolated(args[1], out, screen)
	case "--signer-child":
		return childSigner(args[1], screen, "")
	}
	return errProcess
}

func childSigner(scenario string, screen io.Writer, directory string) error {
	socket := func(fd uintptr) (net.Conn, error) {
		f := os.NewFile(fd, "device-link")
		if f == nil {
			return nil, errProcess
		}
		defer f.Close()
		c, err := net.FileConn(f)
		if err != nil {
			return nil, errProcess
		}
		if _, ok := c.(*net.UnixConn); !ok {
			c.Close()
			return nil, errProcess
		}
		return c, nil
	}
	link, err := socket(3)
	if err != nil {
		return errProcess
	}
	defer link.Close()
	id, pin, err := signerIdentity(directory, os.Stdin)
	if err != nil {
		return err
	}
	defer id.Close()
	if scenario == "rotate" || scenario == "recover-lost" {
		if json.NewEncoder(os.Stdout).Encode(bootstrap{Pin: pin}) != nil || os.Stdout.Close() != nil {
			return errProcess
		}
		return id.ProveIdentity(link, time.Now().Add(15*time.Second))
	}
	wallets, coins, wire, err := fixture()
	if err != nil {
		return err
	}
	defer wallets.Close()
	fingerprint, err := psbtpq.PairFingerprint(pin)
	if err != nil {
		return err
	}
	if json.NewEncoder(os.Stdout).Encode(bootstrap{pin, fingerprint, wire}) != nil || os.Stdout.Close() != nil {
		return errProcess
	}
	deadline := time.Now().Add(15 * time.Second)
	displayed := false
	err = id.ServeAuthenticated(link, deadline, wallets, coins, func(r psbtpq.DeviceReview) bool {
		displayed = display(screen, r)
		return displayed && scenario != "decline"
	})
	if !displayed {
		return errProcess
	}
	if scenario == "decline" && errors.Is(err, psbtpq.ErrDeclined) {
		return nil
	}
	if err != nil || scenario == "decline" {
		return errProcess
	}
	if scenario == "revoke" {
		second, err := socket(4)
		if err != nil {
			return err
		}
		defer second.Close()
		if second.SetReadDeadline(deadline) != nil {
			return errProcess
		}
		// A revoked host record must stop even the first TLS byte.
		var first [1]byte
		if n, err := second.Read(first[:]); n != 0 || err != io.EOF {
			return errProcess
		}
	}
	return nil
}

func socketPair() (net.Conn, *os.File, error) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return nil, nil, errProcess
	}
	syscall.CloseOnExec(fds[0])
	syscall.CloseOnExec(fds[1])
	parent := os.NewFile(uintptr(fds[0]), "host")
	child := os.NewFile(uintptr(fds[1]), "signer")
	defer parent.Close()
	link, err := net.FileConn(parent)
	if err != nil {
		child.Close()
		return nil, nil, errProcess
	}
	return link, child, nil
}

func isolated(scenario string, out, screen io.Writer) error {
	dir, err := os.MkdirTemp("", "dpq-sim-")
	if err != nil {
		return errProcess
	}
	defer os.RemoveAll(dir)
	return runSigner(scenario, out, screen, "", dir, "", "")
}

func runSigner(scenario string, out, screen io.Writer, directory, dir, expected, old string) error {
	if dir == "" || (directory != "" && expected == "") {
		return errProcess
	}
	if directory != "" {
		device, err := os.Stat(directory)
		registry, e := os.Stat(dir)
		if err != nil || e != nil || os.SameFile(device, registry) {
			return errProcess
		}
	}
	exe, err := os.Executable()
	if err != nil {
		return errProcess
	}

	store := psbtpq.PairStore(dir)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "--signer-child", scenario)
	cmd.Env = childEnv()
	cmd.Stderr = screen
	if directory != "" {
		cmd.Args = append(cmd.Args, directory)
		cmd.Stdin = os.Stdin
	}
	var host []net.Conn
	for i := 0; i < 2; i++ {
		if i == 1 && scenario != "revoke" {
			break
		}
		client, child, err := socketPair()
		if err != nil {
			return err
		}
		defer client.Close()
		defer child.Close()
		host = append(host, client)
		cmd.ExtraFiles = append(cmd.ExtraFiles, child)
	}
	pipe, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return errProcess
	}
	for _, f := range cmd.ExtraFiles {
		f.Close()
	}
	// Reap the child even when enrollment, transport or verification fails.
	waited := false
	defer func() {
		if !waited {
			cancel()
			_ = cmd.Wait()
		}
	}()
	raw, err := io.ReadAll(io.LimitReader(pipe, 65537))
	var b bootstrap
	if err != nil || len(raw) > 65536 || json.Unmarshal(raw, &b) != nil {
		return errProcess
	}
	if scenario == "rotate" || scenario == "recover-lost" {
		if directory == "" || old == "" || len(b.Unsigned) != 0 {
			return errProcess
		}
		replace := store.Rotate
		if scenario == "recover-lost" {
			replace = store.RecoverLost
		}
		if err := replace(host[0], time.Now().Add(15*time.Second), old, expected, b.Pin); err != nil {
			return err
		}
		err = cmd.Wait()
		waited = true
		if err != nil {
			return errProcess
		}
		_, err = fmt.Fprintln(out, "Replacement verified and paired. Previous device revoked.")
		return err
	}
	if directory == "" {
		if store.Enroll(b.Pin, b.Fingerprint) != nil {
			return errProcess
		}
		expected = b.Fingerprint
	}
	// A persistent session uses only the pre-enrolled host record.
	deadline := time.Now().Add(15 * time.Second)
	result, err := store.Exchange(host[0], deadline, expected, b.Unsigned)
	if scenario == "decline" {
		if !errors.Is(err, psbtpq.ErrDeclined) || result != nil {
			return errProcess
		}
	} else if err != nil || len(result) == 0 {
		return errProcess
	}
	if scenario == "revoke" {
		// A new host process must be able to revoke using only the public registry.
		revoke := exec.CommandContext(ctx, exe, "revoke", dir, b.Fingerprint)
		revoke.Env = cmd.Env
		if revoke.Run() != nil {
			return errProcess
		}
		retry, err := store.Exchange(host[1], deadline, b.Fingerprint, b.Unsigned)
		if !errors.Is(err, psbtpq.ErrRevoked) || retry != nil || !errors.Is(store.Enroll(b.Pin, b.Fingerprint), psbtpq.ErrRevoked) {
			return errProcess
		}
	}
	err = cmd.Wait()
	waited = true
	if err != nil {
		return errProcess
	}
	var summary bytes.Buffer
	fmt.Fprintf(&summary, "Independent signer: %s, verified response bytes=%d\n", scenario, len(result))
	if scenario == "revoke" {
		fmt.Fprintln(&summary, "Revoked on disk, reconnect blocked before TLS, re-enrollment refused")
	}
	_, err = summary.WriteTo(out)
	return err
}

func childEnv() []string {
	env := []string{"GOMAXPROCS=2"}
	if dir := os.Getenv("GOCOVERDIR"); dir != "" {
		env = append(env, "GOCOVERDIR="+dir)
	}
	return env
}
