package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
	"github.com/dogecoinpq/dogecoin-pq/pkg/recovery"
)

func TestMessageCLI(t *testing.T) {
	dir := t.TempDir()
	snapshot := filepath.Join(dir, "synthetic.backup")
	msg := filepath.Join(dir, "challenge")
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	p := recovery.Plan{Network: address.Regtest, Profile: recovery.P2PQH, Algorithm: pqc.AlgHybridSecp256k1MLDSA44, Account: 7, Counts: [3]uint32{2, 1}}
	w, blob, key, err := recovery.Generate(p)
	check(err)
	defer clear(key)
	addr, kp, err := w.P2PQHKey(0, 1)
	check(err)
	clear(kp.PrivateKey)
	w.Close()
	v2, k2, err := recovery.PackMulti([]recovery.AccountSource{{Snapshot: blob, Key: key, State: recovery.AccountState{Plan: p}}}, p.Network)
	check(err)
	defer clear(k2)
	common := []string{"-net", "rdq", "-addr", addr, "-message-file", msg}
	args := append(common, "-account", "7", "-index", "1", "-snapshot", snapshot)
	for _, tc := range []struct{ blob, key []byte }{{blob, key}, {v2, k2}} {
		check(os.WriteFile(snapshot, tc.blob, 0600))
		check(os.WriteFile(msg, []byte("test\x00\n"), 0600))
		var proof, result bytes.Buffer
		check(messageCommand(true, args, bytes.NewReader(tc.key), &proof))
		check(messageCommand(false, common, bytes.NewReader(proof.Bytes()), &result))
		if result.String() != "{\"message_signature_valid\":true,\"chain_state_checked\":false}\n" {
			t.Fatal("unexpected claim")
		}
		body := bytes.TrimSuffix(proof.Bytes(), []byte("\n"))
		for _, ending := range []string{"", "\r\n"} {
			result.Reset()
			check(messageCommand(false, common, bytes.NewReader(append(bytes.Clone(body), ending...)), &result))
		}
		for _, ending := range []string{"\r", "\n\n", " "} {
			result.Reset()
			if messageCommand(false, common, bytes.NewReader(append(bytes.Clone(body), ending...)), &result) == nil || result.Len() != 0 {
				t.Fatal("noncanonical line ending accepted")
			}
		}
		for _, bad := range [][]byte{nil, make([]byte, 32), tc.key[:31], append(bytes.Clone(tc.key), 0)} {
			result.Reset()
			if messageCommand(true, args, bytes.NewReader(bad), &result) == nil || result.Len() != 0 {
				t.Fatal("invalid key")
			}
		}
		for _, badArgs := range [][]string{append(args, "-account", "8"), append(args, "-index", "0"), append(args, "-net", "dq"), append(args, "-index", "4294967296")} {
			result.Reset()
			if messageCommand(true, badArgs, bytes.NewReader(tc.key), &result) == nil || result.Len() != 0 {
				t.Fatal("invalid selection")
			}
		}
		for _, bad := range [][]byte{[]byte("not base64"), append(bytes.Clone(proof.Bytes()), '\n'), make([]byte, 12000)} {
			result.Reset()
			if messageCommand(false, common, bytes.NewReader(bad), &result) == nil || result.Len() != 0 {
				t.Fatal("invalid proof")
			}
		}
		check(os.WriteFile(msg, []byte("test\x00"), 0600))
		if messageCommand(false, common, bytes.NewReader(proof.Bytes()), &result) == nil {
			t.Fatal("message changed")
		}
	}
}
