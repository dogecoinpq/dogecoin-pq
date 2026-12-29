package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/hd"
	"github.com/dogecoinpq/dogecoin-pq/pkg/message"
	"github.com/dogecoinpq/dogecoin-pq/pkg/recovery"
)

func readMessageFile(name string, limit int64) ([]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, errors.New("cannot open message or snapshot file")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(b) == 0 || int64(len(b)) > limit {
		return nil, errors.New("invalid file length or read error")
	}
	return b, nil
}

func messageCommand(sign bool, args []string, in io.Reader, out io.Writer) error {
	fs := flag.NewFlagSet("message", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	net := fs.String("net", "", "expected network")
	addr := fs.String("addr", "", "expected P2PQH address")
	path := fs.String("message-file", "", "exact message bytes")
	var snapshot string
	var account, index uint64
	if sign {
		fs.StringVar(&snapshot, "snapshot", "", "encrypted account backup")
		fs.Uint64Var(&account, "account", 0, "account number")
		fs.Uint64Var(&index, "index", 0, "external slot")
	}
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *net == "" || *path == "" || *addr == "" || account > math.MaxUint32 || index > math.MaxUint32 {
		return errors.New("invalid message command arguments")
	}
	n := address.Network(*net)
	d, err := address.DecodeP2PQH(*addr)
	if err != nil || d.Network != n {
		return message.ErrMessage
	}
	msg, err := readMessageFile(*path, message.MaxMessageBytes)
	if err != nil {
		return err
	}
	if !sign {
		limit := base64.StdEncoding.EncodedLen(message.MaxProofBytes)
		line, err := io.ReadAll(io.LimitReader(in, int64(limit+3)))
		if err != nil || len(line) > limit+2 {
			return message.ErrProof
		}
		if bytes.HasSuffix(line, []byte("\n")) {
			line = bytes.TrimSuffix(line[:len(line)-1], []byte("\r"))
		}
		proof, err := base64.StdEncoding.Strict().DecodeString(string(line))
		if err != nil || base64.StdEncoding.EncodeToString(proof) != string(line) {
			return message.ErrProof
		}
		if err := message.Verify(n, *addr, msg, proof); err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, `{"message_signature_valid":true,"chain_state_checked":false}`)
		return err
	}
	// Bound reads before opening the envelope. The v2 limit also covers v1.
	const maxSnapshotBytes = 33 + 63*recovery.MaxAccounts
	blob, err := readMessageFile(snapshot, maxSnapshotBytes)
	if err != nil {
		return err
	}
	// Raw recovery key via a private pipe only. Do not accept a key flag.
	var key [33]byte
	defer clear(key[:])
	count, err := io.ReadFull(in, key[:])
	if count != 32 || err != io.ErrUnexpectedEOF {
		return recovery.ErrBackup
	}
	var w *recovery.Wallet
	if bytes.HasPrefix(blob, []byte("DPQB\x02")) {
		set, err := recovery.RestoreMulti(blob, key[:32], n)
		if err != nil {
			return err
		}
		defer set.Close()
		w, err = set.Lookup(recovery.P2PQH, d.Algorithm, uint32(account))
		if err != nil {
			return err
		}
	} else {
		w, err = recovery.Restore(blob, key[:32], n)
		if err != nil {
			return err
		}
		defer w.Close()
		p := w.Plan()
		if p.Profile != recovery.P2PQH || p.Algorithm != d.Algorithm || p.Account != uint32(account) {
			return recovery.ErrPlan
		}
	}
	clear(key[:])
	_, kp, err := w.P2PQHKey(hd.ChangeExternal, uint32(index))
	if err != nil {
		return err
	}
	defer clear(kp.PrivateKey)
	proof, err := message.Sign(n, *addr, msg, kp)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, base64.StdEncoding.EncodeToString(proof))
	return err
}
