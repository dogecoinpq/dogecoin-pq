// Command device-sim exercises a simulated Regtest hardware signer and
// host in memory or separate processes. It accepts no wallet files, spending keys or transaction data.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"time"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/hd"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
	"github.com/dogecoinpq/dogecoin-pq/pkg/psbtpq"
	"github.com/dogecoinpq/dogecoin-pq/pkg/recovery"
	"github.com/dogecoinpq/dogecoin-pq/pkg/txv3"
)

func main() {
	if len(os.Args) > 2 {
		if err := control(os.Args[1:], os.Stdout, os.Stderr); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: device-sim approve|decline|wrong-pin or device-sim process approve|decline|revoke\n  device-sim provision|export-pin <device-dir> < wrapping-key\n  device-sim pair <registry-dir> <fingerprint> < public-pin\n  device-sim paired approve|decline <device-dir> <registry-dir> <fingerprint> < wrapping-key\n  device-sim report-lost <registry-dir> <old-fingerprint>\n  device-sim rotate|recover-lost <new-device-dir> <registry-dir> <old-fingerprint> <new-fingerprint> < new-wrapping-key\n  device-sim revoke <registry-dir> <fingerprint>")
		os.Exit(2)
	}
	if err := simulate(os.Args[1], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

const alg = pqc.AlgHybridSecp256k1MLDSA44
const network = address.Regtest

func program(k *pqc.KeyPair) ([]byte, error) {
	defer clear(k.PrivateKey)
	hash, err := address.PubKeyHash(alg, k.PublicKey)
	if err != nil {
		return nil, err
	}
	return txv3.P2PQHScriptPubKey(alg, hash)
}

func fixture() (*recovery.MultiWallet, map[psbtpq.OutpointID]txv3.TxOut, []byte, error) {
	plan := recovery.Plan{Network: network, Profile: recovery.P2PQH, Algorithm: alg, Account: 7, Counts: [3]uint32{1, 1, 1}}
	wallet, blob, k, err := recovery.Generate(plan)
	if err != nil {
		return nil, nil, nil, err
	}
	defer wallet.Close()
	defer clear(blob)
	defer clear(k)
	source := recovery.AccountSource{Snapshot: blob, Key: k, State: recovery.AccountState{Plan: plan, Next: [3]uint32{1, 1}}}
	backup, recoveryKey, err := recovery.PackMulti([]recovery.AccountSource{source}, network)
	if err != nil {
		return nil, nil, nil, err
	}
	defer clear(backup)
	defer clear(recoveryKey)
	_, fund, err := wallet.P2PQHKey(hd.ChangeExternal, 0)
	if err != nil {
		return nil, nil, nil, err
	}
	coin, err := program(fund)
	if err != nil {
		return nil, nil, nil, err
	}
	fp, err := psbtpq.AccountFingerprint(network, alg, plan.Account, fund.PublicKey)
	if err != nil {
		return nil, nil, nil, err
	}
	_, change, err := wallet.P2PQHKey(hd.ChangeInternal, 0)
	if err != nil {
		return nil, nil, nil, err
	}
	back, err := program(change)
	if err != nil {
		return nil, nil, nil, err
	}
	recipient, err := pqc.GenerateKey(alg)
	if err != nil {
		return nil, nil, nil, err
	}
	pay, err := program(recipient)
	if err != nil {
		return nil, nil, nil, err
	}
	var id psbtpq.OutpointID
	if _, err := rand.Read(id.TxID[:]); err != nil {
		return nil, nil, nil, err
	}
	// Construct the trusted table locally before encoding the host envelope.
	prev := txv3.TxOut{ValueKoinu: 500000000, ScriptPubKey: coin}
	trusted := map[psbtpq.OutpointID]txv3.TxOut{id: prev}
	tx := &txv3.Tx{Version: 3, Inputs: []txv3.TxIn{{PrevTxID: id.TxID, Sequence: 0xffffffff}},
		Outputs: []txv3.TxOut{{ValueKoinu: 300000000, ScriptPubKey: pay}, {ValueKoinu: 190000000, ScriptPubKey: back}}}
	env, err := psbtpq.New(network, tx, []txv3.TxOut{prev})
	if err != nil {
		return nil, nil, nil, err
	}
	path := hd.Path{Network: network, Algorithm: alg, Account: plan.Account}
	in, err := psbtpq.OriginFromHDPath(fp, path)
	if err != nil {
		return nil, nil, nil, err
	}
	path.Change = hd.ChangeInternal
	out, err := psbtpq.OriginFromHDPath(fp, path)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := env.SetInputOrigin(0, in); err != nil {
		return nil, nil, nil, err
	}
	if err := env.SetOutputChangeOrigin(1, out); err != nil {
		return nil, nil, nil, err
	}
	wire, err := env.MarshalBinary()
	if err != nil {
		return nil, nil, nil, err
	}
	set, err := recovery.RestoreMulti(backup, recoveryKey, network)
	if err != nil {
		return nil, nil, nil, err
	}
	return set, trusted, wire, nil
}

func display(w io.Writer, r psbtpq.DeviceReview) bool {
	s := r.Summary
	if len(s.Inputs) != len(r.Paths) {
		return false
	}
	if _, err := fmt.Fprintf(w, "Simulated display network=%s fee_koinu=%d\n", s.Network, s.FeeKoinu); err != nil {
		return false
	}
	for i, in := range s.Inputs {
		id := in.PrevTxID
		slices.Reverse(id[:])
		p := r.Paths[i]
		if _, err := fmt.Fprintf(w, "Input %s:%d %s koinu=%d account=%d branch=%d index=%d scope=%s\n", hex.EncodeToString(id[:]), in.PrevVout, in.Address, in.ValueKoinu, p.Account, p.Change, p.Index, in.SigHashScopeLabel); err != nil {
			return false
		}
	}
	for _, out := range s.Outputs {
		if _, err := fmt.Fprintf(w, "Output %s koinu=%d verified_change=%t\n", out.Address, out.ValueKoinu, out.ChangeVerified); err != nil {
			return false
		}
	}
	return true
}

func simulate(scenario string, w io.Writer) error {
	if scenario != "approve" && scenario != "decline" && scenario != "wrong-pin" {
		return errors.New("unknown simulator scenario")
	}
	id, pin, err := psbtpq.NewSimulatorIdentity()
	if err != nil {
		return err
	}
	defer id.Close()
	set, coins, wire, err := fixture()
	if err != nil {
		return err
	}
	defer set.Close()
	if scenario == "wrong-pin" {
		pin.MLDSA44[0] ^= 1
	}
	host, device := net.Pipe()
	deadline := time.Now().Add(15 * time.Second)
	done := make(chan error, 1)
	displayed := false
	go func() {
		done <- id.ServeAuthenticated(device, deadline, set, coins, func(r psbtpq.DeviceReview) bool {
			displayed = display(w, r)
			return displayed && scenario == "approve"
		})
	}()
	reply, hostErr := psbtpq.ExchangeAuthenticated(host, deadline, pin, wire)
	deviceErr := <-done
	switch scenario {
	case "approve":
		if hostErr == nil && deviceErr == nil && displayed && len(reply) > 0 {
			_, err = fmt.Fprintf(w, "Authenticated device, verified signed envelope (%d bytes)\n", len(reply))
			return err
		}
	case "decline":
		if displayed && errors.Is(hostErr, psbtpq.ErrDeclined) && errors.Is(deviceErr, psbtpq.ErrDeclined) && reply == nil {
			_, err = fmt.Fprintln(w, "Declined on device, no signed response")
			return err
		}
	case "wrong-pin":
		if !displayed && errors.Is(hostErr, psbtpq.ErrAuthentication) && reply == nil {
			_, err = fmt.Fprintln(w, "Unpaired identity rejected before transaction review")
			return err
		}
	}
	return fmt.Errorf("unexpected simulator result (host %v, device %v)", hostErr, deviceErr)
}
