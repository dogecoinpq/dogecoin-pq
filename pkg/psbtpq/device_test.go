package psbtpq

import (
	"bytes"
	"errors"
	"maps"
	"testing"
	"testing/iotest"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/hd"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
	"github.com/dogecoinpq/dogecoin-pq/pkg/recovery"
	"github.com/dogecoinpq/dogecoin-pq/pkg/txv3"
)

func TestDeviceSigner(t *testing.T) {
	const net = address.Regtest
	const alg = pqc.AlgHybridSecp256k1MLDSA44
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var sources []recovery.AccountSource
	var inputs, outputs []KeyOrigin
	var prev []txv3.TxOut
	tx := &txv3.Tx{Version: 3}
	for i, acct := range []uint32{7, 41} {
		plan := recovery.Plan{Network: net, Profile: recovery.P2PQH, Algorithm: alg, Account: acct, Counts: [3]uint32{1, 1, 1}}
		w, s, k, err := recovery.Generate(plan)
		check(err)
		defer clear(k)
		sources = append(sources, recovery.AccountSource{Snapshot: s, Key: k, State: recovery.AccountState{Plan: plan, Next: [3]uint32{1, 1}}})
		_, a, err := w.P2PQHKey(0, 0)
		check(err)
		_, c, err := w.P2PQHKey(1, 0)
		check(err)
		clear(a.PrivateKey)
		clear(c.PrivateKey)
		fp, err := AccountFingerprint(net, alg, acct, a.PublicKey)
		check(err)
		p := hd.Path{Network: net, Algorithm: alg, Account: acct}
		in, err := OriginFromHDPath(fp, p)
		check(err)
		inputs = append(inputs, in)
		p.Change = hd.ChangeInternal
		out, err := OriginFromHDPath(fp, p)
		check(err)
		outputs = append(outputs, out)
		prev = append(prev, txv3.TxOut{ValueKoinu: 100000000, ScriptPubKey: mustP2PQHScript(t, a)})
		tx.Inputs = append(tx.Inputs, txv3.TxIn{PrevTxID: [32]byte{byte(i + 1)}, Sequence: 0xffffffff})
		tx.Outputs = append(tx.Outputs, txv3.TxOut{ValueKoinu: int64((i + 1) * 10000000), ScriptPubKey: mustP2PQHScript(t, c)})
		w.Close()
	}
	recipient, err := pqc.GenerateKey(alg)
	check(err)
	clear(recipient.PrivateKey)
	tx.Outputs = append(tx.Outputs, txv3.TxOut{ValueKoinu: 160000000, ScriptPubKey: mustP2PQHScript(t, recipient)})
	blob, key, err := recovery.PackMulti(sources, net)
	check(err)
	defer clear(key)
	for _, s := range sources {
		clear(s.Key)
		clear(s.Snapshot)
	}
	e, err := New(net, tx, prev)
	check(err)
	for i := range inputs {
		check(e.SetInputOrigin(i, inputs[i]))
		check(e.SetOutputChangeOrigin(i, outputs[i]))
	}
	wire, err := e.MarshalBinary()
	check(err)
	e, err = UnmarshalBinary(wire)
	check(err)
	if e.Network != net {
		t.Fatal("unexpected network")
	}
	set, err := recovery.RestoreMulti(blob, key, net)
	check(err)
	defer set.Close()
	trusted := make(map[OutpointID]txv3.TxOut)
	for i, in := range tx.Inputs {
		trusted[OutpointID{in.PrevTxID, in.PrevVout}] = prev[i]
	}
	t.Run("Transport", func(t *testing.T) { testDeviceExchange(t, wire, set, trusted) })
	t.Run("RevokeDuringApproval", func(t *testing.T) { testRevokedApproval(t, wire, set, trusted) })
	t.Run("RestoredAfterLoss", func(t *testing.T) {
		signed := signAfterLoss(t, wire, func() *recovery.MultiWallet {
			accounts, e := recovery.RestoreMulti(blob, key, net)
			if e != nil {
				t.Fatal(e)
			}
			return accounts
		}, trusted)
		env, e := UnmarshalBinary(signed)
		if e != nil {
			t.Fatal(e)
		}
		final, e := env.Finalize()
		if e != nil || txv3.VerifyAllP2PQHInputs(final, prev, net) != nil {
			t.Fatal("invalid recovered signatures")
		}
	})
	var expected int
	signed, err := SignOnDevice(iotest.OneByteReader(bytes.NewReader(wire)), net, set, trusted, func(r DeviceReview) bool {
		sum := r.Summary
		if sum.FeeKoinu != 10000000 || sum.ExternalOutputKoinu != 160000000 || sum.VerifiedChangeKoinu != 30000000 ||
			sum.Outputs[2].Address == "" || sum.Outputs[2].ChangeVerified || r.Paths[1].Account != 41 || r.ChangePaths[0].Account != 7 {
			t.Fatal("display mismatch")
		}
		expected = r.ResponseBytes
		// A display can retain or edit its own copy, never the signing request.
		r.Paths[0].Account = 123
		sum.Outputs[2].ValueKoinu = 0
		return true
	})
	check(err)
	if len(signed) != expected {
		t.Fatal("response size")
	}
	final, err := UnmarshalBinary(signed)
	check(err)
	done, err := final.Finalize()
	check(err)
	check(txv3.VerifyAllP2PQHInputs(done, prev, net))
	if done.Outputs[2].ValueKoinu != 160000000 {
		t.Fatal("display mutated transaction")
	}
	if result, err := SignOnDevice(bytes.NewReader(wire), net, set, trusted, func(DeviceReview) bool { return false }); result != nil || !errors.Is(err, ErrDeclined) {
		t.Fatal("denial ignored")
	}
	reject := func(b []byte, n address.Network, utxos map[OutpointID]txv3.TxOut) {
		t.Helper()
		result, err := SignOnDevice(bytes.NewReader(b), n, set, utxos, func(DeviceReview) bool { t.Fatal("invalid request reached display"); return true })
		if err == nil || result != nil {
			t.Fatal("invalid request signed")
		}
	}
	reject(wire, address.Mainnet, trusted)
	reject(wire, net, nil)
	reject(wire[:len(wire)-1], net, trusted)
	reject(signed, net, trusted)
	reject(make([]byte, DeviceMaxBytes+1), net, trusted)
	for _, coin := range []txv3.TxOut{{ValueKoinu: 1, ScriptPubKey: prev[0].ScriptPubKey}, prev[1]} {
		other := maps.Clone(trusted)
		other[OutpointID{TxID: tx.Inputs[0].PrevTxID}] = coin
		reject(wire, net, other)
	}
	for _, inputs := range []bool{true, false} {
		b := e.Clone()
		if inputs {
			for len(b.Inputs) <= DeviceMaxInputs {
				b.Inputs = append(b.Inputs, b.Inputs[0])
				b.tx.Inputs = append(b.tx.Inputs, b.tx.Inputs[0])
			}
		} else {
			for len(b.Outputs) <= DeviceMaxOutputs {
				b.Outputs = append(b.Outputs, OutputRecord{})
				b.tx.Outputs = append(b.tx.Outputs, txv3.TxOut{ScriptPubKey: prev[0].ScriptPubKey})
			}
		}
		raw, err := b.MarshalBinary()
		check(err)
		result, err := SignOnDevice(bytes.NewReader(raw), net, set, trusted, func(DeviceReview) bool { t.Fatal("oversized display"); return true })
		if result != nil || !errors.Is(err, ErrBoundsExceeded) {
			t.Fatal("row limit")
		}
	}
	for _, edit := range []func(*Envelope){
		func(b *Envelope) { b.tx.Inputs[0].ScriptSig = []byte{0x51} },
		func(b *Envelope) {
			// Account 41 owns valid internal change but spends no input here.
			b.tx.Inputs = b.tx.Inputs[:1]
			b.Inputs = b.Inputs[:1]
			b.tx.Outputs[2].ValueKoinu = 60000000
		},
		func(b *Envelope) { b.Inputs[1].Origin = nil },
		func(b *Envelope) { b.Inputs[0].Origin.MasterFingerprint[0] ^= 1 },
		func(b *Envelope) { b.Inputs[0].Origin = b.Inputs[1].Origin },
		func(b *Envelope) { b.Inputs[0].SigHashType = txv3.SigHashSingle },
		func(b *Envelope) { b.Inputs[0].SigHashType = txv3.SigHashAllAnyoneCanPay },
		func(b *Envelope) { b.Inputs[0].SigHashType = txv3.SigHashSingleAnyoneCanPay },
		func(b *Envelope) { b.tx.LockTime = 1 },
		func(b *Envelope) { b.tx.Inputs[1].Sequence = 1 },
		func(b *Envelope) { b.tx.Outputs[2].ScriptPubKey = makeLegacyP2PKHScript(3) },
		func(b *Envelope) { b.Outputs[2].ChangeOrigin = b.Outputs[0].ChangeOrigin },
		func(b *Envelope) {
			b.Outputs[0].ChangeOrigin = b.Inputs[0].Origin
			b.tx.Outputs[0].ScriptPubKey = prev[0].ScriptPubKey
		},
		func(b *Envelope) { b.tx.Inputs[1] = b.tx.Inputs[0]; b.Inputs[1] = b.Inputs[0] },
	} {
		b := e.Clone()
		edit(b)
		raw, err := b.MarshalBinary()
		check(err)
		reject(raw, net, trusted)
	}
	set.Close()
	reject(wire, net, trusted)
}

// Eight SLH-DSA signatures alone exceed this profile's response budget.
// The signer must refuse the request before asking for confirmation.
func TestDeviceResponseBudget(t *testing.T) {
	const alg = pqc.AlgSLHDSASHA2128s
	const net = address.Regtest
	plan := recovery.Plan{Network: net, Algorithm: alg, Profile: recovery.P2PQH, Counts: [3]uint32{1}}
	w, blob, k, err := recovery.Generate(plan)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(k)
	_, kp, err := w.P2PQHKey(0, 0)
	w.Close()
	if err != nil {
		t.Fatal(err)
	}
	clear(kp.PrivateKey)
	b, key, err := recovery.PackMulti([]recovery.AccountSource{{Snapshot: blob, Key: k, State: recovery.AccountState{Plan: plan}}}, net)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	set, err := recovery.RestoreMulti(b, key, net)
	if err != nil {
		t.Fatal(err)
	}
	defer set.Close()
	fp, err := AccountFingerprint(net, alg, 0, kp.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	origin, err := OriginFromHDPath(fp, hd.Path{Network: net, Algorithm: alg})
	if err != nil {
		t.Fatal(err)
	}
	coin := txv3.TxOut{ValueKoinu: 100, ScriptPubKey: mustP2PQHScript(t, kp)}
	tx := &txv3.Tx{Version: 3, Outputs: []txv3.TxOut{coin}}
	trusted := make(map[OutpointID]txv3.TxOut)
	var prev []txv3.TxOut
	for i := 0; i < DeviceMaxInputs; i++ {
		id := [32]byte{byte(i + 1)}
		tx.Inputs = append(tx.Inputs, txv3.TxIn{PrevTxID: id, Sequence: 0xffffffff})
		prev = append(prev, coin)
		trusted[OutpointID{TxID: id}] = coin
	}
	e, err := New(net, tx, prev)
	if err != nil {
		t.Fatal(err)
	}
	for i := range prev {
		if err := e.SetInputOrigin(i, origin); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := e.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	out, err := SignOnDevice(bytes.NewReader(raw), net, set, trusted, func(DeviceReview) bool { t.Fatal("oversized response approved"); return true })
	if out != nil || !errors.Is(err, ErrBoundsExceeded) {
		t.Fatal("response limit")
	}
}
