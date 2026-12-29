package psbtpq

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"io"
	"math"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/hd"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
	"github.com/dogecoinpq/dogecoin-pq/pkg/recovery"
	"github.com/dogecoinpq/dogecoin-pq/pkg/txv3"
)

// This strict signer profile bounds transport sizes, not total Go heap use.
const (
	DeviceMaxBytes   = 48 << 10
	DeviceMaxInputs  = 8
	DeviceMaxOutputs = 16
)

var (
	ErrDevicePolicy = errors.New("psbtpq: unsupported or untrusted device request")
	ErrDeclined     = errors.New("psbtpq: confirmation declined")
)

// OutpointID uses the internal wire order for the transaction ID.
type OutpointID struct {
	TxID  [32]byte
	Index uint32
}

// DeviceReview is detached from the signing envelope. The trusted display
// must present the network, all input and output rows, verified change and fee.
// Paths contains the source account and slot for each input, in wire order.
type DeviceReview struct {
	Summary       Summary
	Paths         []hd.Path
	ChangePaths   map[int]hd.Path
	ResponseBytes int
}

// SignOnDevice reads one unsigned binary envelope up to EOF. The expected
// network, wallets, trusted UTXOs and display callback must be local to the
// signer. Never populate trusted from the request. No signature is produced
// until every row passes review and the user approves the complete request.
func SignOnDevice(src io.Reader, network address.Network, wallets *recovery.MultiWallet,
	trusted map[OutpointID]txv3.TxOut, confirm func(DeviceReview) bool) ([]byte, error) {
	if src == nil || wallets == nil || confirm == nil {
		return nil, ErrDevicePolicy
	}
	wire, err := io.ReadAll(io.LimitReader(src, DeviceMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(wire) > DeviceMaxBytes {
		return nil, ErrBoundsExceeded
	}
	e, err := UnmarshalBinary(wire)
	if err != nil {
		return nil, err
	}
	if e.Network != network || e.tx.LockTime != 0 {
		return nil, ErrDevicePolicy
	}
	if len(e.Inputs) > DeviceMaxInputs || len(e.Outputs) > DeviceMaxOutputs {
		return nil, ErrBoundsExceeded
	}
	size := len(wire)
	seen := make(map[OutpointID]bool)
	for i, in := range e.Inputs {
		txin := e.tx.Inputs[i]
		id := OutpointID{txin.PrevTxID, txin.PrevVout}
		coin, ok := trusted[id]
		alg, _, pq := txv3.ParseP2PQHScriptPubKey(in.Prevout.ScriptPubKey)
		if !ok || seen[id] || !pq || len(txin.ScriptSig) != 0 || txin.IsCoinbaseOutPoint() || txin.Sequence != math.MaxUint32 ||
			in.SigHashType != txv3.SigHashAll || in.PartialSig != nil || in.Origin == nil ||
			coin.ValueKoinu != in.Prevout.ValueKoinu || !bytes.Equal(coin.ScriptPubKey, in.Prevout.ScriptPubKey) {
			return nil, ErrDevicePolicy
		}
		seen[id] = true
		spec, err := pqc.SpecOf(alg)
		if err != nil {
			return nil, err
		}
		// The existing presence flag changes value but occupies the same byte.
		size += 1 + compactSizeLen(uint64(spec.PubKeyBytes)) + spec.PubKeyBytes + compactSizeLen(uint64(spec.SigBytes)) + spec.SigBytes
		if size > DeviceMaxBytes {
			return nil, ErrBoundsExceeded
		}
	}
	for _, out := range e.tx.Outputs {
		if _, _, ok := txv3.ParseP2PQHScriptPubKey(out.ScriptPubKey); !ok {
			return nil, ErrDevicePolicy
		}
	}
	// This request-local cache contains only public receive-zero data for
	// accounts whose inputs are checked before change classification.
	accounts := make(map[hd.Path]deviceAccount)
	paths := make([]hd.Path, len(e.Inputs))
	for i, in := range e.Inputs {
		p, _, err := deviceSlot(wallets, accounts, network, in.Origin, in.Prevout.ScriptPubKey, false)
		if err != nil {
			return nil, err
		}
		paths[i] = p
	}
	change := make(map[int][]byte)
	changePaths := make(map[int]hd.Path)
	for i, out := range e.Outputs {
		if out.ChangeOrigin == nil {
			continue
		}
		p, pub, err := deviceSlot(wallets, accounts, network, out.ChangeOrigin, e.tx.Outputs[i].ScriptPubKey, true)
		if err != nil {
			return nil, err
		}
		change[i], changePaths[i] = pub, p
	}
	summary, err := e.InspectVerified(change)
	if err != nil {
		return nil, err
	}
	if !confirm(DeviceReview{*summary, append([]hd.Path(nil), paths...), changePaths, size}) {
		return nil, ErrDeclined
	}
	for i, p := range paths {
		w, err := wallets.Lookup(recovery.P2PQH, p.Algorithm, p.Account)
		if err != nil {
			return nil, err
		}
		_, kp, err := w.P2PQHKey(p.Change, p.Index)
		if err != nil {
			return nil, err
		}
		err = e.SignInput(i, kp)
		clear(kp.PrivateKey)
		if err != nil {
			return nil, err
		}
	}
	if _, err := e.Finalize(); err != nil {
		return nil, err
	}
	result, err := e.MarshalBinary()
	if err != nil {
		return nil, err
	}
	if len(result) != size {
		return nil, ErrBoundsExceeded
	}
	return result, nil
}

type deviceAccount struct {
	fingerprint [4]byte
	public      []byte
}

func deviceSlot(wallets *recovery.MultiWallet, accounts map[hd.Path]deviceAccount, net address.Network, origin *KeyOrigin, script []byte, change bool) (hd.Path, []byte, error) {
	p, err := origin.ToHDPath(net)
	if err != nil || (change && p.Change != hd.ChangeInternal) {
		return hd.Path{}, nil, ErrDevicePolicy
	}
	w, err := wallets.Lookup(recovery.P2PQH, p.Algorithm, p.Account)
	if err != nil || w.Plan().Network != net {
		return hd.Path{}, nil, ErrDevicePolicy
	}
	root := hd.Path{Network: net, Algorithm: p.Algorithm, Account: p.Account}
	account, found := accounts[root]
	if !found {
		if change {
			return hd.Path{}, nil, ErrDevicePolicy
		}
		_, first, err := w.P2PQHKey(hd.ChangeExternal, 0)
		if err != nil {
			return hd.Path{}, nil, err
		}
		clear(first.PrivateKey)
		fp, err := AccountFingerprint(net, p.Algorithm, p.Account, first.PublicKey)
		if err != nil {
			return hd.Path{}, nil, err
		}
		account = deviceAccount{fp, first.PublicKey}
		accounts[root] = account
	}
	if subtle.ConstantTimeCompare(account.fingerprint[:], origin.MasterFingerprint[:]) != 1 {
		return hd.Path{}, nil, ErrDevicePolicy
	}
	pub := account.public
	if p != root {
		_, kp, err := w.P2PQHKey(p.Change, p.Index)
		if err != nil {
			return hd.Path{}, nil, err
		}
		clear(kp.PrivateKey)
		pub = kp.PublicKey
	}
	alg, want, ok := txv3.ParseP2PQHScriptPubKey(script)
	got, err := address.PubKeyHash(p.Algorithm, pub)
	if err != nil || !ok || alg != p.Algorithm || subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
		return hd.Path{}, nil, ErrDevicePolicy
	}
	return p, pub, nil
}
