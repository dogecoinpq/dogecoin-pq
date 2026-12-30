//go:build dip360regtest

// Installed in the temporary DogeGo consensus package only. No entry from
// CheckTransaction, ConnectBlock, a wallet or the production mempool.
package consensus

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"

	"dogego/wire"
	"github.com/cloudflare/circl/sign"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

// DIP360Result is returned only after every input verifies.
type DIP360Result struct {
	Fee   int64
	Units int
}

// CheckDIP360Regtest accepts only native v3, SIGHASH_ALL and the two ML-DSA
// profiles. Callers supply decoded transactions and trusted, unspent coins.
// This does not prove maturity, chain membership, finality or block validity.
func CheckDIP360Regtest(magic [4]byte, tx *wire.Tx, view map[[36]byte]wire.TxOut) (DIP360Result, error) {
	var zero DIP360Result
	if magic != [4]byte{0xfa, 0xbf, 0xb5, 0xda} || tx == nil || tx.Version != 2 ||
		len(tx.Vin) == 0 || len(tx.Vin) > 8 || len(tx.Vout) == 0 || len(tx.Vout) > MaxBlockBaseSize/9 {
		return zero, errors.New("DIP360 regtest profile")
	}
	// Bound decoded data before serializing or calling signature providers.
	size := 0
	for _, out := range tx.Vout {
		if len(out.PkScript) > MaxBlockBaseSize-size {
			return zero, errors.New("DIP360 outputs")
		}
		size += len(out.PkScript)
	}
	var result DIP360Result
	var schemes [8]sign.Scheme
	le := binary.LittleEndian
	var points, amounts, scripts, sequences, outputs bytes.Buffer
	var programs [8][32]byte
	stripped := &wire.Tx{Version: tx.Version, LockTime: tx.LockTime, Vout: tx.Vout, Vin: make([]wire.TxIn, len(tx.Vin))}
	for i, in := range tx.Vin {
		w := in.Witness
		if IsNullOutpoint(&in) || len(in.Script) != 0 || len(w) != 3 || len(w[2]) != 1 {
			return zero, errors.New("DIP360 envelope")
		}
		// External draft IDs. These are not the project's local algorithm IDs.
		switch w[2][0] {
		case 1:
			schemes[i] = mldsa44.Scheme()
			result.Units += 3
		case 2:
			schemes[i] = mldsa87.Scheme()
			result.Units += 5
		default:
			return zero, errors.New("DIP360 scheme")
		}
		if result.Units > 28 {
			return zero, errors.New("DIP360 unit limit")
		}
		if len(w[0]) != schemes[i].SignatureSize()+1 || w[0][len(w[0])-1] != 1 || len(w[1]) != schemes[i].PublicKeySize() {
			return zero, errors.New("DIP360 witness")
		}
		var key [36]byte
		copy(key[:], in.PrevHash[:])
		le.PutUint32(key[32:], in.PrevIdx)
		coin, ok := view[key]
		if !ok || coin.Value < 0 || coin.Value > MaxMoney-result.Fee || len(coin.PkScript) != 34 || coin.PkScript[0] != 0x53 || coin.PkScript[1] != 32 {
			return zero, errors.New("DIP360 prevout")
		}
		id := sha256.Sum256(append([]byte{w[2][0]}, w[1]...))
		if subtle.ConstantTimeCompare(id[:], coin.PkScript[2:]) != 1 {
			return zero, errors.New("DIP360 commitment")
		}
		result.Fee += coin.Value
		points.Write(key[:])
		amounts.Write(le.AppendUint64(nil, uint64(coin.Value)))
		script := append([]byte{34}, coin.PkScript...)
		scripts.Write(script)
		programs[i] = sha256.Sum256(script)
		sequences.Write(le.AppendUint32(nil, in.Sequence))
		stripped.Vin[i] = in
		stripped.Vin[i].Witness = nil
	}
	// Reuse DogeGo's context-free checks on a new base transaction. Its
	// success alone never authorizes a spend. Never mutate the input or cache.
	if err := CheckTransaction(stripped, true); err != nil {
		return zero, err
	}
	for _, out := range tx.Vout {
		if out.Value > result.Fee {
			return zero, errors.New("DIP360 overspend")
		}
		result.Fee -= out.Value
		outputs.Write(le.AppendUint64(nil, uint64(out.Value)))
		_ = wire.WriteCompactSize(&outputs, uint64(len(out.PkScript))) // bytes.Buffer writes never fail
		outputs.Write(out.PkScript)
	}
	// External DogecoinPQSighash tagged digest, shared prefix for ALL.
	tag := sha256.Sum256([]byte("DogecoinPQSighash"))
	var prefix bytes.Buffer
	prefix.Write(tag[:])
	prefix.Write(tag[:])
	prefix.Write([]byte{0, 1})
	prefix.Write(le.AppendUint32(nil, uint32(tx.Version)))
	prefix.Write(le.AppendUint32(nil, tx.LockTime))
	for _, buf := range []*bytes.Buffer{&points, &amounts, &scripts, &sequences, &outputs} {
		h := sha256.Sum256(buf.Bytes())
		prefix.Write(h[:])
	}
	prefix.WriteByte(0)
	for i, in := range tx.Vin {
		w := in.Witness
		msg := le.AppendUint32(bytes.Clone(prefix.Bytes()), uint32(i))
		digest := sha256.Sum256(append(msg, programs[i][:]...))
		pk, err := schemes[i].UnmarshalBinaryPublicKey(w[1])
		if err != nil || !schemes[i].Verify(pk, digest[:], w[0][:len(w[0])-1], nil) {
			return zero, errors.New("DIP360 signature")
		}
	}
	return result, nil
}
