// Package txv3 implements the scoped DIP-PQ-0003 Transaction Version 3
// reference prototype: strictly typed anti-bloat PQ Witness serialization,
// txid/wtxid separation, linear PQSigHash, native P2PQH validation,
// coinbase witness commitment, and candidate weight/SigOps bounds.
package txv3

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"

	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

const (
	// Version3 identifies extended structured PQ witness transactions (DIP-PQ-0003).
	Version3 int32 = 3
	// Marker is the extended serialization marker byte.
	Marker byte = 0x00
	// FlagPQWitness distinguishes DIP-PQ-0003 structured PQ witness from Bitcoin SegWit (0x01).
	FlagPQWitness byte = 0x02

	// WitnessEntryType values (DIP-PQ-0003 §2.2).
	// All other values (0x02..0xFD, 0xFF) are reserved and consensus-invalid.
	WitnessEmpty         byte = 0x00
	WitnessP2PQH         byte = 0x01
	WitnessCoinbaseNonce byte = 0xFE

	// Candidate block validity bounds (DIP-PQ-0003 §5.2, subject to regtest calibration).
	// These apply to block-level totals and are distinct from per-transaction relay policy below.
	MaxBlockWeight    = 8_000_000
	MaxBlockBaseBytes = 1_000_000
	MaxBlockPQSigOps  = 4_000

	// Candidate per-transaction relay / mempool policy limits (DIP-PQ-0003 §5.2).
	// These are non-consensus relay policies, kept distinct from block validity limits above.
	MaxStandardTxWeight = 400_000
	MaxTxPQSigOps       = 200

	// maxDecodedScriptLen bounds deserialized script lengths to prevent OOM DoS.
	maxDecodedScriptLen = 10_000
	// maxDecodedItems bounds input/output counts during deserialization.
	maxDecodedItems = 50_000
)

var (
	ErrInvalidVersion       = errors.New("txv3: transaction version must be 3")
	ErrInvalidMarkerFlag    = errors.New("txv3: invalid v3 marker/flag bytes")
	ErrNonMinimalCompact    = errors.New("txv3: non-minimal CompactSize encoding")
	ErrTrailingBytes        = errors.New("txv3: unexpected trailing bytes")
	ErrEmptyTx              = errors.New("txv3: transaction must have at least one input and one output")
	ErrWitnessCountMismatch = errors.New("txv3: witness count must equal input count")
	ErrReservedWitnessType  = errors.New("txv3: reserved or unsupported PQWitnessEntry type")
	ErrInvalidWitnessEntry  = errors.New("txv3: invalid PQWitnessEntry payload")
	ErrInvalidSigHashType   = errors.New("txv3: unsupported sighash type")
	ErrInvalidScriptPubKey  = errors.New("txv3: invalid native P2PQH scriptPubKey")
	ErrNonEmptyScriptSig    = errors.New("txv3: P2PQH input must have empty scriptSig")
	ErrCoinbaseNonceMisuse  = errors.New("txv3: 0xFE witness nonce is only valid on coinbase input 0")
	ErrMissingSingleOutput  = errors.New("txv3: SIGHASH_SINGLE input index has no matching output")
	ErrPubKeyHashMismatch   = errors.New("txv3: public key does not match P2PQH scriptPubKey commitment")
	ErrSignatureVerifyFail  = errors.New("txv3: post-quantum signature verification failed")
	ErrLimitsExceeded       = errors.New("txv3: weight, base-size, or PQ SigOps limit exceeded")
	ErrInvalidCommitment    = errors.New("txv3: invalid coinbase dpqw witness commitment")
)

// SigHashType selects the DIP-PQ-0003 §4 sighash mode.
type SigHashType byte

const (
	SigHashAll                SigHashType = 0x01
	SigHashSingle             SigHashType = 0x03
	SigHashAllAnyoneCanPay    SigHashType = 0x81
	SigHashSingleAnyoneCanPay SigHashType = 0x83
)

// Valid reports whether s is an allowed DIP-PQ-0003 sighash type.
func (s SigHashType) Valid() bool {
	switch s {
	case SigHashAll, SigHashSingle, SigHashAllAnyoneCanPay, SigHashSingleAnyoneCanPay:
		return true
	default:
		return false
	}
}

// TxIn is a transaction input in wire order.
type TxIn struct {
	PrevTxID  [32]byte // Wire order (internal byte order)
	PrevVout  uint32
	ScriptSig []byte
	Sequence  uint32
}

// IsCoinbaseOutPoint reports whether this input has the null coinbase outpoint.
func (in TxIn) IsCoinbaseOutPoint() bool {
	var zero [32]byte
	return in.PrevTxID == zero && in.PrevVout == math.MaxUint32
}

// TxOut is a transaction output.
type TxOut struct {
	ValueKoinu   int64
	ScriptPubKey []byte
}

// PQWitnessEntry is a strictly typed per-input PQ witness entry (DIP-PQ-0003 §2.2).
type PQWitnessEntry struct {
	Type        byte            // 0x00, 0x01, or 0xFE
	AlgID       pqc.AlgorithmID // Type == 0x01
	SigHashType SigHashType     // Type == 0x01
	PubKey      []byte          // Type == 0x01
	Signature   []byte          // Type == 0x01
	Nonce       [32]byte        // Type == 0xFE
}

// Tx represents a DIP-PQ-0003 Transaction Version 3.
type Tx struct {
	Version   int32
	Inputs    []TxIn
	Outputs   []TxOut
	Witnesses []PQWitnessEntry
	LockTime  uint32
}

// IsCoinbase reports whether tx has the canonical coinbase shape (single null-outpoint input).
func (tx *Tx) IsCoinbase() bool {
	return len(tx.Inputs) == 1 && tx.Inputs[0].IsCoinbaseOutPoint()
}

// SerializeStripped encodes tx without marker, flag, or pq_witness (used for txid and base bytes).
func (tx *Tx) SerializeStripped() ([]byte, error) {
	if err := tx.validateStructure(false); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, tx.Version)
	writeCompactSize(&buf, uint64(len(tx.Inputs)))
	for _, in := range tx.Inputs {
		buf.Write(in.PrevTxID[:])
		_ = binary.Write(&buf, binary.LittleEndian, in.PrevVout)
		writeCompactSize(&buf, uint64(len(in.ScriptSig)))
		buf.Write(in.ScriptSig)
		_ = binary.Write(&buf, binary.LittleEndian, in.Sequence)
	}
	writeCompactSize(&buf, uint64(len(tx.Outputs)))
	for _, out := range tx.Outputs {
		if out.ValueKoinu < 0 {
			return nil, fmt.Errorf("%w: negative output value %d", ErrInvalidWitnessEntry, out.ValueKoinu)
		}
		_ = binary.Write(&buf, binary.LittleEndian, out.ValueKoinu)
		writeCompactSize(&buf, uint64(len(out.ScriptPubKey)))
		buf.Write(out.ScriptPubKey)
	}
	_ = binary.Write(&buf, binary.LittleEndian, tx.LockTime)
	return buf.Bytes(), nil
}

// SerializeFull encodes tx in extended DIP-PQ-0003 wire format including marker=0x00,
// flag=0x02, and strictly typed pq_witness entries.
func (tx *Tx) SerializeFull() ([]byte, error) {
	if err := tx.validateStructure(true); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, tx.Version)
	buf.WriteByte(Marker)
	buf.WriteByte(FlagPQWitness)
	writeCompactSize(&buf, uint64(len(tx.Inputs)))
	for _, in := range tx.Inputs {
		buf.Write(in.PrevTxID[:])
		_ = binary.Write(&buf, binary.LittleEndian, in.PrevVout)
		writeCompactSize(&buf, uint64(len(in.ScriptSig)))
		buf.Write(in.ScriptSig)
		_ = binary.Write(&buf, binary.LittleEndian, in.Sequence)
	}
	writeCompactSize(&buf, uint64(len(tx.Outputs)))
	for _, out := range tx.Outputs {
		if out.ValueKoinu < 0 {
			return nil, fmt.Errorf("%w: negative output value %d", ErrInvalidWitnessEntry, out.ValueKoinu)
		}
		_ = binary.Write(&buf, binary.LittleEndian, out.ValueKoinu)
		writeCompactSize(&buf, uint64(len(out.ScriptPubKey)))
		buf.Write(out.ScriptPubKey)
	}
	for i, w := range tx.Witnesses {
		if w.Type == WitnessP2PQH && len(tx.Inputs[i].ScriptSig) != 0 {
			return nil, ErrNonEmptyScriptSig
		}
		if err := encodeWitnessEntry(&buf, w, tx.IsCoinbase() && i == 0); err != nil {
			return nil, err
		}
	}
	_ = binary.Write(&buf, binary.LittleEndian, tx.LockTime)
	return buf.Bytes(), nil
}

// DeserializeFull parses an extended DIP-PQ-0003 transaction and rejects any
// reserved entry types, non-minimal CompactSize, invalid key/sig lengths, or trailing bytes.
func DeserializeFull(raw []byte) (*Tx, error) {
	r := bytes.NewReader(raw)
	var ver int32
	if err := binary.Read(r, binary.LittleEndian, &ver); err != nil {
		return nil, err
	}
	if ver != Version3 {
		return nil, fmt.Errorf("%w: got %d", ErrInvalidVersion, ver)
	}
	marker, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	flag, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	if marker != Marker || flag != FlagPQWitness {
		return nil, fmt.Errorf("%w: marker=0x%02x flag=0x%02x", ErrInvalidMarkerFlag, marker, flag)
	}

	inCount, err := readCompactSize(r)
	if err != nil {
		return nil, err
	}
	if inCount == 0 || inCount > maxDecodedItems {
		return nil, ErrEmptyTx
	}
	// Each input needs >=41 bytes in the input vector plus >=1 witness byte.
	if inCount > uint64(r.Len()/42) {
		return nil, io.ErrUnexpectedEOF
	}
	inputs := make([]TxIn, inCount)
	for i := range inputs {
		if _, err := io.ReadFull(r, inputs[i].PrevTxID[:]); err != nil {
			return nil, err
		}
		if err := binary.Read(r, binary.LittleEndian, &inputs[i].PrevVout); err != nil {
			return nil, err
		}
		sLen, err := readCompactSize(r)
		if err != nil {
			return nil, err
		}
		if sLen > maxDecodedScriptLen {
			return nil, fmt.Errorf("%w: scriptSig too large (%d)", ErrInvalidWitnessEntry, sLen)
		}
		if sLen > uint64(r.Len()) {
			return nil, io.ErrUnexpectedEOF
		}
		inputs[i].ScriptSig = make([]byte, sLen)
		if _, err := io.ReadFull(r, inputs[i].ScriptSig); err != nil {
			return nil, err
		}
		if err := binary.Read(r, binary.LittleEndian, &inputs[i].Sequence); err != nil {
			return nil, err
		}
	}

	outCount, err := readCompactSize(r)
	if err != nil {
		return nil, err
	}
	if outCount == 0 || outCount > maxDecodedItems {
		return nil, ErrEmptyTx
	}
	// Each output needs >=9 bytes (8-byte value + >=1-byte scriptPubKey length).
	if outCount > uint64(r.Len()/9) {
		return nil, io.ErrUnexpectedEOF
	}
	outputs := make([]TxOut, outCount)
	for i := range outputs {
		if err := binary.Read(r, binary.LittleEndian, &outputs[i].ValueKoinu); err != nil {
			return nil, err
		}
		if outputs[i].ValueKoinu < 0 {
			return nil, fmt.Errorf("%w: negative output value", ErrInvalidWitnessEntry)
		}
		sLen, err := readCompactSize(r)
		if err != nil {
			return nil, err
		}
		if sLen > maxDecodedScriptLen {
			return nil, fmt.Errorf("%w: scriptPubKey too large (%d)", ErrInvalidWitnessEntry, sLen)
		}
		if sLen > uint64(r.Len()) {
			return nil, io.ErrUnexpectedEOF
		}
		outputs[i].ScriptPubKey = make([]byte, sLen)
		if _, err := io.ReadFull(r, outputs[i].ScriptPubKey); err != nil {
			return nil, err
		}
	}

	tx := &Tx{
		Version:   ver,
		Inputs:    inputs,
		Outputs:   outputs,
		Witnesses: make([]PQWitnessEntry, inCount),
	}
	isCoinbase := tx.IsCoinbase()
	for i := range tx.Witnesses {
		w, err := decodeWitnessEntry(r, isCoinbase && i == 0)
		if err != nil {
			return nil, err
		}
		if w.Type == WitnessP2PQH && len(tx.Inputs[i].ScriptSig) != 0 {
			return nil, fmt.Errorf("%w: input %d", ErrNonEmptyScriptSig, i)
		}
		tx.Witnesses[i] = w
	}
	if err := binary.Read(r, binary.LittleEndian, &tx.LockTime); err != nil {
		return nil, err
	}
	if r.Len() != 0 {
		return nil, fmt.Errorf("%w: %d extra bytes after nLockTime", ErrTrailingBytes, r.Len())
	}
	return tx, nil
}

// TxID computes SHA256d of the stripped transaction (excluding PQ witness bytes).
func (tx *Tx) TxID() ([32]byte, error) {
	stripped, err := tx.SerializeStripped()
	if err != nil {
		return [32]byte{}, err
	}
	return doubleSHA256(stripped), nil
}

// WTxID computes SHA256d of the full extended serialization including PQ witness bytes.
func (tx *Tx) WTxID() ([32]byte, error) {
	full, err := tx.SerializeFull()
	if err != nil {
		return [32]byte{}, err
	}
	return doubleSHA256(full), nil
}

// Weight returns DIP-PQ-0003 §5.2 transaction weight:
// 4 * len(stripped) + (len(full) - len(stripped)), charging 1 WU per remaining
// extended byte (including marker, flag, and pq_witness).
func (tx *Tx) Weight() (weight int, baseBytes int, fullBytes int, err error) {
	stripped, err := tx.SerializeStripped()
	if err != nil {
		return 0, 0, 0, err
	}
	full, err := tx.SerializeFull()
	if err != nil {
		return 0, 0, 0, err
	}
	baseBytes = len(stripped)
	fullBytes = len(full)
	witnessOverhead := fullBytes - baseBytes
	weight = 4*baseBytes + witnessOverhead
	return weight, baseBytes, fullBytes, nil
}

// PQSigOps returns the total candidate PQ verification units across all inputs.
func (tx *Tx) PQSigOps() (int, error) {
	total := 0
	for _, w := range tx.Witnesses {
		if w.Type == WitnessP2PQH {
			spec, err := pqc.SpecOf(w.AlgID)
			if err != nil {
				return 0, err
			}
			total += spec.SigOpsWeight
		}
	}
	return total, nil
}

// CheckStandardLimits checks tx against DIP-PQ-0003 §5.2 candidate per-tx
// relay / mempool policy limits (distinct from block consensus validity limits).
func (tx *Tx) CheckStandardLimits() error {
	weight, _, _, err := tx.Weight()
	if err != nil {
		return err
	}
	if weight > MaxStandardTxWeight {
		return fmt.Errorf("%w: tx weight %d > %d", ErrLimitsExceeded, weight, MaxStandardTxWeight)
	}
	sigOps, err := tx.PQSigOps()
	if err != nil {
		return err
	}
	if sigOps > MaxTxPQSigOps {
		return fmt.Errorf("%w: tx PQ SigOps %d > %d", ErrLimitsExceeded, sigOps, MaxTxPQSigOps)
	}
	return nil
}

func (tx *Tx) validateStructure(checkWitness bool) error {
	if tx.Version != Version3 {
		return fmt.Errorf("%w: got %d", ErrInvalidVersion, tx.Version)
	}
	if len(tx.Inputs) == 0 || len(tx.Outputs) == 0 {
		return ErrEmptyTx
	}
	if len(tx.Inputs) > maxDecodedItems || len(tx.Outputs) > maxDecodedItems {
		return ErrLimitsExceeded
	}
	for _, in := range tx.Inputs {
		if len(in.ScriptSig) > maxDecodedScriptLen {
			return ErrLimitsExceeded
		}
	}
	for _, out := range tx.Outputs {
		if len(out.ScriptPubKey) > maxDecodedScriptLen {
			return ErrLimitsExceeded
		}
	}
	if checkWitness && len(tx.Witnesses) != len(tx.Inputs) {
		return fmt.Errorf("%w: got %d witnesses for %d inputs", ErrWitnessCountMismatch, len(tx.Witnesses), len(tx.Inputs))
	}
	return nil
}

func encodeWitnessEntry(buf *bytes.Buffer, w PQWitnessEntry, allowCoinbaseNonce bool) error {
	switch w.Type {
	case WitnessEmpty:
		if allowCoinbaseNonce {
			return ErrCoinbaseNonceMisuse
		}
		buf.WriteByte(WitnessEmpty)
		return nil
	case WitnessCoinbaseNonce:
		if !allowCoinbaseNonce {
			return ErrCoinbaseNonceMisuse
		}
		buf.WriteByte(WitnessCoinbaseNonce)
		buf.Write(w.Nonce[:])
		return nil
	case WitnessP2PQH:
		if allowCoinbaseNonce {
			return fmt.Errorf("%w: coinbase input cannot carry 0x01 P2PQH witness", ErrInvalidWitnessEntry)
		}
		spec, err := pqc.SpecOf(w.AlgID)
		if err != nil {
			return err
		}
		if !w.SigHashType.Valid() {
			return fmt.Errorf("%w: 0x%02x", ErrInvalidSigHashType, byte(w.SigHashType))
		}
		if len(w.PubKey) != spec.PubKeyBytes {
			return fmt.Errorf("%w: pubkey len %d, want %d for %s", ErrInvalidWitnessEntry, len(w.PubKey), spec.PubKeyBytes, spec.Name)
		}
		if len(w.Signature) != spec.SigBytes {
			return fmt.Errorf("%w: sig len %d, want %d for %s", ErrInvalidWitnessEntry, len(w.Signature), spec.SigBytes, spec.Name)
		}
		buf.WriteByte(WitnessP2PQH)
		buf.WriteByte(byte(w.AlgID))
		buf.WriteByte(byte(w.SigHashType))
		writeCompactSize(buf, uint64(len(w.PubKey)))
		buf.Write(w.PubKey)
		writeCompactSize(buf, uint64(len(w.Signature)))
		buf.Write(w.Signature)
		return nil
	default:
		return fmt.Errorf("%w: 0x%02x", ErrReservedWitnessType, w.Type)
	}
}

func decodeWitnessEntry(r *bytes.Reader, allowCoinbaseNonce bool) (PQWitnessEntry, error) {
	t, err := r.ReadByte()
	if err != nil {
		return PQWitnessEntry{}, err
	}
	switch t {
	case WitnessEmpty:
		if allowCoinbaseNonce {
			return PQWitnessEntry{}, ErrCoinbaseNonceMisuse
		}
		return PQWitnessEntry{Type: WitnessEmpty}, nil
	case WitnessCoinbaseNonce:
		if !allowCoinbaseNonce {
			return PQWitnessEntry{}, ErrCoinbaseNonceMisuse
		}
		var w PQWitnessEntry
		w.Type = WitnessCoinbaseNonce
		if _, err := io.ReadFull(r, w.Nonce[:]); err != nil {
			return PQWitnessEntry{}, err
		}
		return w, nil
	case WitnessP2PQH:
		if allowCoinbaseNonce {
			return PQWitnessEntry{}, fmt.Errorf("%w: coinbase input cannot carry 0x01 P2PQH witness", ErrInvalidWitnessEntry)
		}
		algByte, err := r.ReadByte()
		if err != nil {
			return PQWitnessEntry{}, err
		}
		alg := pqc.AlgorithmID(algByte)
		spec, err := pqc.SpecOf(alg)
		if err != nil {
			return PQWitnessEntry{}, err
		}
		shByte, err := r.ReadByte()
		if err != nil {
			return PQWitnessEntry{}, err
		}
		sh := SigHashType(shByte)
		if !sh.Valid() {
			return PQWitnessEntry{}, fmt.Errorf("%w: 0x%02x", ErrInvalidSigHashType, shByte)
		}
		pkLen, err := readCompactSize(r)
		if err != nil {
			return PQWitnessEntry{}, err
		}
		if pkLen != uint64(spec.PubKeyBytes) {
			return PQWitnessEntry{}, fmt.Errorf("%w: pubkey len %d, want %d", ErrInvalidWitnessEntry, pkLen, spec.PubKeyBytes)
		}
		if pkLen > uint64(r.Len()) {
			return PQWitnessEntry{}, io.ErrUnexpectedEOF
		}
		pk := make([]byte, pkLen)
		if _, err := io.ReadFull(r, pk); err != nil {
			return PQWitnessEntry{}, err
		}
		sigLen, err := readCompactSize(r)
		if err != nil {
			return PQWitnessEntry{}, err
		}
		if sigLen != uint64(spec.SigBytes) {
			return PQWitnessEntry{}, fmt.Errorf("%w: sig len %d, want %d", ErrInvalidWitnessEntry, sigLen, spec.SigBytes)
		}
		if sigLen > uint64(r.Len()) {
			return PQWitnessEntry{}, io.ErrUnexpectedEOF
		}
		sig := make([]byte, sigLen)
		if _, err := io.ReadFull(r, sig); err != nil {
			return PQWitnessEntry{}, err
		}
		return PQWitnessEntry{
			Type:        WitnessP2PQH,
			AlgID:       alg,
			SigHashType: sh,
			PubKey:      pk,
			Signature:   sig,
		}, nil
	default:
		return PQWitnessEntry{}, fmt.Errorf("%w: 0x%02x", ErrReservedWitnessType, t)
	}
}

func doubleSHA256(b []byte) [32]byte {
	first := sha256.Sum256(b)
	return sha256.Sum256(first[:])
}

func writeCompactSize(buf *bytes.Buffer, n uint64) {
	switch {
	case n < 0xfd:
		buf.WriteByte(byte(n))
	case n <= 0xffff:
		buf.WriteByte(0xfd)
		_ = binary.Write(buf, binary.LittleEndian, uint16(n))
	case n <= 0xffffffff:
		buf.WriteByte(0xfe)
		_ = binary.Write(buf, binary.LittleEndian, uint32(n))
	default:
		buf.WriteByte(0xff)
		_ = binary.Write(buf, binary.LittleEndian, n)
	}
}

// readCompactSize reads a Bitcoin/Dogecoin CompactSize and rejects non-minimal encodings.
func readCompactSize(r *bytes.Reader) (uint64, error) {
	prefix, err := r.ReadByte()
	if err != nil {
		return 0, err
	}
	switch prefix {
	case 0xfd:
		var v uint16
		if err := binary.Read(r, binary.LittleEndian, &v); err != nil {
			return 0, err
		}
		if v < 0xfd {
			return 0, ErrNonMinimalCompact
		}
		return uint64(v), nil
	case 0xfe:
		var v uint32
		if err := binary.Read(r, binary.LittleEndian, &v); err != nil {
			return 0, err
		}
		if v <= 0xffff {
			return 0, ErrNonMinimalCompact
		}
		return uint64(v), nil
	case 0xff:
		var v uint64
		if err := binary.Read(r, binary.LittleEndian, &v); err != nil {
			return 0, err
		}
		if v <= 0xffffffff {
			return 0, ErrNonMinimalCompact
		}
		return v, nil
	default:
		return uint64(prefix), nil
	}
}
