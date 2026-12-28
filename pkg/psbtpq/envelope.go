// Package psbtpq implements DIP-PQ-0006 (PSBT-PQ v1): a compact, strictly bounded,
// air-gapped Partially Signed Post-Quantum Transaction envelope for DIP-PQ-0003
// (Tx v3) transactions.
//
// Design goals:
//   - Mandatory prevout values & scriptPubKeys on every input for supplied-envelope
//     fee accounting (requires independent on-chain prevout verification and
//     SIGHASH_ALL to bind the final mined fee; restricted sighash modes are
//     flagged explicitly by Inspect).
//   - Constant-time change-address verification (VerifyOutputChange) so signers
//     never blindly trust host-supplied change labels.
//   - Invariant EnvelopeID across Creator -> Signer -> Combiner -> Finalizer.
//   - Decode-time cryptographic verification of every partial PQ signature.
//   - Zero private keys or secret material in serialized envelopes.
package psbtpq

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/hd"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
	"github.com/dogecoinpq/dogecoin-pq/pkg/txv3"
)

const (
	// Magic is the 4-byte wire header ("DPQP") distinguishing PSBT-PQ v1 from BIP-174.
	Magic = "DPQP"
	// FormatVersion is the initial DIP-PQ-0006 binary envelope version.
	FormatVersion byte = 0x01
	// EnvelopeIDDomain domain-separates the invariant EnvelopeID digest.
	EnvelopeIDDomain = "dogecoin-pq:psbt-pq:v1"
	// FingerprintDomain domain-separates the 4-byte public account fingerprint.
	FingerprintDomain = "dogecoin-pq:psbt-pq-fingerprint:v1"

	// Wire network identifiers.
	netIDMainnet byte = 0x00
	netIDTestnet byte = 0x01
	netIDRegtest byte = 0x02

	// Strict DoS & hardware-signer transport bounds (DIP-PQ-0006 §2).
	MaxEnvelopeBytes = 512 * 1024 // 512 KiB
	MaxInputs        = 128
	MaxOutputs       = 128
	MaxPathDepth     = 8
	MaxScriptLen     = 10_000

	// HardenedOffset is the BIP-32 / DIP-PQ-0006 hardened index bit (2^31).
	HardenedOffset uint32 = 0x80000000
	// MaxRepresentableHDIndex is the maximum DIP-PQ-0005 account/index value (2^31 - 1)
	// that fits in a hardened 32-bit KeyOrigin path element without colliding with HardenedOffset.
	MaxRepresentableHDIndex uint32 = HardenedOffset - 1
	// DIP0005Purpose and DogecoinCoinType are the fixed hardened prefixes [44', 3']
	// for canonical 5-level DIP-PQ-0005 <-> DIP-PQ-0006 origin paths.
	DIP0005Purpose   uint32 = 44
	DogecoinCoinType uint32 = 3
)

var (
	ErrInvalidMagic         = errors.New("psbtpq: invalid envelope magic")
	ErrUnsupportedVersion   = errors.New("psbtpq: unsupported envelope version")
	ErrInvalidNetwork       = errors.New("psbtpq: invalid network identifier")
	ErrBoundsExceeded       = errors.New("psbtpq: envelope size or item bound exceeded")
	ErrTrailingBytes        = errors.New("psbtpq: unexpected trailing bytes")
	ErrNonMinimalCompact    = errors.New("psbtpq: non-minimal CompactSize encoding")
	ErrInvalidOrigin        = errors.New("psbtpq: invalid key origin metadata")
	ErrNonHardenedPath      = errors.New("psbtpq: derivation path must be hardened-only")
	ErrNonRepresentablePath = errors.New("psbtpq: DIP-PQ-0005 path value exceeds hardened 31-bit range [0, 0x7fffffff]")
	ErrInvalidHDMapping     = errors.New("psbtpq: key origin does not match canonical DIP-PQ-0005 path [44', 3', account', change', index']")
	ErrValueOverflow        = errors.New("psbtpq: koinu value overflow")
	ErrNegativeFee          = errors.New("psbtpq: total output value exceeds total input value")
	ErrOutOfRange           = errors.New("psbtpq: input or output index out of range")
	ErrNonP2PQHInput        = errors.New("psbtpq: input is not a native P2PQH prevout")
	ErrNonP2PQHOutput       = errors.New("psbtpq: output is not a native P2PQH scriptPubKey")
	ErrChangeNotDeclared    = errors.New("psbtpq: output has no declared change origin")
	ErrChangeMismatch       = errors.New("psbtpq: derived public key does not match output P2PQH commitment")
	ErrAlreadySigned        = errors.New("psbtpq: cannot change sighash type after partial signature is attached")
	ErrEnvelopeMismatch     = errors.New("psbtpq: envelopes do not share the same network, EnvelopeID, or sighash configuration")
	ErrConflictingSignature = errors.New("psbtpq: conflicting partial signatures for same input")
	ErrConflictingOrigin    = errors.New("psbtpq: conflicting key origin metadata")
	ErrIncompleteSignatures = errors.New("psbtpq: not all P2PQH inputs are signed")
	ErrInvalidPartialSig    = errors.New("psbtpq: invalid partial PQ signature")
)

// KeyOrigin carries hardened-only derivation metadata for a P2PQH input or change output.
type KeyOrigin struct {
	MasterFingerprint [4]byte
	Algorithm         pqc.AlgorithmID
	Path              []uint32
}

// Validate checks that o specifies a supported PQ algorithm and a non-empty,
// bounded, hardened-only derivation path.
func (o KeyOrigin) Validate() error {
	if _, err := pqc.SpecOf(o.Algorithm); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidOrigin, err)
	}
	if len(o.Path) == 0 || len(o.Path) > MaxPathDepth {
		return fmt.Errorf("%w: path depth %d not in [1, %d]", ErrInvalidOrigin, len(o.Path), MaxPathDepth)
	}
	for i, idx := range o.Path {
		if idx < HardenedOffset {
			return fmt.Errorf("%w: path[%d]=0x%08x", ErrNonHardenedPath, i, idx)
		}
	}
	return nil
}

// Equal reports whether o and other represent identical derivation metadata.
func (o *KeyOrigin) Equal(other *KeyOrigin) bool {
	if o == nil && other == nil {
		return true
	}
	if o == nil || other == nil {
		return false
	}
	if o.MasterFingerprint != other.MasterFingerprint || o.Algorithm != other.Algorithm || len(o.Path) != len(other.Path) {
		return false
	}
	for i := range o.Path {
		if o.Path[i] != other.Path[i] {
			return false
		}
	}
	return true
}

func cloneOrigin(o *KeyOrigin) *KeyOrigin {
	if o == nil {
		return nil
	}
	cp := *o
	cp.Path = append([]uint32(nil), o.Path...)
	return &cp
}

// AccountFingerprint computes the 4-byte public fingerprint identifying a
// DIP-PQ-0005 account from its public slot-0 external receive key
// (network, algID, account, ChangeExternal=0, Index=0) without touching any
// private key material.
func AccountFingerprint(net address.Network, alg pqc.AlgorithmID, account uint32, external0PubKey []byte) ([4]byte, error) {
	var fp [4]byte
	if _, err := encodeNetwork(net); err != nil {
		return fp, err
	}
	spec, err := pqc.SpecOf(alg)
	if err != nil {
		return fp, err
	}
	if len(external0PubKey) != spec.PubKeyBytes {
		return fp, fmt.Errorf("%w: got %d bytes, want %d", pqc.ErrInvalidKeySize, len(external0PubKey), spec.PubKeyBytes)
	}
	if account > MaxRepresentableHDIndex {
		return fp, fmt.Errorf("%w: account=%d", ErrNonRepresentablePath, account)
	}
	h := sha256.New()
	h.Write([]byte(FingerprintDomain))
	h.Write([]byte{0x00, byte(len(net))})
	h.Write([]byte(net))
	h.Write([]byte{byte(alg)})
	var acctBuf [4]byte
	binary.BigEndian.PutUint32(acctBuf[:], account)
	h.Write(acctBuf[:])
	h.Write(external0PubKey)
	copy(fp[:], h.Sum(nil)[:4])
	return fp, nil
}

// OriginFromHDPath encodes a DIP-PQ-0005 hd.Path into the canonical 5-element
// hardened DIP-PQ-0006 KeyOrigin path [44', 3', account', change', index'].
// Rejects account or index values > MaxRepresentableHDIndex (0x7fffffff).
func OriginFromHDPath(masterFingerprint [4]byte, p hd.Path) (KeyOrigin, error) {
	if err := p.Validate(); err != nil {
		return KeyOrigin{}, fmt.Errorf("%w: %v", ErrInvalidHDMapping, err)
	}
	if p.Account > MaxRepresentableHDIndex {
		return KeyOrigin{}, fmt.Errorf("%w: account=%d", ErrNonRepresentablePath, p.Account)
	}
	if p.Index > MaxRepresentableHDIndex {
		return KeyOrigin{}, fmt.Errorf("%w: index=%d", ErrNonRepresentablePath, p.Index)
	}
	return KeyOrigin{
		MasterFingerprint: masterFingerprint,
		Algorithm:         p.Algorithm,
		Path: []uint32{
			HardenedOffset | DIP0005Purpose,
			HardenedOffset | DogecoinCoinType,
			HardenedOffset | p.Account,
			HardenedOffset | p.Change,
			HardenedOffset | p.Index,
		},
	}, nil
}

// ToHDPath decodes a canonical 5-element hardened KeyOrigin path
// [44', 3', account', change', index'] back into a validated DIP-PQ-0005 hd.Path
// for network net.
func (o KeyOrigin) ToHDPath(net address.Network) (hd.Path, error) {
	if err := o.Validate(); err != nil {
		return hd.Path{}, err
	}
	if len(o.Path) != 5 ||
		o.Path[0] != (HardenedOffset|DIP0005Purpose) ||
		o.Path[1] != (HardenedOffset|DogecoinCoinType) {
		return hd.Path{}, ErrInvalidHDMapping
	}
	p := hd.Path{
		Network:   net,
		Algorithm: o.Algorithm,
		Account:   o.Path[2] &^ HardenedOffset,
		Change:    o.Path[3] &^ HardenedOffset,
		Index:     o.Path[4] &^ HardenedOffset,
	}
	if err := p.Validate(); err != nil {
		return hd.Path{}, fmt.Errorf("%w: %v", ErrInvalidHDMapping, err)
	}
	return p, nil
}

// InputRecord stores the prevout commitment, sighash configuration, optional
// key origin, and optional partial PQ signature for one transaction input.
type InputRecord struct {
	Prevout     txv3.TxOut
	SigHashType txv3.SigHashType
	Origin      *KeyOrigin
	PartialSig  *txv3.PQWitnessEntry
}

// OutputRecord stores optional change derivation metadata for one transaction output.
type OutputRecord struct {
	ChangeOrigin *KeyOrigin
}

// Envelope is a DIP-PQ-0006 (PSBT-PQ v1) air-gapped signing envelope.
type Envelope struct {
	Network address.Network
	tx      *txv3.Tx // Unsigned stripped Tx v3 (Witnesses always nil)
	Inputs  []InputRecord
	Outputs []OutputRecord
}

// InputSummary describes one input for hardware display inspection.
type InputSummary struct {
	Index                  int
	PrevTxID               [32]byte
	PrevVout               uint32
	ValueKoinu             uint64
	IsP2PQH                bool
	Algorithm              pqc.AlgorithmID
	Address                string
	SigHashType            txv3.SigHashType
	CommitsAllInputs       bool
	CommitsAllOutputs      bool
	RestrictedSigHashScope bool   // True for 0x03, 0x81, 0x83 where final tx fee is NOT fully bound
	SigHashScopeLabel      string // Human-readable signing scope / warning for hardware displays
	HasOrigin              bool
	Signed                 bool
	IsLegacyOrOther        bool
}

// OutputSummary describes one output for hardware display inspection.
type OutputSummary struct {
	Index           int
	ValueKoinu      uint64
	IsP2PQH         bool
	Algorithm       pqc.AlgorithmID
	Address         string
	HasChangeOrigin bool // Unverified host hint unless ChangeVerified == true
	ChangeVerified  bool // True only when VerifyOutputChange succeeded in InspectVerified
	IsLegacyOrOther bool
}

// Summary provides exact, overflow-checked fee/value accounting and display rows.
//
// Security invariant: ExternalOutputKoinu is conservative and equals
// TotalOutputKoinu - VerifiedChangeKoinu. Calling Inspect() leaves
// VerifiedChangeKoinu == 0 so unverified host-declared change outputs are NEVER
// subtracted from ExternalOutputKoinu; only outputs independently verified via
// InspectVerified() reduce ExternalOutputKoinu.
//
// Scope invariant: AllP2PQHInputsSigned covers native P2PQH inputs only. When
// LegacyInputCount > 0, LegacyVerificationOutstanding is true because legacy
// Script validation is not performed by this package or pkg/txv3.
//
// Fee-binding invariant: FeeKoinu reflects the supplied envelope only; Inspect
// cannot prove on-chain prevout authenticity. EnvelopeFeeBoundByAllP2PQH
// describes the *requested* sighash configuration (even on unsigned envelopes)
// and is NOT evidence that signatures are already attached — check
// AllP2PQHInputsSigned as well. When any P2PQH input uses SIGHASH_SINGLE (0x03),
// SIGHASH_ALL|ANYONECANPAY (0x81), or SIGHASH_SINGLE|ANYONECANPAY (0x83),
// HasRestrictedSigHash is true and EnvelopeFeeBoundByAllP2PQH is false.
type Summary struct {
	EnvelopeID                    [32]byte
	Network                       address.Network
	TotalInputKoinu               uint64
	TotalOutputKoinu              uint64
	FeeKoinu                      uint64
	VerifiedChangeKoinu           uint64
	UnverifiedDeclaredChangeKoinu uint64
	ExternalOutputKoinu           uint64 // Conservative: TotalOutputKoinu - VerifiedChangeKoinu
	P2PQHInputCount               int
	LegacyInputCount              int
	SignedCount                   int
	UnsignedCount                 int
	AllP2PQHInputsSigned          bool
	LegacyVerificationOutstanding bool
	HasRestrictedSigHash          bool
	EnvelopeFeeBoundByAllP2PQH    bool
	EstimatedWireBytes            int
	EstimatedVBytes               int
	Inputs                        []InputSummary
	Outputs                       []OutputSummary
}

// New creates a new unsigned PSBT-PQ v1 envelope from a DIP-PQ-0003 Tx v3 and
// the full slice of spent prevouts. All inputs and outputs are validated and
// deep-copied so subsequent caller mutations cannot affect the envelope.
func New(net address.Network, tx *txv3.Tx, prevouts []txv3.TxOut) (*Envelope, error) {
	if _, err := encodeNetwork(net); err != nil {
		return nil, err
	}
	if tx == nil {
		return nil, txv3.ErrEmptyTx
	}
	if tx.Version != txv3.Version3 {
		return nil, txv3.ErrInvalidVersion
	}
	if tx.IsCoinbase() {
		return nil, fmt.Errorf("%w: coinbase transaction cannot be wrapped in PSBT-PQ", txv3.ErrInvalidWitnessEntry)
	}
	if len(tx.Inputs) == 0 || len(tx.Outputs) == 0 {
		return nil, txv3.ErrEmptyTx
	}
	if len(tx.Inputs) > MaxInputs || len(tx.Outputs) > MaxOutputs {
		return nil, fmt.Errorf("%w: inputs=%d outputs=%d", ErrBoundsExceeded, len(tx.Inputs), len(tx.Outputs))
	}
	if len(prevouts) != len(tx.Inputs) {
		return nil, fmt.Errorf("%w: prevouts len %d != inputs len %d", txv3.ErrInvalidWitnessEntry, len(prevouts), len(tx.Inputs))
	}

	clonedTx := cloneUnsignedTx(tx)
	inRecs := make([]InputRecord, len(clonedTx.Inputs))
	var totalIn uint64
	for i, prev := range prevouts {
		if prev.ValueKoinu < 0 {
			return nil, fmt.Errorf("%w: negative prevout value at input %d", txv3.ErrInvalidWitnessEntry, i)
		}
		if len(prev.ScriptPubKey) > MaxScriptLen {
			return nil, fmt.Errorf("%w: prevout scriptPubKey too large at input %d", ErrBoundsExceeded, i)
		}
		if len(clonedTx.Inputs[i].ScriptSig) > MaxScriptLen {
			return nil, fmt.Errorf("%w: scriptSig too large at input %d", ErrBoundsExceeded, i)
		}
		isP2PQH, err := classifyPrevoutScript(prev.ScriptPubKey)
		if err != nil {
			return nil, fmt.Errorf("%w: input %d", err, i)
		}
		if isP2PQH && len(clonedTx.Inputs[i].ScriptSig) != 0 {
			return nil, fmt.Errorf("%w: input %d", txv3.ErrNonEmptyScriptSig, i)
		}
		sum, err := addUint64(totalIn, uint64(prev.ValueKoinu))
		if err != nil {
			return nil, err
		}
		totalIn = sum
		inRecs[i] = InputRecord{
			Prevout: txv3.TxOut{
				ValueKoinu:   prev.ValueKoinu,
				ScriptPubKey: bytes.Clone(prev.ScriptPubKey),
			},
			SigHashType: txv3.SigHashAll,
		}
	}

	var totalOut uint64
	for i, out := range clonedTx.Outputs {
		if out.ValueKoinu < 0 {
			return nil, fmt.Errorf("%w: negative output value at output %d", txv3.ErrInvalidWitnessEntry, i)
		}
		if len(out.ScriptPubKey) > MaxScriptLen {
			return nil, fmt.Errorf("%w: output scriptPubKey too large at output %d", ErrBoundsExceeded, i)
		}
		sum, err := addUint64(totalOut, uint64(out.ValueKoinu))
		if err != nil {
			return nil, err
		}
		totalOut = sum
	}
	if totalOut > totalIn {
		return nil, fmt.Errorf("%w: outputs=%d > inputs=%d", ErrNegativeFee, totalOut, totalIn)
	}

	return &Envelope{
		Network: net,
		tx:      clonedTx,
		Inputs:  inRecs,
		Outputs: make([]OutputRecord, len(clonedTx.Outputs)),
	}, nil
}

// UnsignedTx returns a deep copy of the unsigned stripped Tx v3 inside the envelope.
func (e *Envelope) UnsignedTx() *txv3.Tx {
	return cloneUnsignedTx(e.tx)
}

// Clone returns a deep copy of the envelope.
func (e *Envelope) Clone() *Envelope {
	cp := &Envelope{
		Network: e.Network,
		tx:      cloneUnsignedTx(e.tx),
		Inputs:  make([]InputRecord, len(e.Inputs)),
		Outputs: make([]OutputRecord, len(e.Outputs)),
	}
	for i, in := range e.Inputs {
		cp.Inputs[i] = InputRecord{
			Prevout: txv3.TxOut{
				ValueKoinu:   in.Prevout.ValueKoinu,
				ScriptPubKey: bytes.Clone(in.Prevout.ScriptPubKey),
			},
			SigHashType: in.SigHashType,
			Origin:      cloneOrigin(in.Origin),
			PartialSig:  cloneWitnessEntry(in.PartialSig),
		}
	}
	for i, out := range e.Outputs {
		cp.Outputs[i] = OutputRecord{
			ChangeOrigin: cloneOrigin(out.ChangeOrigin),
		}
	}
	return cp
}

// EnvelopeID computes the 32-byte SHA-256 invariant commitment to the network,
// unsigned stripped transaction, and all prevout values and scriptPubKeys.
func (e *Envelope) EnvelopeID() ([32]byte, error) {
	var zero [32]byte
	netByte, err := encodeNetwork(e.Network)
	if err != nil {
		return zero, err
	}
	stripped, err := e.tx.SerializeStripped()
	if err != nil {
		return zero, err
	}
	h := sha256.New()
	h.Write([]byte(EnvelopeIDDomain))
	h.Write([]byte{0x00, netByte})

	var buf bytes.Buffer
	writeCompactSize(&buf, uint64(len(stripped)))
	h.Write(buf.Bytes())
	h.Write(stripped)

	for _, in := range e.Inputs {
		buf.Reset()
		_ = binary.Write(&buf, binary.LittleEndian, in.Prevout.ValueKoinu)
		writeCompactSize(&buf, uint64(len(in.Prevout.ScriptPubKey)))
		buf.Write(in.Prevout.ScriptPubKey)
		h.Write(buf.Bytes())
	}
	var id [32]byte
	copy(id[:], h.Sum(nil))
	return id, nil
}

// SetInputSigHash sets the DIP-PQ-0003 sighash mode for inputIdx.
func (e *Envelope) SetInputSigHash(inputIdx int, sigHashType txv3.SigHashType) error {
	if inputIdx < 0 || inputIdx >= len(e.Inputs) {
		return fmt.Errorf("%w: input %d", ErrOutOfRange, inputIdx)
	}
	if !sigHashType.Valid() {
		return fmt.Errorf("%w: 0x%02x", txv3.ErrInvalidSigHashType, byte(sigHashType))
	}
	if _, _, ok := txv3.ParseP2PQHScriptPubKey(e.Inputs[inputIdx].Prevout.ScriptPubKey); !ok {
		return fmt.Errorf("%w: input %d", ErrNonP2PQHInput, inputIdx)
	}
	if e.Inputs[inputIdx].PartialSig != nil {
		return fmt.Errorf("%w: input %d", ErrAlreadySigned, inputIdx)
	}
	if (sigHashType&0x1f) == txv3.SigHashSingle && inputIdx >= len(e.tx.Outputs) {
		return fmt.Errorf("%w: input %d >= outputs %d", txv3.ErrMissingSingleOutput, inputIdx, len(e.tx.Outputs))
	}
	e.Inputs[inputIdx].SigHashType = sigHashType
	return nil
}

// SetInputOrigin attaches hardened-only key origin metadata to a P2PQH input.
func (e *Envelope) SetInputOrigin(inputIdx int, origin KeyOrigin) error {
	if inputIdx < 0 || inputIdx >= len(e.Inputs) {
		return fmt.Errorf("%w: input %d", ErrOutOfRange, inputIdx)
	}
	if err := origin.Validate(); err != nil {
		return err
	}
	alg, _, ok := txv3.ParseP2PQHScriptPubKey(e.Inputs[inputIdx].Prevout.ScriptPubKey)
	if !ok {
		return fmt.Errorf("%w: input %d", ErrNonP2PQHInput, inputIdx)
	}
	if origin.Algorithm != alg {
		return fmt.Errorf("%w: origin alg 0x%02x != input prevout alg 0x%02x", ErrInvalidOrigin, byte(origin.Algorithm), byte(alg))
	}
	e.Inputs[inputIdx].Origin = cloneOrigin(&origin)
	return nil
}

// SetOutputChangeOrigin attaches hardened-only change origin metadata to a P2PQH output.
// Hardware signers MUST still call VerifyOutputChange with their independently derived
// public key before trusting this output as change.
func (e *Envelope) SetOutputChangeOrigin(outputIdx int, origin KeyOrigin) error {
	if outputIdx < 0 || outputIdx >= len(e.Outputs) {
		return fmt.Errorf("%w: output %d", ErrOutOfRange, outputIdx)
	}
	if err := origin.Validate(); err != nil {
		return err
	}
	alg, _, ok := txv3.ParseP2PQHScriptPubKey(e.tx.Outputs[outputIdx].ScriptPubKey)
	if !ok {
		return fmt.Errorf("%w: output %d", ErrNonP2PQHOutput, outputIdx)
	}
	if origin.Algorithm != alg {
		return fmt.Errorf("%w: origin alg 0x%02x != output scriptPubKey alg 0x%02x", ErrInvalidOrigin, byte(origin.Algorithm), byte(alg))
	}
	e.Outputs[outputIdx].ChangeOrigin = cloneOrigin(&origin)
	return nil
}

// VerifyOutputChange verifies in constant time that derivedPubKey (derived
// independently by the hardware signer from Outputs[outputIdx].ChangeOrigin)
// hashes to the exact P2PQH commitment locked in tx.Outputs[outputIdx].ScriptPubKey.
func (e *Envelope) VerifyOutputChange(outputIdx int, derivedPubKey []byte) error {
	if outputIdx < 0 || outputIdx >= len(e.Outputs) {
		return fmt.Errorf("%w: output %d", ErrOutOfRange, outputIdx)
	}
	origin := e.Outputs[outputIdx].ChangeOrigin
	if origin == nil {
		return fmt.Errorf("%w: output %d", ErrChangeNotDeclared, outputIdx)
	}
	alg, expectedHash, ok := txv3.ParseP2PQHScriptPubKey(e.tx.Outputs[outputIdx].ScriptPubKey)
	if !ok {
		return fmt.Errorf("%w: output %d", ErrNonP2PQHOutput, outputIdx)
	}
	if origin.Algorithm != alg {
		return fmt.Errorf("%w: origin alg 0x%02x != output alg 0x%02x", ErrChangeMismatch, byte(origin.Algorithm), byte(alg))
	}
	spec, err := pqc.SpecOf(alg)
	if err != nil {
		return err
	}
	if len(derivedPubKey) != spec.PubKeyBytes {
		return fmt.Errorf("%w: got %d bytes, want %d", pqc.ErrInvalidKeySize, len(derivedPubKey), spec.PubKeyBytes)
	}
	gotHash, err := address.PubKeyHash(alg, derivedPubKey)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(gotHash[:], expectedHash[:]) != 1 {
		return ErrChangeMismatch
	}
	return nil
}

// Inspect computes exact conservative fee/value accounting and human-display
// summaries without mutating the envelope. Host-declared change outputs are
// reported in UnverifiedDeclaredChangeKoinu and are NOT subtracted from
// ExternalOutputKoinu. To subtract independently verified self-change, call
// InspectVerified with the signer's own derived change public keys.
func (e *Envelope) Inspect() (*Summary, error) {
	return e.InspectVerified(nil)
}

// InspectVerified computes exact fee/value accounting after cryptographically
// verifying every (outputIdx -> derivedPubKey) entry via VerifyOutputChange.
// Any verification failure aborts and returns an error. Only verified change
// outputs are counted in VerifiedChangeKoinu and excluded from ExternalOutputKoinu.
func (e *Envelope) InspectVerified(derivedChangePubKeys map[int][]byte) (*Summary, error) {
	verified := make(map[int]bool, len(derivedChangePubKeys))
	for outIdx, pubKey := range derivedChangePubKeys {
		if err := e.VerifyOutputChange(outIdx, pubKey); err != nil {
			return nil, err
		}
		verified[outIdx] = true
	}

	id, err := e.EnvelopeID()
	if err != nil {
		return nil, err
	}
	stripped, err := e.tx.SerializeStripped()
	if err != nil {
		return nil, err
	}

	s := &Summary{
		EnvelopeID: id,
		Network:    e.Network,
		Inputs:     make([]InputSummary, len(e.Inputs)),
		Outputs:    make([]OutputSummary, len(e.Outputs)),
	}

	// Estimate witness bytes (actual for signed P2PQH, exact SpecOf for unsigned P2PQH, 1B for empty).
	estWitnessBytes := 2 // marker + flag
	for i, in := range e.Inputs {
		if in.Prevout.ValueKoinu < 0 {
			return nil, fmt.Errorf("%w: negative prevout value at input %d", txv3.ErrInvalidWitnessEntry, i)
		}
		sum, err := addUint64(s.TotalInputKoinu, uint64(in.Prevout.ValueKoinu))
		if err != nil {
			return nil, err
		}
		s.TotalInputKoinu = sum

		alg, pkHash, isP2PQH := txv3.ParseP2PQHScriptPubKey(in.Prevout.ScriptPubKey)
		row := InputSummary{
			Index:           i,
			PrevTxID:        e.tx.Inputs[i].PrevTxID,
			PrevVout:        e.tx.Inputs[i].PrevVout,
			ValueKoinu:      uint64(in.Prevout.ValueKoinu),
			IsP2PQH:         isP2PQH,
			SigHashType:     in.SigHashType,
			HasOrigin:       in.Origin != nil,
			Signed:          in.PartialSig != nil,
			IsLegacyOrOther: !isP2PQH,
		}
		if isP2PQH {
			if !in.SigHashType.Valid() {
				return nil, fmt.Errorf("%w: input %d sighash 0x%02x", txv3.ErrInvalidSigHashType, i, byte(in.SigHashType))
			}
			if (in.SigHashType&0x1f) == txv3.SigHashSingle && i >= len(e.tx.Outputs) {
				return nil, fmt.Errorf("%w: input %d >= outputs %d", txv3.ErrMissingSingleOutput, i, len(e.tx.Outputs))
			}
			s.P2PQHInputCount++
			row.Algorithm = alg
			row.CommitsAllInputs, row.CommitsAllOutputs, row.RestrictedSigHashScope, row.SigHashScopeLabel = describeSigHashScope(in.SigHashType)
			if row.RestrictedSigHashScope {
				s.HasRestrictedSigHash = true
			}
			addr, err := address.EncodeP2PQHHash(e.Network, alg, pkHash)
			if err != nil {
				return nil, err
			}
			row.Address = addr
			if in.PartialSig != nil {
				s.SignedCount++
			} else {
				s.UnsignedCount++
			}
			spec, err := pqc.SpecOf(alg)
			if err != nil {
				return nil, err
			}
			// entry_type(1) + alg(1) + sighash(1) + cs(pk) + pk + cs(sig) + sig
			estWitnessBytes += 3 + compactSizeLen(uint64(spec.PubKeyBytes)) + spec.PubKeyBytes +
				compactSizeLen(uint64(spec.SigBytes)) + spec.SigBytes
		} else {
			s.LegacyInputCount++
			row.SigHashScopeLabel = "LEGACY_OR_OTHER (not covered by PQSigHash)"
			estWitnessBytes += 1 // WitnessEmpty
		}
		s.Inputs[i] = row
	}

	for i, out := range e.tx.Outputs {
		if out.ValueKoinu < 0 {
			return nil, fmt.Errorf("%w: negative output value at output %d", txv3.ErrInvalidWitnessEntry, i)
		}
		val := uint64(out.ValueKoinu)
		sum, err := addUint64(s.TotalOutputKoinu, val)
		if err != nil {
			return nil, err
		}
		s.TotalOutputKoinu = sum

		alg, pkHash, isP2PQH := txv3.ParseP2PQHScriptPubKey(out.ScriptPubKey)
		hasChange := e.Outputs[i].ChangeOrigin != nil
		isVerifiedChange := hasChange && verified[i]
		row := OutputSummary{
			Index:           i,
			ValueKoinu:      val,
			IsP2PQH:         isP2PQH,
			HasChangeOrigin: hasChange,
			ChangeVerified:  isVerifiedChange,
			IsLegacyOrOther: !isP2PQH,
		}
		if isP2PQH {
			row.Algorithm = alg
			addr, err := address.EncodeP2PQHHash(e.Network, alg, pkHash)
			if err != nil {
				return nil, err
			}
			row.Address = addr
		}
		if isVerifiedChange {
			s.VerifiedChangeKoinu, err = addUint64(s.VerifiedChangeKoinu, val)
			if err != nil {
				return nil, err
			}
		} else {
			if hasChange {
				s.UnverifiedDeclaredChangeKoinu, err = addUint64(s.UnverifiedDeclaredChangeKoinu, val)
				if err != nil {
					return nil, err
				}
			}
			s.ExternalOutputKoinu, err = addUint64(s.ExternalOutputKoinu, val)
			if err != nil {
				return nil, err
			}
		}
		s.Outputs[i] = row
	}

	if s.TotalOutputKoinu > s.TotalInputKoinu {
		return nil, fmt.Errorf("%w: outputs=%d > inputs=%d", ErrNegativeFee, s.TotalOutputKoinu, s.TotalInputKoinu)
	}
	s.FeeKoinu = s.TotalInputKoinu - s.TotalOutputKoinu
	s.AllP2PQHInputsSigned = s.UnsignedCount == 0
	s.LegacyVerificationOutstanding = s.LegacyInputCount > 0
	s.EnvelopeFeeBoundByAllP2PQH = s.P2PQHInputCount > 0 && !s.HasRestrictedSigHash && !s.LegacyVerificationOutstanding
	baseBytes := len(stripped)
	s.EstimatedWireBytes = baseBytes + estWitnessBytes
	weight := 4*baseBytes + estWitnessBytes
	s.EstimatedVBytes = (weight + 3) / 4
	return s, nil
}

// SignInput signs P2PQH inputIdx using kp and attaches the verified PartialSig.
// Any failure leaves the envelope unchanged.
func (e *Envelope) SignInput(inputIdx int, kp *pqc.KeyPair) error {
	if inputIdx < 0 || inputIdx >= len(e.Inputs) {
		return fmt.Errorf("%w: input %d", ErrOutOfRange, inputIdx)
	}
	if kp == nil {
		return pqc.ErrInvalidKeySize
	}
	prevouts := e.prevoutsSlice()
	tmp := cloneUnsignedTx(e.tx)
	if err := txv3.SignP2PQHInput(tmp, prevouts, inputIdx, e.Network, e.Inputs[inputIdx].SigHashType, kp); err != nil {
		return err
	}
	entry := tmp.Witnesses[inputIdx]
	if err := e.verifyPartialSig(inputIdx, &entry, prevouts); err != nil {
		return err
	}
	e.Inputs[inputIdx].PartialSig = &entry
	return nil
}

// SignMatching signs every unsigned P2PQH input whose prevout commitment matches
// one of the supplied keys using a single PrecomputeHashes pass.
// All matching inputs are signed and verified before mutating the envelope.
func (e *Envelope) SignMatching(keys ...*pqc.KeyPair) (int, error) {
	if len(keys) == 0 {
		return 0, nil
	}
	type indexedKey struct {
		alg    pqc.AlgorithmID
		pkHash [32]byte
		kp     *pqc.KeyPair
	}
	var validKeys []indexedKey
	for _, kp := range keys {
		if kp == nil {
			return 0, pqc.ErrInvalidKeySize
		}
		spec, err := pqc.SpecOf(kp.Algorithm)
		if err != nil {
			return 0, err
		}
		if len(kp.PublicKey) != spec.PubKeyBytes || len(kp.PrivateKey) != spec.PrivKeyBytes {
			return 0, pqc.ErrInvalidKeySize
		}
		h, err := address.PubKeyHash(kp.Algorithm, kp.PublicKey)
		if err != nil {
			return 0, err
		}
		validKeys = append(validKeys, indexedKey{alg: kp.Algorithm, pkHash: h, kp: kp})
	}

	var reqs []txv3.InputSignRequest
	for i, in := range e.Inputs {
		if in.PartialSig != nil {
			continue
		}
		alg, pkHash, ok := txv3.ParseP2PQHScriptPubKey(in.Prevout.ScriptPubKey)
		if !ok {
			continue
		}
		for _, k := range validKeys {
			if k.alg == alg && subtle.ConstantTimeCompare(k.pkHash[:], pkHash[:]) == 1 {
				reqs = append(reqs, txv3.InputSignRequest{
					InputIndex:  i,
					SigHashType: in.SigHashType,
					KeyPair:     k.kp,
				})
				break
			}
		}
	}
	if len(reqs) == 0 {
		return 0, nil
	}

	prevouts := e.prevoutsSlice()
	tmp := cloneUnsignedTx(e.tx)
	if err := txv3.SignP2PQHInputs(tmp, prevouts, e.Network, reqs); err != nil {
		return 0, err
	}
	for _, req := range reqs {
		w := tmp.Witnesses[req.InputIndex]
		if err := e.verifyPartialSig(req.InputIndex, &w, prevouts); err != nil {
			return 0, err
		}
	}
	for _, req := range reqs {
		w := tmp.Witnesses[req.InputIndex]
		e.Inputs[req.InputIndex].PartialSig = &w
	}
	return len(reqs), nil
}

// Combine merges one or more PSBT-PQ v1 envelopes representing the same unsigned
// transaction and prevout set (identical Network, EnvelopeID, and per-input
// SigHashType). Every partial signature is cryptographically verified, and
// conflicting signatures or key origins are rejected. Input envelopes are never mutated.
func Combine(envelopes ...*Envelope) (*Envelope, error) {
	if len(envelopes) == 0 {
		return nil, ErrEnvelopeMismatch
	}
	for _, env := range envelopes {
		if env == nil {
			return nil, ErrEnvelopeMismatch
		}
	}

	base := envelopes[0].Clone()
	baseID, err := base.EnvelopeID()
	if err != nil {
		return nil, err
	}
	prevouts := base.prevoutsSlice()
	for i := range base.Inputs {
		if base.Inputs[i].Origin != nil {
			if err := base.SetInputOrigin(i, *base.Inputs[i].Origin); err != nil {
				return nil, err
			}
		}
		if base.Inputs[i].PartialSig != nil {
			if err := base.verifyPartialSig(i, base.Inputs[i].PartialSig, prevouts); err != nil {
				return nil, err
			}
		}
	}
	for i := range base.Outputs {
		if base.Outputs[i].ChangeOrigin != nil {
			if err := base.SetOutputChangeOrigin(i, *base.Outputs[i].ChangeOrigin); err != nil {
				return nil, err
			}
		}
	}

	for idx := 1; idx < len(envelopes); idx++ {
		other := envelopes[idx]
		if other.Network != base.Network {
			return nil, fmt.Errorf("%w: network %q != %q", ErrEnvelopeMismatch, other.Network, base.Network)
		}
		otherID, err := other.EnvelopeID()
		if err != nil {
			return nil, err
		}
		if subtle.ConstantTimeCompare(baseID[:], otherID[:]) != 1 {
			return nil, fmt.Errorf("%w: EnvelopeID differs at index %d", ErrEnvelopeMismatch, idx)
		}
		if len(other.Inputs) != len(base.Inputs) || len(other.Outputs) != len(base.Outputs) {
			return nil, ErrEnvelopeMismatch
		}

		for i := range other.Inputs {
			if other.Inputs[i].SigHashType != base.Inputs[i].SigHashType {
				return nil, fmt.Errorf("%w: input %d sighash 0x%02x != 0x%02x",
					ErrEnvelopeMismatch, i, byte(other.Inputs[i].SigHashType), byte(base.Inputs[i].SigHashType))
			}
			if other.Inputs[i].Origin != nil {
				if base.Inputs[i].Origin == nil {
					if err := base.SetInputOrigin(i, *other.Inputs[i].Origin); err != nil {
						return nil, err
					}
				} else if !base.Inputs[i].Origin.Equal(other.Inputs[i].Origin) {
					return nil, fmt.Errorf("%w: input %d", ErrConflictingOrigin, i)
				}
			}
			if other.Inputs[i].PartialSig != nil {
				if err := base.verifyPartialSig(i, other.Inputs[i].PartialSig, prevouts); err != nil {
					return nil, err
				}
				if base.Inputs[i].PartialSig == nil {
					base.Inputs[i].PartialSig = cloneWitnessEntry(other.Inputs[i].PartialSig)
				} else if !witnessEntriesEqual(base.Inputs[i].PartialSig, other.Inputs[i].PartialSig) {
					return nil, fmt.Errorf("%w: input %d", ErrConflictingSignature, i)
				}
			}
		}

		for i := range other.Outputs {
			if other.Outputs[i].ChangeOrigin != nil {
				if base.Outputs[i].ChangeOrigin == nil {
					if err := base.SetOutputChangeOrigin(i, *other.Outputs[i].ChangeOrigin); err != nil {
						return nil, err
					}
				} else if !base.Outputs[i].ChangeOrigin.Equal(other.Outputs[i].ChangeOrigin) {
					return nil, fmt.Errorf("%w: output %d", ErrConflictingOrigin, i)
				}
			}
		}
	}

	return base, nil
}

// Finalize assembles an offline DIP-PQ-0003 extended Tx v3 from the envelope
// and verifies all native P2PQH inputs via txv3.VerifyAllP2PQHInputs.
//
// Scope limits:
//   - Only native P2PQH inputs are verified; non-P2PQH (legacy) inputs receive
//     WitnessEmpty (0x00) and their legacy Script evaluation remains outstanding.
//   - Stock Dogecoin Core 1.14.9 does not decode this extended Tx v3 wire format;
//     the returned Tx is an offline prototype artifact, not broadcastable on any
//     public Dogecoin network.
func (e *Envelope) Finalize() (*txv3.Tx, error) {
	finalTx := cloneUnsignedTx(e.tx)
	finalTx.Witnesses = make([]txv3.PQWitnessEntry, len(e.Inputs))
	prevouts := e.prevoutsSlice()

	for i, in := range e.Inputs {
		_, _, isP2PQH := txv3.ParseP2PQHScriptPubKey(in.Prevout.ScriptPubKey)
		if isP2PQH {
			if in.PartialSig == nil {
				return nil, fmt.Errorf("%w: input %d", ErrIncompleteSignatures, i)
			}
			finalTx.Witnesses[i] = *cloneWitnessEntry(in.PartialSig)
		} else {
			if in.PartialSig != nil {
				return nil, fmt.Errorf("%w: non-P2PQH input %d carries partial PQ witness", ErrInvalidPartialSig, i)
			}
			finalTx.Witnesses[i] = txv3.PQWitnessEntry{Type: txv3.WitnessEmpty}
		}
	}

	if err := txv3.VerifyAllP2PQHInputs(finalTx, prevouts, e.Network); err != nil {
		return nil, err
	}
	return finalTx, nil
}

// MarshalBinary serializes the envelope into canonical DIP-PQ-0006 wire format.
func (e *Envelope) MarshalBinary() ([]byte, error) {
	netByte, err := encodeNetwork(e.Network)
	if err != nil {
		return nil, err
	}
	if len(e.Inputs) == 0 || len(e.Inputs) > MaxInputs || len(e.Outputs) == 0 || len(e.Outputs) > MaxOutputs {
		return nil, ErrBoundsExceeded
	}
	stripped, err := e.tx.SerializeStripped()
	if err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	buf.WriteString(Magic)
	buf.WriteByte(FormatVersion)
	buf.WriteByte(netByte)
	writeCompactSize(&buf, uint64(len(stripped)))
	buf.Write(stripped)

	for i, in := range e.Inputs {
		if in.Prevout.ValueKoinu < 0 {
			return nil, fmt.Errorf("%w: negative prevout value at input %d", txv3.ErrInvalidWitnessEntry, i)
		}
		if len(in.Prevout.ScriptPubKey) > MaxScriptLen {
			return nil, ErrBoundsExceeded
		}
		if !in.SigHashType.Valid() {
			return nil, fmt.Errorf("%w: input %d", txv3.ErrInvalidSigHashType, i)
		}
		_ = binary.Write(&buf, binary.LittleEndian, in.Prevout.ValueKoinu)
		writeCompactSize(&buf, uint64(len(in.Prevout.ScriptPubKey)))
		buf.Write(in.Prevout.ScriptPubKey)
		buf.WriteByte(byte(in.SigHashType))

		if in.Origin != nil {
			if err := in.Origin.Validate(); err != nil {
				return nil, err
			}
			buf.WriteByte(0x01)
			writeKeyOrigin(&buf, in.Origin)
		} else {
			buf.WriteByte(0x00)
		}

		if in.PartialSig != nil {
			spec, err := pqc.SpecOf(in.PartialSig.AlgID)
			if err != nil {
				return nil, err
			}
			if in.PartialSig.Type != txv3.WitnessP2PQH ||
				in.PartialSig.SigHashType != in.SigHashType ||
				len(in.PartialSig.PubKey) != spec.PubKeyBytes ||
				len(in.PartialSig.Signature) != spec.SigBytes {
				return nil, fmt.Errorf("%w: input %d", ErrInvalidPartialSig, i)
			}
			buf.WriteByte(0x01)
			buf.WriteByte(byte(in.PartialSig.AlgID))
			writeCompactSize(&buf, uint64(len(in.PartialSig.PubKey)))
			buf.Write(in.PartialSig.PubKey)
			writeCompactSize(&buf, uint64(len(in.PartialSig.Signature)))
			buf.Write(in.PartialSig.Signature)
		} else {
			buf.WriteByte(0x00)
		}
	}

	for _, out := range e.Outputs {
		if out.ChangeOrigin != nil {
			if err := out.ChangeOrigin.Validate(); err != nil {
				return nil, err
			}
			buf.WriteByte(0x01)
			writeKeyOrigin(&buf, out.ChangeOrigin)
		} else {
			buf.WriteByte(0x00)
		}
	}

	if buf.Len() > MaxEnvelopeBytes {
		return nil, fmt.Errorf("%w: %d > %d", ErrBoundsExceeded, buf.Len(), MaxEnvelopeBytes)
	}
	return buf.Bytes(), nil
}

// UnmarshalBinary parses a DIP-PQ-0006 binary envelope, enforcing all structural,
// value, derivation-path, and cryptographic partial-signature invariants.
func UnmarshalBinary(raw []byte) (*Envelope, error) {
	if len(raw) > MaxEnvelopeBytes {
		return nil, fmt.Errorf("%w: %d > %d", ErrBoundsExceeded, len(raw), MaxEnvelopeBytes)
	}
	r := bytes.NewReader(raw)
	var header [6]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, ErrInvalidMagic
	}
	if string(header[0:4]) != Magic {
		return nil, ErrInvalidMagic
	}
	if header[4] != FormatVersion {
		return nil, fmt.Errorf("%w: 0x%02x", ErrUnsupportedVersion, header[4])
	}
	net, err := decodeNetwork(header[5])
	if err != nil {
		return nil, err
	}

	txLen, err := readCompactSize(r)
	if err != nil {
		return nil, err
	}
	if txLen == 0 || txLen > uint64(r.Len()) {
		return nil, txv3.ErrEmptyTx
	}
	txRaw := make([]byte, txLen)
	if _, err := io.ReadFull(r, txRaw); err != nil {
		return nil, err
	}
	tx, err := deserializeStrippedTxV3(txRaw)
	if err != nil {
		return nil, err
	}
	if len(tx.Inputs) > MaxInputs || len(tx.Outputs) > MaxOutputs {
		return nil, ErrBoundsExceeded
	}

	prevouts := make([]txv3.TxOut, len(tx.Inputs))
	sigHashes := make([]txv3.SigHashType, len(tx.Inputs))
	origins := make([]*KeyOrigin, len(tx.Inputs))
	partialSigs := make([]*txv3.PQWitnessEntry, len(tx.Inputs))

	for i := range tx.Inputs {
		var val int64
		if err := binary.Read(r, binary.LittleEndian, &val); err != nil {
			return nil, err
		}
		if val < 0 {
			return nil, fmt.Errorf("%w: negative prevout value at input %d", txv3.ErrInvalidWitnessEntry, i)
		}
		spkLen, err := readCompactSize(r)
		if err != nil {
			return nil, err
		}
		if spkLen > MaxScriptLen || spkLen > uint64(r.Len()) {
			return nil, ErrBoundsExceeded
		}
		spk := make([]byte, spkLen)
		if _, err := io.ReadFull(r, spk); err != nil {
			return nil, err
		}
		prevouts[i] = txv3.TxOut{ValueKoinu: val, ScriptPubKey: spk}

		shByte, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		sh := txv3.SigHashType(shByte)
		if !sh.Valid() {
			return nil, fmt.Errorf("%w: 0x%02x", txv3.ErrInvalidSigHashType, shByte)
		}
		sigHashes[i] = sh

		hasOrigin, err := readBoolByte(r)
		if err != nil {
			return nil, err
		}
		if hasOrigin {
			orig, err := readKeyOrigin(r)
			if err != nil {
				return nil, err
			}
			origins[i] = orig
		}

		hasSig, err := readBoolByte(r)
		if err != nil {
			return nil, err
		}
		if hasSig {
			algByte, err := r.ReadByte()
			if err != nil {
				return nil, err
			}
			alg := pqc.AlgorithmID(algByte)
			spec, err := pqc.SpecOf(alg)
			if err != nil {
				return nil, err
			}
			pkLen, err := readCompactSize(r)
			if err != nil {
				return nil, err
			}
			if pkLen != uint64(spec.PubKeyBytes) || pkLen > uint64(r.Len()) {
				return nil, fmt.Errorf("%w: pubkey len %d != %d", ErrInvalidPartialSig, pkLen, spec.PubKeyBytes)
			}
			pk := make([]byte, pkLen)
			if _, err := io.ReadFull(r, pk); err != nil {
				return nil, err
			}
			sigLen, err := readCompactSize(r)
			if err != nil {
				return nil, err
			}
			if sigLen != uint64(spec.SigBytes) || sigLen > uint64(r.Len()) {
				return nil, fmt.Errorf("%w: sig len %d != %d", ErrInvalidPartialSig, sigLen, spec.SigBytes)
			}
			sig := make([]byte, sigLen)
			if _, err := io.ReadFull(r, sig); err != nil {
				return nil, err
			}
			partialSigs[i] = &txv3.PQWitnessEntry{
				Type:        txv3.WitnessP2PQH,
				AlgID:       alg,
				SigHashType: sh,
				PubKey:      pk,
				Signature:   sig,
			}
		}
	}

	changeOrigins := make([]*KeyOrigin, len(tx.Outputs))
	for i := range tx.Outputs {
		hasChange, err := readBoolByte(r)
		if err != nil {
			return nil, err
		}
		if hasChange {
			orig, err := readKeyOrigin(r)
			if err != nil {
				return nil, err
			}
			changeOrigins[i] = orig
		}
	}

	if r.Len() != 0 {
		return nil, fmt.Errorf("%w: %d bytes remaining", ErrTrailingBytes, r.Len())
	}

	env, err := New(net, tx, prevouts)
	if err != nil {
		return nil, err
	}
	for i := range env.Inputs {
		_, _, isP2PQH := txv3.ParseP2PQHScriptPubKey(prevouts[i].ScriptPubKey)
		if isP2PQH {
			if err := env.SetInputSigHash(i, sigHashes[i]); err != nil {
				return nil, err
			}
		} else if sigHashes[i] != txv3.SigHashAll {
			return nil, fmt.Errorf("%w: non-P2PQH input %d must use default SIGHASH_ALL", ErrNonP2PQHInput, i)
		}
		if origins[i] != nil {
			if err := env.SetInputOrigin(i, *origins[i]); err != nil {
				return nil, err
			}
		}
	}
	for i := range env.Outputs {
		if changeOrigins[i] != nil {
			if err := env.SetOutputChangeOrigin(i, *changeOrigins[i]); err != nil {
				return nil, err
			}
		}
	}

	// Verify every decoded partial signature against prevout commitments and PQSigHash.
	for i, ps := range partialSigs {
		if ps == nil {
			continue
		}
		if err := env.verifyPartialSig(i, ps, prevouts); err != nil {
			return nil, err
		}
		env.Inputs[i].PartialSig = ps
	}
	return env, nil
}

// MarshalBase64 returns the standard base64 text encoding of MarshalBinary.
func (e *Envelope) MarshalBase64() (string, error) {
	raw, err := e.MarshalBinary()
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

// UnmarshalBase64 decodes a standard base64 text envelope via UnmarshalBinary.
func UnmarshalBase64(encoded string) (*Envelope, error) {
	if len(encoded) > base64.StdEncoding.EncodedLen(MaxEnvelopeBytes) {
		return nil, ErrBoundsExceeded
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	return UnmarshalBinary(raw)
}

// --- Internal helpers ---

func (e *Envelope) prevoutsSlice() []txv3.TxOut {
	out := make([]txv3.TxOut, len(e.Inputs))
	for i, in := range e.Inputs {
		out[i] = in.Prevout
	}
	return out
}

func (e *Envelope) verifyPartialSig(inputIdx int, w *txv3.PQWitnessEntry, prevouts []txv3.TxOut) error {
	if w == nil || w.Type != txv3.WitnessP2PQH {
		return fmt.Errorf("%w: input %d", ErrInvalidPartialSig, inputIdx)
	}
	alg, pkHash, ok := txv3.ParseP2PQHScriptPubKey(prevouts[inputIdx].ScriptPubKey)
	if !ok {
		return fmt.Errorf("%w: input %d", ErrNonP2PQHInput, inputIdx)
	}
	if w.AlgID != alg {
		return fmt.Errorf("%w: input %d witness alg 0x%02x != prevout alg 0x%02x", ErrInvalidPartialSig, inputIdx, byte(w.AlgID), byte(alg))
	}
	if w.SigHashType != e.Inputs[inputIdx].SigHashType {
		return fmt.Errorf("%w: input %d sighash 0x%02x != expected 0x%02x", ErrInvalidPartialSig, inputIdx, byte(w.SigHashType), byte(e.Inputs[inputIdx].SigHashType))
	}
	spec, err := pqc.SpecOf(alg)
	if err != nil {
		return err
	}
	if len(w.PubKey) != spec.PubKeyBytes || len(w.Signature) != spec.SigBytes {
		return fmt.Errorf("%w: input %d invalid key/signature length", ErrInvalidPartialSig, inputIdx)
	}
	gotHash, err := address.PubKeyHash(alg, w.PubKey)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(gotHash[:], pkHash[:]) != 1 {
		return fmt.Errorf("%w: input %d", txv3.ErrPubKeyHashMismatch, inputIdx)
	}

	view := &txv3.Tx{
		Version:   e.tx.Version,
		Inputs:    e.tx.Inputs,
		Outputs:   e.tx.Outputs,
		Witnesses: make([]txv3.PQWitnessEntry, len(e.tx.Inputs)),
		LockTime:  e.tx.LockTime,
	}
	view.Witnesses[inputIdx] = *w
	if err := txv3.VerifyP2PQHInput(view, prevouts, inputIdx, e.Network); err != nil {
		return fmt.Errorf("%w: input %d: %v", ErrInvalidPartialSig, inputIdx, err)
	}
	return nil
}

func classifyPrevoutScript(spk []byte) (isP2PQH bool, err error) {
	_, _, ok := txv3.ParseP2PQHScriptPubKey(spk)
	if ok {
		return true, nil
	}
	// Reject native v0 envelope with unsupported/reserved algorithm ID (same rule as txv3.VerifyAllP2PQHInputs).
	if len(spk) == 36 && spk[0] == 0x00 && spk[1] == 0x22 && spk[2] == address.Version0 {
		return false, txv3.ErrInvalidScriptPubKey
	}
	return false, nil
}

func cloneUnsignedTx(tx *txv3.Tx) *txv3.Tx {
	cp := &txv3.Tx{
		Version:  tx.Version,
		Inputs:   make([]txv3.TxIn, len(tx.Inputs)),
		Outputs:  make([]txv3.TxOut, len(tx.Outputs)),
		LockTime: tx.LockTime,
	}
	for i, in := range tx.Inputs {
		cp.Inputs[i] = txv3.TxIn{
			PrevTxID:  in.PrevTxID,
			PrevVout:  in.PrevVout,
			ScriptSig: bytes.Clone(in.ScriptSig),
			Sequence:  in.Sequence,
		}
	}
	for i, out := range tx.Outputs {
		cp.Outputs[i] = txv3.TxOut{
			ValueKoinu:   out.ValueKoinu,
			ScriptPubKey: bytes.Clone(out.ScriptPubKey),
		}
	}
	return cp
}

func cloneWitnessEntry(w *txv3.PQWitnessEntry) *txv3.PQWitnessEntry {
	if w == nil {
		return nil
	}
	return &txv3.PQWitnessEntry{
		Type:        w.Type,
		AlgID:       w.AlgID,
		SigHashType: w.SigHashType,
		PubKey:      bytes.Clone(w.PubKey),
		Signature:   bytes.Clone(w.Signature),
		Nonce:       w.Nonce,
	}
}

func witnessEntriesEqual(a, b *txv3.PQWitnessEntry) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Type == b.Type &&
		a.AlgID == b.AlgID &&
		a.SigHashType == b.SigHashType &&
		bytes.Equal(a.PubKey, b.PubKey) &&
		bytes.Equal(a.Signature, b.Signature) &&
		a.Nonce == b.Nonce
}

func deserializeStrippedTxV3(raw []byte) (*txv3.Tx, error) {
	r := bytes.NewReader(raw)
	var ver int32
	if err := binary.Read(r, binary.LittleEndian, &ver); err != nil {
		return nil, err
	}
	if ver != txv3.Version3 {
		return nil, fmt.Errorf("%w: got %d", txv3.ErrInvalidVersion, ver)
	}
	inCount, err := readCompactSize(r)
	if err != nil {
		return nil, err
	}
	if inCount == 0 || inCount > MaxInputs {
		return nil, ErrBoundsExceeded
	}
	inputs := make([]txv3.TxIn, inCount)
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
		if sLen > MaxScriptLen || sLen > uint64(r.Len()) {
			return nil, ErrBoundsExceeded
		}
		if sLen > 0 {
			inputs[i].ScriptSig = make([]byte, sLen)
			if _, err := io.ReadFull(r, inputs[i].ScriptSig); err != nil {
				return nil, err
			}
		}
		if err := binary.Read(r, binary.LittleEndian, &inputs[i].Sequence); err != nil {
			return nil, err
		}
	}
	outCount, err := readCompactSize(r)
	if err != nil {
		return nil, err
	}
	if outCount == 0 || outCount > MaxOutputs {
		return nil, ErrBoundsExceeded
	}
	outputs := make([]txv3.TxOut, outCount)
	for i := range outputs {
		if err := binary.Read(r, binary.LittleEndian, &outputs[i].ValueKoinu); err != nil {
			return nil, err
		}
		if outputs[i].ValueKoinu < 0 {
			return nil, txv3.ErrInvalidWitnessEntry
		}
		sLen, err := readCompactSize(r)
		if err != nil {
			return nil, err
		}
		if sLen > MaxScriptLen || sLen > uint64(r.Len()) {
			return nil, ErrBoundsExceeded
		}
		outputs[i].ScriptPubKey = make([]byte, sLen)
		if _, err := io.ReadFull(r, outputs[i].ScriptPubKey); err != nil {
			return nil, err
		}
	}
	var lockTime uint32
	if err := binary.Read(r, binary.LittleEndian, &lockTime); err != nil {
		return nil, err
	}
	if r.Len() != 0 {
		return nil, ErrTrailingBytes
	}
	return &txv3.Tx{
		Version:  ver,
		Inputs:   inputs,
		Outputs:  outputs,
		LockTime: lockTime,
	}, nil
}

func describeSigHashScope(mode txv3.SigHashType) (allInputs, allOutputs, restricted bool, label string) {
	switch mode {
	case txv3.SigHashAll:
		return true, true, false, "SIGHASH_ALL (commits all supplied inputs and outputs)"
	case txv3.SigHashSingle:
		return true, false, true, "SIGHASH_SINGLE (restricted: commits matching output only; other outputs and final fee are NOT bound)"
	case txv3.SigHashAllAnyoneCanPay:
		return false, true, true, "SIGHASH_ALL|ANYONECANPAY (restricted: omits aggregate input commitments; other inputs and final fee are NOT bound)"
	case txv3.SigHashSingleAnyoneCanPay:
		return false, false, true, "SIGHASH_SINGLE|ANYONECANPAY (restricted: commits own input and matching output only; other inputs, outputs, and final fee are NOT bound)"
	default:
		return false, false, true, "UNKNOWN_SIGHASH"
	}
}

func encodeNetwork(net address.Network) (byte, error) {
	switch net {
	case address.Mainnet:
		return netIDMainnet, nil
	case address.Testnet:
		return netIDTestnet, nil
	case address.Regtest:
		return netIDRegtest, nil
	default:
		return 0, fmt.Errorf("%w: %q", ErrInvalidNetwork, net)
	}
}

func decodeNetwork(b byte) (address.Network, error) {
	switch b {
	case netIDMainnet:
		return address.Mainnet, nil
	case netIDTestnet:
		return address.Testnet, nil
	case netIDRegtest:
		return address.Regtest, nil
	default:
		return "", fmt.Errorf("%w: 0x%02x", ErrInvalidNetwork, b)
	}
}

func writeKeyOrigin(w *bytes.Buffer, o *KeyOrigin) {
	w.Write(o.MasterFingerprint[:])
	w.WriteByte(byte(o.Algorithm))
	w.WriteByte(byte(len(o.Path)))
	for _, elem := range o.Path {
		_ = binary.Write(w, binary.LittleEndian, elem)
	}
}

func readKeyOrigin(r *bytes.Reader) (*KeyOrigin, error) {
	var fp [4]byte
	if _, err := io.ReadFull(r, fp[:]); err != nil {
		return nil, err
	}
	algByte, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	depth, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	if depth == 0 || int(depth) > MaxPathDepth {
		return nil, fmt.Errorf("%w: depth %d", ErrInvalidOrigin, depth)
	}
	path := make([]uint32, depth)
	for i := range path {
		if err := binary.Read(r, binary.LittleEndian, &path[i]); err != nil {
			return nil, err
		}
	}
	orig := &KeyOrigin{
		MasterFingerprint: fp,
		Algorithm:         pqc.AlgorithmID(algByte),
		Path:              path,
	}
	if err := orig.Validate(); err != nil {
		return nil, err
	}
	return orig, nil
}

func readBoolByte(r *bytes.Reader) (bool, error) {
	b, err := r.ReadByte()
	if err != nil {
		return false, err
	}
	switch b {
	case 0x00:
		return false, nil
	case 0x01:
		return true, nil
	default:
		return false, fmt.Errorf("%w: invalid flag byte 0x%02x", ErrInvalidOrigin, b)
	}
}

func addUint64(a, b uint64) (uint64, error) {
	if a > math.MaxUint64-b {
		return 0, ErrValueOverflow
	}
	return a + b, nil
}

func compactSizeLen(n uint64) int {
	switch {
	case n < 0xfd:
		return 1
	case n <= 0xffff:
		return 3
	case n <= 0xffffffff:
		return 5
	default:
		return 9
	}
}

func writeCompactSize(w *bytes.Buffer, n uint64) {
	switch {
	case n < 0xfd:
		w.WriteByte(byte(n))
	case n <= 0xffff:
		w.WriteByte(0xfd)
		_ = binary.Write(w, binary.LittleEndian, uint16(n))
	case n <= 0xffffffff:
		w.WriteByte(0xfe)
		_ = binary.Write(w, binary.LittleEndian, uint32(n))
	default:
		w.WriteByte(0xff)
		_ = binary.Write(w, binary.LittleEndian, n)
	}
}

func readCompactSize(r *bytes.Reader) (uint64, error) {
	b, err := r.ReadByte()
	if err != nil {
		return 0, err
	}
	switch {
	case b < 0xfd:
		return uint64(b), nil
	case b == 0xfd:
		var v uint16
		if err := binary.Read(r, binary.LittleEndian, &v); err != nil {
			return 0, err
		}
		if v < 0xfd {
			return 0, ErrNonMinimalCompact
		}
		return uint64(v), nil
	case b == 0xfe:
		var v uint32
		if err := binary.Read(r, binary.LittleEndian, &v); err != nil {
			return 0, err
		}
		if v <= 0xffff {
			return 0, ErrNonMinimalCompact
		}
		return uint64(v), nil
	default:
		var v uint64
		if err := binary.Read(r, binary.LittleEndian, &v); err != nil {
			return 0, err
		}
		if v <= 0xffffffff {
			return 0, ErrNonMinimalCompact
		}
		return v, nil
	}
}
