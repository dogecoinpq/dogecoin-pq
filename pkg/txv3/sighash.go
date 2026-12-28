package txv3

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"fmt"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

const (
	// SigHashTag is the tagged-hash prefix for DIP-PQ-0003 §4 PQSigHash.
	SigHashTag = "dogecoin-pq:sighash:v3"
	// CoinbaseCommitmentPrefix is the 4-byte OP_RETURN magic prefix for block PQ witness commitments.
	CoinbaseCommitmentPrefix = "dpqw"
)

var sigHashTagHash = sha256.Sum256([]byte(SigHashTag))

// SigningContext returns the network-bound FIPS 204/205 & Hybrid signing context
// specified in DIP-PQ-0003 §4.
func SigningContext(net address.Network) (string, error) {
	switch net {
	case address.Mainnet:
		return "dogecoin-pq:tx:v3:mainnet", nil
	case address.Testnet:
		return "dogecoin-pq:tx:v3:testnet", nil
	case address.Regtest:
		return "dogecoin-pq:tx:v3:regtest", nil
	default:
		return "", fmt.Errorf("%w: unsupported network %q", address.ErrInvalidAddress, net)
	}
}

// P2PQHScriptPubKey builds the 36-byte native DIP-PQ-0003 §3.1 P2PQH scriptPubKey:
// OP_0 (0x00) || OP_PUSHBYTES_34 (0x22) || version(0x00) || algID(1B) || pkHash(32B).
func P2PQHScriptPubKey(alg pqc.AlgorithmID, pkHash [32]byte) ([]byte, error) {
	if _, err := pqc.SpecOf(alg); err != nil {
		return nil, err
	}
	out := make([]byte, 36)
	out[0] = 0x00
	out[1] = 0x22
	out[2] = address.Version0
	out[3] = byte(alg)
	copy(out[4:], pkHash[:])
	return out, nil
}

// ScriptPubKeyFromAddress converts a Bech32m P2PQH address into its 36-byte native scriptPubKey.
func ScriptPubKeyFromAddress(addr string) ([]byte, *address.Decoded, error) {
	dec, err := address.DecodeP2PQH(addr)
	if err != nil {
		return nil, nil, err
	}
	spk, err := P2PQHScriptPubKey(dec.Algorithm, dec.PubKeyHash)
	if err != nil {
		return nil, nil, err
	}
	return spk, dec, nil
}

// ParseP2PQHScriptPubKey parses a 36-byte native DIP-PQ-0003 §3.1 P2PQH scriptPubKey.
func ParseP2PQHScriptPubKey(script []byte) (alg pqc.AlgorithmID, pkHash [32]byte, ok bool) {
	if len(script) != 36 || script[0] != 0x00 || script[1] != 0x22 || script[2] != address.Version0 {
		return 0, pkHash, false
	}
	alg = pqc.AlgorithmID(script[3])
	if _, err := pqc.SpecOf(alg); err != nil {
		return 0, pkHash, false
	}
	copy(pkHash[:], script[4:36])
	return alg, pkHash, true
}

// PrecomputedHashes stores the five O(N) reusable SHA-256 commitments computed
// once per v3 transaction (DIP-PQ-0003 §4).
type PrecomputedHashes struct {
	Prevouts      [32]byte
	Amounts       [32]byte
	ScriptPubKeys [32]byte
	Sequences     [32]byte
	Outputs       [32]byte
}

// PrecomputeHashes computes the five linear-time transaction-wide SHA-256 digests.
func PrecomputeHashes(tx *Tx, prevouts []TxOut) (*PrecomputedHashes, error) {
	if tx == nil {
		return nil, ErrEmptyTx
	}
	if err := tx.validateStructure(false); err != nil {
		return nil, err
	}
	if len(prevouts) != len(tx.Inputs) {
		return nil, fmt.Errorf("%w: prevouts len %d != inputs len %d", ErrInvalidWitnessEntry, len(prevouts), len(tx.Inputs))
	}

	hPrev := sha256.New()
	hAmt := sha256.New()
	hSpk := sha256.New()
	hSeq := sha256.New()
	var buf bytes.Buffer

	for i, in := range tx.Inputs {
		hPrev.Write(in.PrevTxID[:])
		var voutBuf [4]byte
		binary.LittleEndian.PutUint32(voutBuf[:], in.PrevVout)
		hPrev.Write(voutBuf[:])

		if prevouts[i].ValueKoinu < 0 {
			return nil, fmt.Errorf("%w: negative prevout value at input %d", ErrInvalidWitnessEntry, i)
		}
		var amtBuf [8]byte
		binary.LittleEndian.PutUint64(amtBuf[:], uint64(prevouts[i].ValueKoinu))
		hAmt.Write(amtBuf[:])

		buf.Reset()
		writeCompactSize(&buf, uint64(len(prevouts[i].ScriptPubKey)))
		buf.Write(prevouts[i].ScriptPubKey)
		hSpk.Write(buf.Bytes())

		var seqBuf [4]byte
		binary.LittleEndian.PutUint32(seqBuf[:], in.Sequence)
		hSeq.Write(seqBuf[:])
	}

	hOut := sha256.New()
	for i, out := range tx.Outputs {
		if out.ValueKoinu < 0 {
			return nil, fmt.Errorf("%w: negative output value at output %d", ErrInvalidWitnessEntry, i)
		}
		buf.Reset()
		_ = binary.Write(&buf, binary.LittleEndian, out.ValueKoinu)
		writeCompactSize(&buf, uint64(len(out.ScriptPubKey)))
		buf.Write(out.ScriptPubKey)
		hOut.Write(buf.Bytes())
	}

	var p PrecomputedHashes
	copy(p.Prevouts[:], hPrev.Sum(nil))
	copy(p.Amounts[:], hAmt.Sum(nil))
	copy(p.ScriptPubKeys[:], hSpk.Sum(nil))
	copy(p.Sequences[:], hSeq.Sum(nil))
	copy(p.Outputs[:], hOut.Sum(nil))
	return &p, nil
}

// SigHashCache computes the five DIP-PQ-0003 §4 transaction-wide aggregate hashes
// exactly once and reuses them across multi-input signing and verification for a
// fixed transaction and matching prevouts slice.
type SigHashCache struct {
	tx              *Tx
	prevouts        []TxOut
	pre             *PrecomputedHashes
	precomputeCalls int
	inputsCount     int
	outputsCount    int
}

// NewSigHashCache builds a reusable single-pass aggregate hash cache for tx and prevouts.
func NewSigHashCache(tx *Tx, prevouts []TxOut) (*SigHashCache, error) {
	pre, err := PrecomputeHashes(tx, prevouts)
	if err != nil {
		return nil, err
	}
	return &SigHashCache{
		tx:              tx,
		prevouts:        prevouts,
		pre:             pre,
		precomputeCalls: 1,
		inputsCount:     len(tx.Inputs),
		outputsCount:    len(tx.Outputs),
	}, nil
}

// Precomputed returns a copy of the cached transaction-wide aggregate hashes.
func (c *SigHashCache) Precomputed() PrecomputedHashes {
	return *c.pre
}

// SigHash computes inputIdx's PQSigHash reusing the cached aggregate hashes.
func (c *SigHashCache) SigHash(inputIdx int, sigHashType SigHashType, alg pqc.AlgorithmID) ([32]byte, error) {
	if c == nil || c.tx == nil || len(c.tx.Inputs) != c.inputsCount || len(c.tx.Outputs) != c.outputsCount || len(c.prevouts) != c.inputsCount {
		return [32]byte{}, fmt.Errorf("%w: sighash cache does not match transaction shape", ErrInvalidWitnessEntry)
	}
	return PQSigHash(c.tx, c.prevouts, c.pre, inputIdx, sigHashType, alg)
}

// SignP2PQHInput signs inputIdx reusing the cached transaction-wide aggregate hashes.
// If any check or signing step fails, tx is left completely unchanged.
func (c *SigHashCache) SignP2PQHInput(inputIdx int, net address.Network, sigHashType SigHashType, kp *pqc.KeyPair) error {
	if c == nil || c.tx == nil || len(c.tx.Inputs) != c.inputsCount || len(c.tx.Outputs) != c.outputsCount || len(c.prevouts) != c.inputsCount {
		return fmt.Errorf("%w: sighash cache does not match transaction shape", ErrInvalidWitnessEntry)
	}
	return signP2PQHInputWithPre(c.tx, c.prevouts, c.pre, inputIdx, net, sigHashType, kp)
}

// VerifyP2PQHInput verifies inputIdx reusing the cached transaction-wide aggregate hashes.
func (c *SigHashCache) VerifyP2PQHInput(inputIdx int, net address.Network) error {
	if c == nil || c.tx == nil || len(c.tx.Inputs) != c.inputsCount || len(c.tx.Outputs) != c.outputsCount || len(c.prevouts) != c.inputsCount {
		return fmt.Errorf("%w: sighash cache does not match transaction shape", ErrInvalidWitnessEntry)
	}
	return verifyP2PQHInputWithPre(c.tx, c.prevouts, c.pre, inputIdx, net)
}

// InputSignRequest specifies signing parameters for one P2PQH input in SignP2PQHInputs.
type InputSignRequest struct {
	InputIndex  int
	SigHashType SigHashType
	KeyPair     *pqc.KeyPair
}

// SignP2PQHInputs signs multiple P2PQH inputs of a fixed Tx v3 using a single
// PrecomputeHashes pass. All inputs are validated and signed before mutating tx;
// any error leaves tx completely unchanged and preserves existing witness entries.
func SignP2PQHInputs(tx *Tx, prevouts []TxOut, net address.Network, reqs []InputSignRequest) error {
	if tx == nil {
		return ErrEmptyTx
	}
	if tx.Version != Version3 {
		return ErrInvalidVersion
	}
	if tx.IsCoinbase() {
		return fmt.Errorf("%w: cannot P2PQH-sign coinbase transaction", ErrInvalidWitnessEntry)
	}
	if len(tx.Witnesses) != 0 && len(tx.Witnesses) != len(tx.Inputs) {
		return fmt.Errorf("%w: got %d witnesses for %d inputs", ErrWitnessCountMismatch, len(tx.Witnesses), len(tx.Inputs))
	}
	if len(reqs) == 0 {
		return nil
	}
	cache, err := NewSigHashCache(tx, prevouts)
	if err != nil {
		return err
	}

	seen := make(map[int]struct{}, len(reqs))
	entries := make(map[int]PQWitnessEntry, len(reqs))
	for _, req := range reqs {
		if _, dup := seen[req.InputIndex]; dup {
			return fmt.Errorf("%w: duplicate input index %d", ErrInvalidWitnessEntry, req.InputIndex)
		}
		seen[req.InputIndex] = struct{}{}
		entry, err := buildP2PQHWitness(tx, prevouts, cache.pre, req.InputIndex, net, req.SigHashType, req.KeyPair)
		if err != nil {
			return err
		}
		entries[req.InputIndex] = entry
	}

	// Commit atomically only after every requested input succeeded.
	if len(tx.Witnesses) == 0 {
		tx.Witnesses = make([]PQWitnessEntry, len(tx.Inputs))
	}
	for idx, entry := range entries {
		tx.Inputs[idx].ScriptSig = nil
		tx.Witnesses[idx] = entry
	}
	return nil
}

// VerifyAllP2PQHInputs verifies every P2PQH input in tx using a single
// PrecomputeHashes pass. Non-P2PQH (legacy) inputs must carry WitnessEmpty (0x00)
// and are skipped by this helper (legacy Script evaluation is out of scope).
func VerifyAllP2PQHInputs(tx *Tx, prevouts []TxOut, net address.Network) error {
	if tx == nil {
		return ErrEmptyTx
	}
	if tx.Version != Version3 {
		return ErrInvalidVersion
	}
	if tx.IsCoinbase() {
		return ErrCoinbaseNonceMisuse
	}
	if len(tx.Witnesses) != len(tx.Inputs) {
		return fmt.Errorf("%w: got %d witnesses for %d inputs", ErrWitnessCountMismatch, len(tx.Witnesses), len(tx.Inputs))
	}
	cache, err := NewSigHashCache(tx, prevouts)
	if err != nil {
		return err
	}
	for i := range tx.Inputs {
		_, _, isP2PQH := ParseP2PQHScriptPubKey(prevouts[i].ScriptPubKey)
		if isP2PQH {
			if err := cache.VerifyP2PQHInput(i, net); err != nil {
				return err
			}
			continue
		}
		if tx.Witnesses[i].Type != WitnessEmpty {
			return fmt.Errorf("%w: non-P2PQH input %d must carry 0x00 empty witness, got 0x%02x", ErrInvalidWitnessEntry, i, tx.Witnesses[i].Type)
		}
	}
	return nil
}

// PQSigHash computes the 32-byte linear-time DIP-PQ-0003 §4 sighash digest for inputIdx.
func PQSigHash(tx *Tx, prevouts []TxOut, pre *PrecomputedHashes, inputIdx int, sigHashType SigHashType, alg pqc.AlgorithmID) ([32]byte, error) {
	var zero [32]byte
	if tx == nil {
		return zero, ErrEmptyTx
	}
	if tx.Version != Version3 {
		return zero, ErrInvalidVersion
	}
	if !sigHashType.Valid() {
		return zero, fmt.Errorf("%w: 0x%02x", ErrInvalidSigHashType, byte(sigHashType))
	}
	if _, err := pqc.SpecOf(alg); err != nil {
		return zero, err
	}
	if inputIdx < 0 || inputIdx >= len(tx.Inputs) || len(prevouts) != len(tx.Inputs) {
		return zero, fmt.Errorf("%w: input index %d out of range", ErrInvalidWitnessEntry, inputIdx)
	}
	if pre == nil {
		var err error
		pre, err = PrecomputeHashes(tx, prevouts)
		if err != nil {
			return zero, err
		}
	}

	anyoneCanPay := (sigHashType & 0x80) != 0
	baseType := sigHashType & 0x1f

	hashPrevouts := pre.Prevouts
	hashAmounts := pre.Amounts
	hashScriptPubKeys := pre.ScriptPubKeys
	hashSequences := pre.Sequences
	hashOutputs := pre.Outputs

	if anyoneCanPay {
		hashPrevouts = zero
		hashAmounts = zero
		hashScriptPubKeys = zero
		hashSequences = zero
	}
	if baseType == SigHashSingle {
		hashSequences = zero
		if inputIdx >= len(tx.Outputs) {
			return zero, fmt.Errorf("%w: input %d >= outputs %d", ErrMissingSingleOutput, inputIdx, len(tx.Outputs))
		}
		var outBuf bytes.Buffer
		out := tx.Outputs[inputIdx]
		if out.ValueKoinu < 0 {
			return zero, fmt.Errorf("%w: negative output value", ErrInvalidWitnessEntry)
		}
		_ = binary.Write(&outBuf, binary.LittleEndian, out.ValueKoinu)
		writeCompactSize(&outBuf, uint64(len(out.ScriptPubKey)))
		outBuf.Write(out.ScriptPubKey)
		hashOutputs = sha256.Sum256(outBuf.Bytes())
	}

	h := sha256.New()
	h.Write(sigHashTagHash[:])
	h.Write(sigHashTagHash[:])
	h.Write([]byte{0x00, byte(sigHashType)}) // epoch=0x00 || sighash_type

	var u32 [4]byte
	binary.LittleEndian.PutUint32(u32[:], uint32(tx.Version))
	h.Write(u32[:])
	binary.LittleEndian.PutUint32(u32[:], tx.LockTime)
	h.Write(u32[:])

	h.Write(hashPrevouts[:])
	h.Write(hashAmounts[:])
	h.Write(hashScriptPubKeys[:])
	h.Write(hashSequences[:])
	h.Write(hashOutputs[:])

	binary.LittleEndian.PutUint32(u32[:], uint32(inputIdx))
	h.Write(u32[:])
	h.Write(tx.Inputs[inputIdx].PrevTxID[:])
	binary.LittleEndian.PutUint32(u32[:], tx.Inputs[inputIdx].PrevVout)
	h.Write(u32[:])

	var amtBuf [8]byte
	binary.LittleEndian.PutUint64(amtBuf[:], uint64(prevouts[inputIdx].ValueKoinu))
	h.Write(amtBuf[:])
	h.Write([]byte{byte(alg)})

	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return digest, nil
}

// SignP2PQHInput signs a single inputIdx of a Tx v3 against prevouts and populates
// tx.Witnesses[inputIdx]. For multi-input transactions, prefer NewSigHashCache or
// SignP2PQHInputs so transaction-wide aggregate hashes are computed only once.
//
// Consistency & atomicity guarantees:
//   - Non-v3 transactions are rejected with ErrInvalidVersion.
//   - Pre-populated witness slices whose length differs from len(tx.Inputs) are
//     rejected with ErrWitnessCountMismatch (never silently overwritten).
//   - Other inputs' witness entries are preserved; any error leaves tx unchanged.
func SignP2PQHInput(tx *Tx, prevouts []TxOut, inputIdx int, net address.Network, sigHashType SigHashType, kp *pqc.KeyPair) error {
	return signP2PQHInputWithPre(tx, prevouts, nil, inputIdx, net, sigHashType, kp)
}

func signP2PQHInputWithPre(tx *Tx, prevouts []TxOut, pre *PrecomputedHashes, inputIdx int, net address.Network, sigHashType SigHashType, kp *pqc.KeyPair) error {
	if tx == nil {
		return ErrEmptyTx
	}
	if tx.Version != Version3 {
		return ErrInvalidVersion
	}
	if tx.IsCoinbase() {
		return fmt.Errorf("%w: cannot P2PQH-sign coinbase transaction", ErrInvalidWitnessEntry)
	}
	if len(tx.Witnesses) != 0 && len(tx.Witnesses) != len(tx.Inputs) {
		return fmt.Errorf("%w: got %d witnesses for %d inputs", ErrWitnessCountMismatch, len(tx.Witnesses), len(tx.Inputs))
	}
	entry, err := buildP2PQHWitness(tx, prevouts, pre, inputIdx, net, sigHashType, kp)
	if err != nil {
		return err
	}
	if len(tx.Witnesses) == 0 {
		tx.Witnesses = make([]PQWitnessEntry, len(tx.Inputs))
	}
	tx.Inputs[inputIdx].ScriptSig = nil
	tx.Witnesses[inputIdx] = entry
	return nil
}

func buildP2PQHWitness(tx *Tx, prevouts []TxOut, pre *PrecomputedHashes, inputIdx int, net address.Network, sigHashType SigHashType, kp *pqc.KeyPair) (PQWitnessEntry, error) {
	if kp == nil {
		return PQWitnessEntry{}, pqc.ErrInvalidKeySize
	}
	if inputIdx < 0 || inputIdx >= len(tx.Inputs) || len(prevouts) != len(tx.Inputs) {
		return PQWitnessEntry{}, fmt.Errorf("%w: input index %d out of range", ErrInvalidWitnessEntry, inputIdx)
	}
	alg, pkHash, ok := ParseP2PQHScriptPubKey(prevouts[inputIdx].ScriptPubKey)
	if !ok {
		return PQWitnessEntry{}, ErrInvalidScriptPubKey
	}
	if alg != kp.Algorithm {
		return PQWitnessEntry{}, fmt.Errorf("%w: key alg 0x%02x != scriptPubKey alg 0x%02x", ErrPubKeyHashMismatch, byte(kp.Algorithm), byte(alg))
	}
	gotHash, err := address.PubKeyHash(alg, kp.PublicKey)
	if err != nil {
		return PQWitnessEntry{}, err
	}
	if subtle.ConstantTimeCompare(gotHash[:], pkHash[:]) != 1 {
		return PQWitnessEntry{}, ErrPubKeyHashMismatch
	}
	ctxStr, err := SigningContext(net)
	if err != nil {
		return PQWitnessEntry{}, err
	}
	digest, err := PQSigHash(tx, prevouts, pre, inputIdx, sigHashType, alg)
	if err != nil {
		return PQWitnessEntry{}, err
	}
	sig, err := pqc.Sign(alg, kp.PrivateKey, digest[:], []byte(ctxStr))
	if err != nil {
		return PQWitnessEntry{}, err
	}
	return PQWitnessEntry{
		Type:        WitnessP2PQH,
		AlgID:       alg,
		SigHashType: sigHashType,
		PubKey:      bytes.Clone(kp.PublicKey),
		Signature:   sig,
	}, nil
}

// VerifyP2PQHInput executes all five native DIP-PQ-0003 §3.1 P2PQH validation steps
// for a single input. For multi-input transactions, prefer NewSigHashCache or
// VerifyAllP2PQHInputs so transaction-wide aggregate hashes are computed only once.
func VerifyP2PQHInput(tx *Tx, prevouts []TxOut, inputIdx int, net address.Network) error {
	return verifyP2PQHInputWithPre(tx, prevouts, nil, inputIdx, net)
}

func verifyP2PQHInputWithPre(tx *Tx, prevouts []TxOut, pre *PrecomputedHashes, inputIdx int, net address.Network) error {
	if tx == nil {
		return ErrEmptyTx
	}
	if tx.Version != Version3 {
		return ErrInvalidVersion
	}
	if tx.IsCoinbase() {
		return ErrCoinbaseNonceMisuse
	}
	if len(tx.Witnesses) != len(tx.Inputs) {
		return ErrWitnessCountMismatch
	}
	if inputIdx < 0 || inputIdx >= len(tx.Inputs) || len(prevouts) != len(tx.Inputs) {
		return fmt.Errorf("%w: input index %d out of range", ErrInvalidWitnessEntry, inputIdx)
	}
	// Step 1: empty scriptSig and entry_type == 0x01
	if len(tx.Inputs[inputIdx].ScriptSig) != 0 {
		return ErrNonEmptyScriptSig
	}
	w := tx.Witnesses[inputIdx]
	if w.Type != WitnessP2PQH {
		return fmt.Errorf("%w: expected 0x01, got 0x%02x", ErrInvalidWitnessEntry, w.Type)
	}
	// Step 2: algID matches scriptPubKey and is active
	alg, pkHash, ok := ParseP2PQHScriptPubKey(prevouts[inputIdx].ScriptPubKey)
	if !ok {
		return ErrInvalidScriptPubKey
	}
	if w.AlgID != alg {
		return fmt.Errorf("%w: witness alg 0x%02x != output alg 0x%02x", ErrInvalidWitnessEntry, byte(w.AlgID), byte(alg))
	}
	spec, err := pqc.SpecOf(alg)
	if err != nil {
		return err
	}
	if len(w.PubKey) != spec.PubKeyBytes || len(w.Signature) != spec.SigBytes {
		return ErrInvalidWitnessEntry
	}
	// Step 3: exact 32-byte PubKeyHash commitment check (constant time)
	gotHash, err := address.PubKeyHash(alg, w.PubKey)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(gotHash[:], pkHash[:]) != 1 {
		return ErrPubKeyHashMismatch
	}
	// Step 4: linear PQSigHash (reuses cached aggregates when pre != nil)
	digest, err := PQSigHash(tx, prevouts, pre, inputIdx, w.SigHashType, alg)
	if err != nil {
		return err
	}
	// Step 5: network-bound PQC signature verification
	ctxStr, err := SigningContext(net)
	if err != nil {
		return err
	}
	valid, err := pqc.Verify(alg, w.PubKey, digest[:], w.Signature, []byte(ctxStr))
	if err != nil || !valid {
		return ErrSignatureVerifyFail
	}
	return nil
}

// ComputeWitnessMerkleRoot computes the double-SHA256 Merkle root of block wtxids
// with coinbase wtxid (index 0) forced to 32 zero bytes (DIP-PQ-0003 §2.1).
func ComputeWitnessMerkleRoot(wtxids [][32]byte) [32]byte {
	if len(wtxids) == 0 {
		return [32]byte{}
	}
	level := make([][32]byte, len(wtxids))
	copy(level, wtxids)
	level[0] = [32]byte{} // Coinbase wtxid is fixed to 32 zero bytes

	for len(level) > 1 {
		if len(level)%2 == 1 {
			level = append(level, level[len(level)-1])
		}
		next := make([][32]byte, len(level)/2)
		var pair [64]byte
		for i := 0; i < len(level); i += 2 {
			copy(pair[:32], level[i][:])
			copy(pair[32:], level[i+1][:])
			next[i/2] = doubleSHA256(pair[:])
		}
		level = next
	}
	return level[0]
}

// BuildCoinbaseCommitmentScript builds the 38-byte DIP-PQ-0003 §2.1 OP_RETURN script:
// OP_RETURN (0x6a) || OP_PUSHBYTES_36 (0x24) || "dpqw" || SHA256d(witnessRoot || nonce).
func BuildCoinbaseCommitmentScript(witnessRoot, nonce [32]byte) []byte {
	var preimage [64]byte
	copy(preimage[:32], witnessRoot[:])
	copy(preimage[32:], nonce[:])
	commitment := doubleSHA256(preimage[:])

	out := make([]byte, 38)
	out[0] = 0x6a // OP_RETURN
	out[1] = 0x24 // 36 bytes
	copy(out[2:6], []byte(CoinbaseCommitmentPrefix))
	copy(out[6:38], commitment[:])
	return out
}

// ValidateBlockV3 checks ONLY the supplied v3 transactions' DIP-PQ-0003 §2.1
// coinbase "dpqw" witness commitment and §5.2 candidate block-level totals
// (MaxBlockWeight, MaxBlockBaseBytes, MaxBlockPQSigOps).
//
// Scope boundary:
//   - It does NOT authenticate transaction inputs, verify PQC/legacy signatures,
//     or check UTXO existence/value conservation.
//   - It does NOT model legacy (nVersion < 3) transactions mixed in the block,
//     the 80-byte block header, transaction-count CompactSize, or AuxPoW overhead.
//   - It enforces candidate block validity caps only, NOT per-transaction relay
//     policy (see CheckStandardLimits for relay policy checks).
func ValidateBlockV3(txs []*Tx) error {
	if len(txs) < 2 {
		return fmt.Errorf("%w: v3 block requires coinbase plus at least one non-coinbase v3 tx", ErrInvalidCommitment)
	}
	cb := txs[0]
	if cb == nil || !cb.IsCoinbase() || cb.Version != Version3 || len(cb.Witnesses) != 1 || cb.Witnesses[0].Type != WitnessCoinbaseNonce {
		return fmt.Errorf("%w: coinbase must be v3 with a single 0xFE witness nonce", ErrInvalidCommitment)
	}

	wtxids := make([][32]byte, len(txs))
	totalWeight := 0
	totalBase := 0
	totalSigOps := 0
	for i, tx := range txs {
		if tx == nil {
			return fmt.Errorf("%w: nil tx at index %d", ErrInvalidCommitment, i)
		}
		if i > 0 && tx.IsCoinbase() {
			return fmt.Errorf("%w: duplicate coinbase at index %d", ErrInvalidCommitment, i)
		}
		w, base, _, err := tx.Weight()
		if err != nil {
			return err
		}
		so, err := tx.PQSigOps()
		if err != nil {
			return err
		}
		totalWeight += w
		totalBase += base
		totalSigOps += so

		wtxid, err := tx.WTxID()
		if err != nil {
			return err
		}
		wtxids[i] = wtxid
	}
	if totalWeight > MaxBlockWeight {
		return fmt.Errorf("%w: block weight %d > %d", ErrLimitsExceeded, totalWeight, MaxBlockWeight)
	}
	if totalBase > MaxBlockBaseBytes {
		return fmt.Errorf("%w: block base bytes %d > %d", ErrLimitsExceeded, totalBase, MaxBlockBaseBytes)
	}
	if totalSigOps > MaxBlockPQSigOps {
		return fmt.Errorf("%w: block PQ SigOps %d > %d", ErrLimitsExceeded, totalSigOps, MaxBlockPQSigOps)
	}

	root := ComputeWitnessMerkleRoot(wtxids)
	expectedScript := BuildCoinbaseCommitmentScript(root, cb.Witnesses[0].Nonce)

	// DIP-PQ-0003 §2.1: coinbase MUST contain exactly one "dpqw" commitment output.
	matches := 0
	for _, out := range cb.Outputs {
		if len(out.ScriptPubKey) >= 6 && out.ScriptPubKey[0] == 0x6a && out.ScriptPubKey[1] == 0x24 && string(out.ScriptPubKey[2:6]) == CoinbaseCommitmentPrefix {
			matches++
			if len(out.ScriptPubKey) != len(expectedScript) || subtle.ConstantTimeCompare(out.ScriptPubKey, expectedScript) != 1 {
				return fmt.Errorf("%w: coinbase dpqw digest mismatch", ErrInvalidCommitment)
			}
		}
	}
	if matches != 1 {
		return fmt.Errorf("%w: expected exactly 1 dpqw commitment output, found %d", ErrInvalidCommitment, matches)
	}
	return nil
}
