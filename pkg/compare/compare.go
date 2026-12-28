// Package compare models and compares Dogecoin L1 post-quantum upgrade tracks
// under identical transaction input/output mixes at 0%, 10%, 50%, and 100% PQ
// adoption rates:
//
//   - Track A ("dips12_opcode_1mb" for pinned draft profiles, or
//     "dips12_size_extrapolation_1mb" for local-only algorithms): Upstream
//     dogecoin/dips#12 bare-output template (with OP_2DROP/OP_DROP/OP_1 cleanup
//     tail and separate <=520B push runs for sig+sighash and pubkey) under the
//     1 MB legacy block cap (including serialized header AuxPoW proof).
//   - Track B ("dip0003_txv3_8mwu"): Local DIP-PQ-0003 typed Tx v3 structured PQ
//     witness under candidate 8,000,000 WU / 1,000,000 base-byte / 4,000 PQ-SigOps caps.
//
// Scope boundary: All block capacity numbers are modeled projections from exact
// wire framing and single-core signature timings — NOT measured Dogecoin Core
// node propagation, relay, UTXO DB I/O, or IBD benchmarks. Local pkg/pqc
// algorithm IDs and upstream dogecoin/dips#12 draft IDs are kept strictly distinct.
package compare

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
)

const (
	// Consensus / chain constants for Dogecoin modeling.
	LegacyMaxBlockBytes   = 1_000_000
	DIP0003MaxBlockWeight = 8_000_000
	DIP0003MaxBaseBytes   = 1_000_000
	DIP0003MaxPQSigOps    = 4_000
	MaxScriptElementSize  = 520
	BlockIntervalSeconds  = 60.0
	BlocksPerYear         = 525_600.0 // 365 * 24 * 60

	// Block overhead assumptions. Dogecoin Core serializes the AuxPoW proof inside
	// CBlockHeader and validates the complete stripped block (including AuxPoW)
	// against the base block-size limit (primitives/block.h & CheckBlock).
	BlockHeaderBytes    = 80
	DefaultAuxPoWBytes  = 600 // Typical serialized merged-mining AuxPoW header proof
	LegacyCoinbaseBytes = 180 // Typical legacy coinbase tx
	V3CoinbaseBaseBytes = 225 // v3 coinbase including 38B "dpqw" OP_RETURN commitment
	V3CoinbaseWitBytes  = 35  // marker(1) + flag(1) + 0xFE(1) + nonce(32)
	TxCountCompactBytes = 3   // Conservative CompactSize for block tx count (>252)

	// Legacy P2PKH per-input/per-output exact wire sizing.
	LegacyP2PKHScriptSigBytes = 107 // push(1)+DER(72)+push(1)+compressed_pk(33)
	LegacyP2PKHOutputSpkBytes = 25  // OP_DUP OP_HASH160 <20B> OP_EQUALVERIFY OP_CHECKSIG

	// Local DIP-PQ-0003 native P2PQH output scriptPubKey: OP_0(1) + push34(1) + ver(1) + alg(1) + sha256(32) = 36B
	DIP0003P2PQHOutputSpkBytes = 36
)

var (
	ErrInvalidConfig = errors.New("compare: invalid comparison configuration")
)

// TrackID identifies one of the compared L1 design tracks.
type TrackID string

const (
	TrackDips12Opcode1MB       TrackID = "dips12_opcode_1mb"
	TrackDips12Extrapolated1MB TrackID = "dips12_size_extrapolation_1mb"
	TrackDIP0003TxV38MWU       TrackID = "dip0003_txv3_8mwu"
)

// DraftProfileInfo maps a local pkg/pqc AlgorithmID to its corresponding pinned
// dogecoin/dips#12 draft algorithm byte, without conflating the two registries.
// Local-only schemes (ML-DSA-65, Hybrid 0x11) return ("none", false).
func DraftProfileInfo(alg pqc.AlgorithmID) (draftAlgIDHex string, supported bool) {
	switch alg {
	case pqc.AlgMLDSA44:
		// Local 0x01 <-> pinned dogecoin/dips#12 draft ID 0x03
		return "0x03", true
	case pqc.AlgSLHDSASHA2128s:
		// Local 0x03 <-> pinned dogecoin/dips#12 draft ID 0x02
		return "0x02", true
	default:
		return "none", false
	}
}

// TxTemplate defines a transaction input/output shape and its relative share in the workload mix.
type TxTemplate struct {
	Name    string  `json:"name"`
	Inputs  int     `json:"inputs"`
	Outputs int     `json:"outputs"`
	Weight  float64 `json:"weight"` // Relative frequency; all weights must sum to > 0
}

// DefaultWorkloadMix represents a realistic payment-heavy UTXO workload:
// 60% 1-in-2-out payments, 25% 2-in-2-out consolidation spends, 15% 1-in-1-out sweeps.
func DefaultWorkloadMix() []TxTemplate {
	return []TxTemplate{
		{Name: "1-in-2-out", Inputs: 1, Outputs: 2, Weight: 0.60},
		{Name: "2-in-2-out", Inputs: 2, Outputs: 2, Weight: 0.25},
		{Name: "1-in-1-out", Inputs: 1, Outputs: 1, Weight: 0.15},
	}
}

// DefaultAdoptionLevels matches docs/upstream-interop.md §3 capacity evaluation criteria.
func DefaultAdoptionLevels() []int {
	return []int{0, 10, 50, 100}
}

// Config controls a dual-track L1 workload comparison run.
type Config struct {
	Algorithm        pqc.AlgorithmID
	WorkloadMix      []TxTemplate
	AdoptionPcts     []int
	AuxPoWBytes      int
	VerifyIterations int
	OverrideVerifyMs *VerifyTimings // Optional deterministic timings for unit tests
}

// VerifyTimings holds measured single-signature verification times (in milliseconds).
type VerifyTimings struct {
	ECDSAVerifyMs float64 `json:"ecdsa_verify_ms"`
	PQVerifyMs    float64 `json:"pq_verify_ms"`
}

// TrackRow summarizes modeled block projections, wire/disk growth, and single-core
// verification CPU for one track at one PQ adoption percentage.
type TrackRow struct {
	Track                  TrackID `json:"track"`
	TrackAlgIDHex          string  `json:"track_alg_id_hex"`
	SizeOnlyExtrapolation  bool    `json:"size_only_extrapolation"`
	AdoptionPct            int     `json:"adoption_pct"`
	TxPerBlock             int     `json:"tx_per_block"`
	LegacyTxPerBlock       int     `json:"legacy_tx_per_block"`
	PQTxPerBlock           int     `json:"pq_tx_per_block"`
	TPS                    float64 `json:"tps"`
	LimitingFactor         string  `json:"limiting_factor"`
	BaseBytesPerBlock      int     `json:"base_bytes_per_block"`
	WitnessBytesPerBlock   int     `json:"witness_bytes_per_block"`
	WireBytesPerBlock      int     `json:"wire_bytes_per_block"`
	BlockWeightWU          int     `json:"block_weight_wu"`
	PQSigOpsPerBlock       int     `json:"pq_sigops_per_block"`
	AvgWireBytesPerTx      float64 `json:"avg_wire_bytes_per_tx"`
	AnnualChainGrowthGB    float64 `json:"annual_chain_growth_gb"`
	MinRelayBandwidthKBps  float64 `json:"min_relay_bandwidth_kbps"`
	EstBlockVerifyMs1Core  float64 `json:"est_block_verify_ms_1core"`
	VerifyPctOf60sInterval float64 `json:"verify_pct_of_60s_interval"`
}

// Report is the complete output of a modeled dual-track L1 workload comparison.
type Report struct {
	ResultKind            string        `json:"result_kind"`
	ScopeCaveat           string        `json:"scope_caveat"`
	Algorithm             string        `json:"algorithm"`
	LocalAlgIDHex         string        `json:"local_alg_id_hex"`
	DraftAlgIDHex         string        `json:"draft_alg_id_hex"`
	DraftProfileSupported bool          `json:"draft_profile_supported"`
	DraftTrackNote        string        `json:"draft_track_note"`
	PubKeyBytes           int           `json:"pubkey_bytes"`
	SigBytes              int           `json:"sig_bytes"`
	SigOpsWeight          int           `json:"sigops_weight"`
	AuxPoWBytes           int           `json:"auxpow_bytes"`
	WorkloadMix           []TxTemplate  `json:"workload_mix"`
	MeasuredTimings       VerifyTimings `json:"measured_timings"`
	Rows                  []TrackRow    `json:"rows"`
}

// CompactSizeLen returns the exact minimal CompactSize byte count for n.
func CompactSizeLen(n int) int {
	switch {
	case n < 0xfd:
		return 1
	case n <= 0xffff:
		return 3
	default:
		return 5
	}
}

// PushChunkedScriptBytes returns the exact byte length of splitting payloadBytes
// into <= 520-byte Dogecoin Script data pushes (including each push opcode).
func PushChunkedScriptBytes(payloadBytes int) int {
	if payloadBytes <= 0 {
		return 0
	}
	total := 0
	rem := payloadBytes
	for rem > 0 {
		chunk := rem
		if chunk > MaxScriptElementSize {
			chunk = MaxScriptElementSize
		}
		switch {
		case chunk <= 75:
			total += 1 + chunk
		case chunk <= 255:
			total += 2 + chunk // OP_PUSHDATA1 + 1B len
		default:
			total += 3 + chunk // OP_PUSHDATA2 + 2B len
		}
		rem -= chunk
	}
	return total
}

// Dips12BareScriptPubKeyBytes returns the exact canonical bare scriptPubKey length
// in pinned dogecoin/dips#12 (see pkg/checksigpq/spend.go):
// OP_PUSHBYTES_33(1) + commitment(33) + OP_CHECKSIGPQ(1) + OP_2DROP/OP_DROP cleanup tail + OP_1(1).
// For ML-DSA-44 this is 41 bytes; for SLH-DSA-SHA2-128s this is 45 bytes.
func Dips12BareScriptPubKeyBytes(pubBytes, sigBytes int) int {
	items := 1 + (pubBytes+MaxScriptElementSize-1)/MaxScriptElementSize + (sigBytes+1+MaxScriptElementSize-1)/MaxScriptElementSize
	tailBytes := items/2 + items%2 + 1 // OP_2DROP*(items/2) + OP_DROP*(items%2) + OP_1
	return 35 + tailBytes
}

// Dips12BareScriptSigBytes returns the exact canonical bare scriptSig length
// in pinned dogecoin/dips#12 (see pkg/checksigpq/spend.go), where (sig || sighash)
// and pubkey are pushed in two separate <=520B chunk runs.
// For ML-DSA-44 this is 2,436 + 1,321 = 3,757 bytes.
func Dips12BareScriptSigBytes(pubBytes, sigBytes int) int {
	return PushChunkedScriptBytes(sigBytes+1) + PushChunkedScriptBytes(pubBytes)
}

// LegacyP2PKHTxBytes returns the exact serialized size of a legacy P2PKH transaction.
func LegacyP2PKHTxBytes(inputs, outputs int) int {
	inBytes := 32 + 4 + CompactSizeLen(LegacyP2PKHScriptSigBytes) + LegacyP2PKHScriptSigBytes + 4
	outBytes := 8 + CompactSizeLen(LegacyP2PKHOutputSpkBytes) + LegacyP2PKHOutputSpkBytes
	return 4 + CompactSizeLen(inputs) + inputs*inBytes + CompactSizeLen(outputs) + outputs*outBytes + 4
}

// Dips12BarePQTxBytes returns the exact serialized size of an upstream dogecoin/dips#12
// bare-output PQ spend using separate <=520B push runs and the canonical cleanup tail.
func Dips12BarePQTxBytes(inputs, outputs, pubBytes, sigBytes int) int {
	scriptSigLen := Dips12BareScriptSigBytes(pubBytes, sigBytes)
	spkLen := Dips12BareScriptPubKeyBytes(pubBytes, sigBytes)
	inBytes := 32 + 4 + CompactSizeLen(scriptSigLen) + scriptSigLen + 4
	outBytes := 8 + CompactSizeLen(spkLen) + spkLen
	return 4 + CompactSizeLen(inputs) + inputs*inBytes + CompactSizeLen(outputs) + outputs*outBytes + 4
}

// DIP0003TxV3Sizes returns exact stripped base bytes and extended witness bytes
// (including marker=0x00, flag=0x02, and per-input 0x01 PQWitnessEntry) for a native
// P2PQH Transaction Version 3.
func DIP0003TxV3Sizes(inputs, outputs, pubBytes, sigBytes int) (baseBytes, witnessBytes int) {
	// Stripped tx: empty scriptSig (1B = 0x00) per P2PQH input, 36B P2PQH scriptPubKey per output
	inBase := 32 + 4 + 1 + 4
	outBase := 8 + CompactSizeLen(DIP0003P2PQHOutputSpkBytes) + DIP0003P2PQHOutputSpkBytes
	baseBytes = 4 + CompactSizeLen(inputs) + inputs*inBase + CompactSizeLen(outputs) + outputs*outBase + 4

	// Extended bytes: marker(1) + flag(1) + inputs * (type(1) + alg(1) + sighash(1) + varint(pk) + pk + varint(sig) + sig)
	entryBytes := 1 + 1 + 1 + CompactSizeLen(pubBytes) + pubBytes + CompactSizeLen(sigBytes) + sigBytes
	witnessBytes = 2 + inputs*entryBytes
	return baseBytes, witnessBytes
}

// MeasureVerifyTimings measures real single-signature verification times for both
// classical secp256k1 ECDSA and the selected PQC algorithm on the current CPU.
func MeasureVerifyTimings(alg pqc.AlgorithmID, iterations int) (VerifyTimings, error) {
	if iterations <= 0 {
		iterations = 5
	}
	msg := []byte("dogecoin-pq L1 workload verification benchmark 32B")
	digest := sha256.Sum256(msg)

	// Measure classical secp256k1 ECDSA verify
	ecSK, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		return VerifyTimings{}, err
	}
	ecPK := ecSK.PubKey()
	ecSig := ecdsa.Sign(ecSK, digest[:])
	ecIters := iterations * 20
	if ecIters < 50 {
		ecIters = 50
	}
	t0 := time.Now()
	for i := 0; i < ecIters; i++ {
		if !ecSig.Verify(digest[:], ecPK) {
			return VerifyTimings{}, errors.New("compare: secp256k1 self-verify failed")
		}
	}
	ecMs := float64(time.Since(t0).Microseconds()) / 1000.0 / float64(ecIters)

	// Measure target PQC / Hybrid algorithm verify
	kp, err := pqc.GenerateKey(alg)
	if err != nil {
		return VerifyTimings{}, err
	}
	ctx := []byte(pqc.DefaultContext)
	pqSig, err := pqc.Sign(alg, kp.PrivateKey, digest[:], ctx)
	if err != nil {
		return VerifyTimings{}, err
	}
	pqIters := iterations * 5
	if pqIters < 10 {
		pqIters = 10
	}
	t1 := time.Now()
	for i := 0; i < pqIters; i++ {
		ok, err := pqc.Verify(alg, kp.PublicKey, digest[:], pqSig, ctx)
		if err != nil || !ok {
			return VerifyTimings{}, pqc.ErrInvalidSignature
		}
	}
	pqMs := float64(time.Since(t1).Microseconds()) / 1000.0 / float64(pqIters)

	return VerifyTimings{
		ECDSAVerifyMs: ecMs,
		PQVerifyMs:    pqMs,
	}, nil
}

// Run executes the modeled dual-track L1 comparison across all configured adoption percentages.
func Run(cfg Config) (*Report, error) {
	spec, err := pqc.SpecOf(cfg.Algorithm)
	if err != nil {
		return nil, err
	}
	mix := cfg.WorkloadMix
	if len(mix) == 0 {
		mix = DefaultWorkloadMix()
	}
	totalWeight := 0.0
	for _, tmpl := range mix {
		if tmpl.Inputs <= 0 || tmpl.Outputs <= 0 || tmpl.Weight <= 0 || math.IsNaN(tmpl.Weight) || math.IsInf(tmpl.Weight, 0) {
			return nil, fmt.Errorf("%w: invalid workload template %+v", ErrInvalidConfig, tmpl)
		}
		totalWeight += tmpl.Weight
	}
	if totalWeight <= 0 {
		return nil, fmt.Errorf("%w: workload mix total weight must be positive", ErrInvalidConfig)
	}

	adoptions := cfg.AdoptionPcts
	if len(adoptions) == 0 {
		adoptions = DefaultAdoptionLevels()
	}
	for _, pct := range adoptions {
		if pct < 0 || pct > 100 {
			return nil, fmt.Errorf("%w: adoption_pct %d outside [0, 100]", ErrInvalidConfig, pct)
		}
	}
	auxBytes := cfg.AuxPoWBytes
	if auxBytes < 0 {
		return nil, fmt.Errorf("%w: auxpow_bytes cannot be negative", ErrInvalidConfig)
	}
	if auxBytes == 0 {
		auxBytes = DefaultAuxPoWBytes
	}
	// Reject configurations where fixed block overhead + auxBytes alone exceeds either
	// track's stripped base limit (or weight budget), using subtraction before adding
	// user-supplied auxBytes to avoid signed integer overflow.
	hasPositiveAdoption := false
	for _, pct := range adoptions {
		if pct > 0 {
			hasPositiveAdoption = true
			break
		}
	}
	fixedBaseA := BlockHeaderBytes + TxCountCompactBytes + LegacyCoinbaseBytes
	fixedBaseB := fixedBaseA
	fixedWitB := 0
	if hasPositiveAdoption {
		fixedBaseB = BlockHeaderBytes + TxCountCompactBytes + V3CoinbaseBaseBytes
		fixedWitB = V3CoinbaseWitBytes
	}
	maxAuxA := LegacyMaxBlockBytes - fixedBaseA
	maxAuxB := DIP0003MaxBaseBytes - fixedBaseB
	maxAuxWeightB := (DIP0003MaxBlockWeight-fixedWitB)/4 - fixedBaseB
	maxAux := maxAuxA
	if maxAuxB < maxAux {
		maxAux = maxAuxB
	}
	if maxAuxWeightB < maxAux {
		maxAux = maxAuxWeightB
	}
	if auxBytes > maxAux {
		return nil, fmt.Errorf("%w: auxpow_bytes %d exceeds maximum %d permitted by block base/weight limits", ErrInvalidConfig, auxBytes, maxAux)
	}

	var timings VerifyTimings
	if cfg.OverrideVerifyMs != nil {
		if cfg.OverrideVerifyMs.ECDSAVerifyMs < 0 || cfg.OverrideVerifyMs.PQVerifyMs < 0 {
			return nil, fmt.Errorf("%w: negative verify timing override", ErrInvalidConfig)
		}
		timings = *cfg.OverrideVerifyMs
	} else {
		if cfg.VerifyIterations < 0 {
			return nil, fmt.Errorf("%w: verify iterations cannot be negative", ErrInvalidConfig)
		}
		timings, err = MeasureVerifyTimings(cfg.Algorithm, cfg.VerifyIterations)
		if err != nil {
			return nil, err
		}
	}

	localAlgHex := fmt.Sprintf("0x%02x", byte(spec.ID))
	draftAlgHex, draftSupported := DraftProfileInfo(spec.ID)
	draftNote := fmt.Sprintf("Pinned dogecoin/dips#12 profile (draft ID %s; distinct from local pkg/pqc ID %s).", draftAlgHex, localAlgHex)
	if !draftSupported {
		draftNote = fmt.Sprintf("No equivalent active profile in pinned dogecoin/dips#12 for %s (local ID %s). Track A rows are size-only extrapolations of the bare push-chunked template and imply no upstream interoperability.", spec.Name, localAlgHex)
	}

	// Compute weighted average per-tx metrics across the identical workload mix.
	var avgInputs float64
	var avgLegacyBytes float64
	var avgDips12Bytes float64
	var avgV3BaseBytes float64
	var avgV3WitBytes float64
	for _, tmpl := range mix {
		w := tmpl.Weight / totalWeight
		avgInputs += w * float64(tmpl.Inputs)
		avgLegacyBytes += w * float64(LegacyP2PKHTxBytes(tmpl.Inputs, tmpl.Outputs))
		avgDips12Bytes += w * float64(Dips12BarePQTxBytes(tmpl.Inputs, tmpl.Outputs, spec.PubKeyBytes, spec.SigBytes))
		v3Base, v3Wit := DIP0003TxV3Sizes(tmpl.Inputs, tmpl.Outputs, spec.PubKeyBytes, spec.SigBytes)
		avgV3BaseBytes += w * float64(v3Base)
		avgV3WitBytes += w * float64(v3Wit)
	}

	rows := make([]TrackRow, 0, len(adoptions)*2)
	for _, pct := range adoptions {
		p := float64(pct) / 100.0
		rows = append(rows,
			simulateDips12Track(pct, p, avgInputs, avgLegacyBytes, avgDips12Bytes, spec, draftAlgHex, draftSupported, auxBytes, timings),
			simulateDIP0003Track(pct, p, avgInputs, avgLegacyBytes, avgV3BaseBytes, avgV3WitBytes, spec, localAlgHex, auxBytes, timings),
		)
	}

	return &Report{
		ResultKind:            "modeled_block_projection_not_measured_core_benchmark",
		ScopeCaveat:           "Modeled projection from exact wire framing and single-core signature timings only; distinct from measured Dogecoin Core node propagation p95/p99, UTXO DB I/O, IBD sync, or relay results. A witness weight discount does NOT reduce bytes transmitted on the wire or stored on disk.",
		Algorithm:             spec.Name,
		LocalAlgIDHex:         localAlgHex,
		DraftAlgIDHex:         draftAlgHex,
		DraftProfileSupported: draftSupported,
		DraftTrackNote:        draftNote,
		PubKeyBytes:           spec.PubKeyBytes,
		SigBytes:              spec.SigBytes,
		SigOpsWeight:          spec.SigOpsWeight,
		AuxPoWBytes:           auxBytes,
		WorkloadMix:           mix,
		MeasuredTimings:       timings,
		Rows:                  rows,
	}, nil
}

func simulateDips12Track(pct int, p, avgInputs, avgLegacyBytes, avgDips12Bytes float64, spec pqc.Spec, draftAlgHex string, draftSupported bool, auxBytes int, timings VerifyTimings) TrackRow {
	// Dogecoin Core serializes the AuxPoW proof inside CBlockHeader and validates the
	// complete stripped block against MAX_BLOCK_BASE_SIZE (1,000,000 bytes).
	consensusOverhead := BlockHeaderBytes + auxBytes + TxCountCompactBytes + LegacyCoinbaseBytes
	availBytes := LegacyMaxBlockBytes - consensusOverhead
	avgTxBytes := (1.0-p)*avgLegacyBytes + p*avgDips12Bytes

	txCount := int(math.Floor(float64(availBytes) / avgTxBytes))
	if txCount < 0 {
		txCount = 0
	}
	pqTx := int(math.Floor(float64(txCount) * p))
	if pqTx > txCount {
		pqTx = txCount
	}
	legacyTx := txCount - pqTx
	baseBytes := consensusOverhead + int(math.Ceil(float64(legacyTx)*avgLegacyBytes+float64(pqTx)*avgDips12Bytes))
	for baseBytes > LegacyMaxBlockBytes && txCount > 0 {
		txCount--
		pqTx = int(math.Floor(float64(txCount) * p))
		legacyTx = txCount - pqTx
		baseBytes = consensusOverhead + int(math.Ceil(float64(legacyTx)*avgLegacyBytes+float64(pqTx)*avgDips12Bytes))
	}
	// AuxPoW is already inside baseBytes; count it exactly once on the wire.
	wireBytes := baseBytes
	pqSigOps := int(math.Ceil(float64(pqTx) * avgInputs * float64(spec.SigOpsWeight)))
	verifyMs := float64(legacyTx)*avgInputs*timings.ECDSAVerifyMs + float64(pqTx)*avgInputs*timings.PQVerifyMs

	track := TrackDips12Opcode1MB
	extrapolated := false
	if !draftSupported {
		track = TrackDips12Extrapolated1MB
		extrapolated = pct > 0
	}

	return TrackRow{
		Track:                  track,
		TrackAlgIDHex:          draftAlgHex,
		SizeOnlyExtrapolation:  extrapolated,
		AdoptionPct:            pct,
		TxPerBlock:             txCount,
		LegacyTxPerBlock:       legacyTx,
		PQTxPerBlock:           pqTx,
		TPS:                    float64(txCount) / BlockIntervalSeconds,
		LimitingFactor:         "legacy_1mb_block_cap",
		BaseBytesPerBlock:      baseBytes,
		WitnessBytesPerBlock:   0,
		WireBytesPerBlock:      wireBytes,
		BlockWeightWU:          baseBytes * 4,
		PQSigOpsPerBlock:       pqSigOps,
		AvgWireBytesPerTx:      avgTxBytes,
		AnnualChainGrowthGB:    float64(wireBytes) * BlocksPerYear / 1e9,
		MinRelayBandwidthKBps:  float64(wireBytes) / BlockIntervalSeconds / 1000.0,
		EstBlockVerifyMs1Core:  verifyMs,
		VerifyPctOf60sInterval: (verifyMs / (BlockIntervalSeconds * 1000.0)) * 100.0,
	}
}

func simulateDIP0003Track(pct int, p, avgInputs, avgLegacyBytes, avgV3BaseBytes, avgV3WitBytes float64, spec pqc.Spec, localAlgHex string, auxBytes int, timings VerifyTimings) TrackRow {
	// At 0% PQ usage, block uses a legacy coinbase (per DIP-PQ-0003 §2.1).
	cbBase := LegacyCoinbaseBytes
	cbWit := 0
	if pct > 0 {
		cbBase = V3CoinbaseBaseBytes
		cbWit = V3CoinbaseWitBytes
	}
	// Include serialized AuxPoW header proof in stripped base bytes and 4x weight budget.
	baseOverhead := BlockHeaderBytes + auxBytes + TxCountCompactBytes + cbBase
	witOverhead := cbWit

	availBase := DIP0003MaxBaseBytes - baseOverhead
	availWeight := DIP0003MaxBlockWeight - (4*baseOverhead + witOverhead)

	avgTxBase := (1.0-p)*avgLegacyBytes + p*avgV3BaseBytes
	avgTxWit := p * avgV3WitBytes
	avgTxWeight := 4.0*avgTxBase + avgTxWit
	avgTxSigOps := p * avgInputs * float64(spec.SigOpsWeight)

	byBase := int(math.Floor(float64(availBase) / avgTxBase))
	byWeight := int(math.Floor(float64(availWeight) / avgTxWeight))
	bySigOps := math.MaxInt
	if avgTxSigOps > 0 {
		bySigOps = int(math.Floor(float64(DIP0003MaxPQSigOps) / avgTxSigOps))
	}

	txCount := byBase
	limit := "base_1mb_cap"
	if byWeight < txCount {
		txCount = byWeight
		limit = "weight_8m_wu"
	}
	if bySigOps < txCount {
		txCount = bySigOps
		limit = "pq_sigops_4000"
	}
	if txCount < 0 {
		txCount = 0
	}

	pqTx := int(math.Floor(float64(txCount) * p))
	if pqTx > txCount {
		pqTx = txCount
	}
	legacyTx := txCount - pqTx

	calcV3 := func(lTx, pTx int) (baseB, witB, weightW, sigOps int) {
		baseB = baseOverhead + int(math.Ceil(float64(lTx)*avgLegacyBytes+float64(pTx)*avgV3BaseBytes))
		witB = witOverhead + int(math.Ceil(float64(pTx)*avgV3WitBytes))
		weightW = 4*baseB + witB
		sigOps = int(math.Ceil(float64(pTx) * avgInputs * float64(spec.SigOpsWeight)))
		return
	}
	baseBytes, witBytes, weightWU, pqSigOps := calcV3(legacyTx, pqTx)
	for (baseBytes > DIP0003MaxBaseBytes || weightWU > DIP0003MaxBlockWeight || pqSigOps > DIP0003MaxPQSigOps) && txCount > 0 {
		txCount--
		pqTx = int(math.Floor(float64(txCount) * p))
		legacyTx = txCount - pqTx
		baseBytes, witBytes, weightWU, pqSigOps = calcV3(legacyTx, pqTx)
	}
	// AuxPoW is already inside baseBytes; count it exactly once on the wire.
	wireBytes := baseBytes + witBytes
	verifyMs := float64(legacyTx)*avgInputs*timings.ECDSAVerifyMs + float64(pqTx)*avgInputs*timings.PQVerifyMs

	return TrackRow{
		Track:                  TrackDIP0003TxV38MWU,
		TrackAlgIDHex:          localAlgHex,
		SizeOnlyExtrapolation:  false,
		AdoptionPct:            pct,
		TxPerBlock:             txCount,
		LegacyTxPerBlock:       legacyTx,
		PQTxPerBlock:           pqTx,
		TPS:                    float64(txCount) / BlockIntervalSeconds,
		LimitingFactor:         limit,
		BaseBytesPerBlock:      baseBytes,
		WitnessBytesPerBlock:   witBytes,
		WireBytesPerBlock:      wireBytes,
		BlockWeightWU:          weightWU,
		PQSigOpsPerBlock:       pqSigOps,
		AvgWireBytesPerTx:      avgTxBase + avgTxWit,
		AnnualChainGrowthGB:    float64(wireBytes) * BlocksPerYear / 1e9,
		MinRelayBandwidthKBps:  float64(wireBytes) / BlockIntervalSeconds / 1000.0,
		EstBlockVerifyMs1Core:  verifyMs,
		VerifyPctOf60sInterval: (verifyMs / (BlockIntervalSeconds * 1000.0)) * 100.0,
	}
}

// RenderJSON encodes the modeled comparison report as indented JSON.
func (r *Report) RenderJSON() ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

// RenderMarkdown formats the modeled comparison report as a readable Markdown table.
func (r *Report) RenderMarkdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Modeled Dogecoin L1 PQ Dual-Track Projection (%s)\n\n", r.Algorithm)
	fmt.Fprintf(&b, "- **Result Kind**: `%s` (modeled projection, not measured Core node results)\n", r.ResultKind)
	fmt.Fprintf(&b, "- **Algorithm Registries (kept separate)**: Local `pkg/pqc` ID `%s` | Pinned `dogecoin/dips#12` draft ID `%s` (supported in draft: `%v`)\n",
		r.LocalAlgIDHex, r.DraftAlgIDHex, r.DraftProfileSupported)
	fmt.Fprintf(&b, "- **Key / Sig Size**: `%d B` pubkey / `%d B` sig | **Candidate PQ SigOps Weight**: `%d`\n", r.PubKeyBytes, r.SigBytes, r.SigOpsWeight)
	fmt.Fprintf(&b, "- **Measured Verify (1-core)**: Legacy ECDSA `%.3f ms` | %s `%.3f ms`\n", r.MeasuredTimings.ECDSAVerifyMs, r.Algorithm, r.MeasuredTimings.PQVerifyMs)
	fmt.Fprintf(&b, "- **Serialized AuxPoW Proof Included in Base & Weight Budgets**: `%d B/block` (counted once on wire)\n", r.AuxPoWBytes)
	fmt.Fprintf(&b, "- **Draft Track Note**: %s\n\n", r.DraftTrackNote)
	fmt.Fprintf(&b, "> **Scope Caveat**: %s\n\n", r.ScopeCaveat)

	fmt.Fprintf(&b, "| PQ %% | Track | Track AlgID | Extrap.? | Tx/Block | TPS | Limiting Factor | Wire MB/Blk | Base KB/Blk | Annual Disk (GB/yr) | 1-Core Verify (ms) |\n")
	fmt.Fprintf(&b, "|---:|---|---:|:---:|---:|---:|---|---:|---:|---:|---:|\n")
	for _, row := range r.Rows {
		extrap := "No"
		if row.SizeOnlyExtrapolation {
			extrap = "Yes (size-only)"
		}
		fmt.Fprintf(&b, "| %d%% | `%s` | `%s` | %s | %d | %.2f | `%s` | %.2f | %.1f | %.1f | %.1f |\n",
			row.AdoptionPct, row.Track, row.TrackAlgIDHex, extrap, row.TxPerBlock, row.TPS, row.LimitingFactor,
			float64(row.WireBytesPerBlock)/1e6, float64(row.BaseBytesPerBlock)/1000.0,
			row.AnnualChainGrowthGB, row.EstBlockVerifyMs1Core)
	}
	return b.String()
}
