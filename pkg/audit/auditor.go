package audit

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
)

// KoinuPerDOGE is the number of koinu (base units) in 1 DOGE (10^8).
const KoinuPerDOGE uint64 = 100_000_000

var (
	ErrDuplicateOutPoint = errors.New("audit: duplicate UTXO outpoint")
	ErrInvalidInput      = errors.New("audit: invalid audit input")
	ErrKoinuOverflow     = errors.New("audit: koinu total overflow")
)

// OutPoint uniquely identifies a transaction output (txid + vout).
// Used internally only to maintain the active UTXO set; never emitted in reports.
type OutPoint struct {
	TxID string
	Vout uint32
}

// TxInput models the public, read-only input fields needed to track spends and
// revealed P2PKH public keys.
type TxInput struct {
	Coinbase     bool   `json:"coinbase,omitempty"`
	PrevTxID     string `json:"prev_txid,omitempty"`
	PrevVout     uint32 `json:"prev_vout,omitempty"`
	ScriptSigHex string `json:"script_sig_hex,omitempty"`
}

// TxOutput models a single public transaction output.
type TxOutput struct {
	ValueKoinu      uint64 `json:"value_koinu"`
	ScriptPubKeyHex string `json:"script_pubkey_hex"`
}

// Transaction models a public Dogecoin transaction (no private key fields).
type Transaction struct {
	TxID    string     `json:"txid"`
	Inputs  []TxInput  `json:"inputs"`
	Outputs []TxOutput `json:"outputs"`
}

// Block models a public Dogecoin block for sequential UTXO & reuse auditing.
type Block struct {
	Height       int64         `json:"height"`
	Transactions []Transaction `json:"transactions"`
}

// SnapshotUTXO represents one unspent output in an offline UTXO snapshot.
type SnapshotUTXO struct {
	TxID            string `json:"txid"`
	Vout            uint32 `json:"vout"`
	ValueKoinu      uint64 `json:"value_koinu"`
	ScriptPubKeyHex string `json:"script_pubkey_hex"`
}

// Snapshot is an offline, public-only input bundle for reproducible exposure audits.
type Snapshot struct {
	Network            string         `json:"network"`
	Height             int64          `json:"height"`
	ExposedP2PKHHashes []string       `json:"exposed_p2pkh_hashes,omitempty"` // 40-char hex HASH160 values seen in historical spends
	UTXOs              []SnapshotUTXO `json:"utxos,omitempty"`
	Blocks             []Block        `json:"blocks,omitempty"` // Optional block replay instead of prebuilt UTXOs
}

type utxoEntry struct {
	baseClass ScriptClass
	p2pkhHash [20]byte
	hasP2PKH  bool
	koinu     uint64
}

// ClassStats holds privacy-preserving aggregate counts and balances for one script class.
type ClassStats struct {
	Class     ScriptClass `json:"class"`
	Exposed   bool        `json:"exposed_at_rest"`
	UTXOCount uint64      `json:"utxo_count"`
	Koinu     uint64      `json:"koinu"`
	DOGE      string      `json:"doge"`
	PctUTXOs  float64     `json:"pct_utxos"`
	PctSupply float64     `json:"pct_supply"`
}

// BucketStats summarizes UTXO counts and DOGE balances inside a value range.
type BucketStats struct {
	Label        string `json:"label"`
	UTXOCount    uint64 `json:"utxo_count"`
	Koinu        uint64 `json:"koinu"`
	DOGE         string `json:"doge"`
	ExposedUTXOs uint64 `json:"exposed_utxos"`
	ExposedKoinu uint64 `json:"exposed_koinu"`
	ExposedDOGE  string `json:"exposed_doge"`
}

// Report is a strictly aggregate, privacy-preserving exposure audit report.
// It never emits individual addresses, txids, public keys, or private keys.
type Report struct {
	ReadOnly                bool          `json:"read_only"`
	PrivateKeysTouched      bool          `json:"private_keys_touched"`
	SourceMode              string        `json:"source_mode"`
	Network                 string        `json:"network"`
	StartHeight             int64         `json:"start_height"`
	EndHeight               int64         `json:"end_height"`
	BlocksScanned           uint64        `json:"blocks_scanned"`
	PartialHistoryCaveat    bool          `json:"partial_history_caveat"`
	CaveatNote              string        `json:"caveat_note,omitempty"`
	TotalUTXOs              uint64        `json:"total_utxos"`
	TotalKoinu              uint64        `json:"total_koinu"`
	TotalDOGE               string        `json:"total_doge"`
	UnspendableSkipped      uint64        `json:"unspendable_op_return_skipped"`
	ImmediatelyExposedUTXOs uint64        `json:"immediately_exposed_utxos"`
	ImmediatelyExposedKoinu uint64        `json:"immediately_exposed_koinu"`
	ImmediatelyExposedDOGE  string        `json:"immediately_exposed_doge"`
	ImmediatelyExposedPct   float64       `json:"immediately_exposed_pct_supply"`
	PQTemplateUTXOs         uint64        `json:"pq_template_utxos"`
	PQTemplateKoinu         uint64        `json:"pq_template_koinu"`
	PQTemplateDOGE          string        `json:"pq_template_doge"`
	PQTemplatePct           float64       `json:"pq_template_pct_supply"`
	ByClass                 []ClassStats  `json:"by_class"`
	DistributionBuckets     []BucketStats `json:"distribution_buckets"`
}

// Auditor maintains read-only UTXO and revealed-pubkey-hash state.
type Auditor struct {
	sourceMode         string
	network            string
	startHeight        int64
	endHeight          int64
	hasHeight          bool
	blocksScanned      uint64
	unspendableSkipped uint64
	utxos              map[OutPoint]utxoEntry
	exposedP2PKH       map[[20]byte]struct{}
}

// NewAuditor creates a clean read-only exposure auditor.
func NewAuditor(sourceMode, network string) *Auditor {
	if sourceMode == "" {
		sourceMode = "unknown"
	}
	if network == "" {
		network = "mainnet"
	}
	return &Auditor{
		sourceMode:   sourceMode,
		network:      network,
		utxos:        make(map[OutPoint]utxoEntry),
		exposedP2PKH: make(map[[20]byte]struct{}),
	}
}

// MarkP2PKHExposed marks a 20-byte P2PKH pubkey hash as having previously revealed its raw public key.
func (a *Auditor) MarkP2PKHExposed(h [20]byte) {
	a.exposedP2PKH[h] = struct{}{}
}

// ApplyBlock replays one block's public transactions in order, recording revealed
// P2PKH public keys from spent inputs and updating the active UTXO set.
func (a *Auditor) ApplyBlock(blk Block) error {
	if blk.Height < 0 {
		return fmt.Errorf("%w: negative block height %d", ErrInvalidInput, blk.Height)
	}
	if !a.hasHeight {
		a.startHeight = blk.Height
		a.endHeight = blk.Height
		a.hasHeight = true
	} else {
		if blk.Height < a.startHeight {
			a.startHeight = blk.Height
		}
		if blk.Height > a.endHeight {
			a.endHeight = blk.Height
		}
	}
	for _, tx := range blk.Transactions {
		if tx.TxID == "" {
			return fmt.Errorf("%w: empty txid at height %d", ErrInvalidInput, blk.Height)
		}
		for _, in := range tx.Inputs {
			if in.Coinbase {
				continue
			}
			if in.ScriptSigHex != "" {
				sigBytes, err := hex.DecodeString(in.ScriptSigHex)
				if err != nil {
					return fmt.Errorf("%w: invalid script_sig_hex: %v", ErrInvalidInput, err)
				}
				if h, ok := ExtractRevealedP2PKHHash(sigBytes); ok {
					a.exposedP2PKH[h] = struct{}{}
				}
			}
			if in.PrevTxID != "" {
				delete(a.utxos, OutPoint{TxID: strings.ToLower(in.PrevTxID), Vout: in.PrevVout})
			}
		}
		txidLower := strings.ToLower(tx.TxID)
		for idx, out := range tx.Outputs {
			if uint64(idx) > math.MaxUint32 {
				return fmt.Errorf("%w: vout exceeds uint32", ErrInvalidInput)
			}
			if err := a.addUTXO(OutPoint{TxID: txidLower, Vout: uint32(idx)}, out.ValueKoinu, out.ScriptPubKeyHex); err != nil {
				return err
			}
		}
	}
	a.blocksScanned++
	return nil
}

// ApplySnapshot loads an offline public Snapshot (either prebuilt UTXOs + exposed hashes,
// or a sequence of public Blocks).
func (a *Auditor) ApplySnapshot(snap Snapshot) error {
	if snap.Height < 0 {
		return fmt.Errorf("%w: negative snapshot height %d", ErrInvalidInput, snap.Height)
	}
	if snap.Network != "" {
		a.network = snap.Network
	}
	if len(snap.UTXOs) > 0 && len(snap.Blocks) > 0 {
		return fmt.Errorf("%w: snapshot cannot contain both utxos and blocks", ErrInvalidInput)
	}
	for _, hHex := range snap.ExposedP2PKHHashes {
		raw, err := hex.DecodeString(hHex)
		if err != nil || len(raw) != 20 {
			return fmt.Errorf("%w: exposed_p2pkh_hashes entry must be 20-byte hex", ErrInvalidInput)
		}
		var h [20]byte
		copy(h[:], raw)
		a.exposedP2PKH[h] = struct{}{}
	}
	if len(snap.Blocks) > 0 {
		for _, blk := range snap.Blocks {
			if err := a.ApplyBlock(blk); err != nil {
				return err
			}
		}
		return nil
	}
	a.startHeight = snap.Height
	a.endHeight = snap.Height
	a.hasHeight = true
	for _, u := range snap.UTXOs {
		if u.TxID == "" {
			return fmt.Errorf("%w: snapshot UTXO missing txid", ErrInvalidInput)
		}
		if err := a.addUTXO(OutPoint{TxID: strings.ToLower(u.TxID), Vout: u.Vout}, u.ValueKoinu, u.ScriptPubKeyHex); err != nil {
			return err
		}
	}
	return nil
}

func (a *Auditor) addUTXO(op OutPoint, valueKoinu uint64, scriptHex string) error {
	if _, exists := a.utxos[op]; exists {
		return fmt.Errorf("%w: %s:%d", ErrDuplicateOutPoint, op.TxID, op.Vout)
	}
	script, err := hex.DecodeString(scriptHex)
	if err != nil {
		return fmt.Errorf("%w: invalid script_pubkey_hex: %v", ErrInvalidInput, err)
	}
	class, h, hasHash := ClassifyScriptPubKey(script)
	if class == ClassOpReturn {
		a.unspendableSkipped++
		return nil
	}
	a.utxos[op] = utxoEntry{
		baseClass: class,
		p2pkhHash: h,
		hasP2PKH:  hasHash,
		koinu:     valueKoinu,
	}
	return nil
}

var orderedClasses = []ScriptClass{
	ClassP2PK,
	ClassP2PKHExposed,
	ClassP2PKHUnexposed,
	ClassP2SH,
	ClassBareMultisig,
	ClassP2PQH,
	ClassDualRegtest,
	ClassCheckSigPQBare,
	ClassDIP360Draft,
	ClassOther,
}

type bucketDef struct {
	label    string
	minKoinu uint64
	maxKoinu uint64 // exclusive; 0 means unbounded
}

var valueBuckets = []bucketDef{
	{label: "< 1 DOGE", minKoinu: 0, maxKoinu: 1 * KoinuPerDOGE},
	{label: "1 - 100 DOGE", minKoinu: 1 * KoinuPerDOGE, maxKoinu: 100 * KoinuPerDOGE},
	{label: "100 - 10,000 DOGE", minKoinu: 100 * KoinuPerDOGE, maxKoinu: 10_000 * KoinuPerDOGE},
	{label: "10,000 - 1,000,000 DOGE", minKoinu: 10_000 * KoinuPerDOGE, maxKoinu: 1_000_000 * KoinuPerDOGE},
	{label: ">= 1,000,000 DOGE", minKoinu: 1_000_000 * KoinuPerDOGE, maxKoinu: 0},
}

// Report computes the privacy-preserving exposure report over the current UTXO set.
func (a *Auditor) Report() (*Report, error) {
	classCounts := make(map[ScriptClass]uint64, len(orderedClasses))
	classKoinu := make(map[ScriptClass]uint64, len(orderedClasses))
	buckets := make([]BucketStats, len(valueBuckets))
	for i, b := range valueBuckets {
		buckets[i].Label = b.label
	}

	var totalUTXOs, totalKoinu uint64
	var exposedUTXOs, exposedKoinu uint64
	var pqUTXOs, pqKoinu uint64

	for _, entry := range a.utxos {
		class := entry.baseClass
		if entry.hasP2PKH {
			if _, seen := a.exposedP2PKH[entry.p2pkhHash]; seen {
				class = ClassP2PKHExposed
			} else {
				class = ClassP2PKHUnexposed
			}
		}

		totalUTXOs++
		var err error
		totalKoinu, err = safeAddUint64(totalKoinu, entry.koinu)
		if err != nil {
			return nil, err
		}
		classCounts[class]++
		classKoinu[class], err = safeAddUint64(classKoinu[class], entry.koinu)
		if err != nil {
			return nil, err
		}

		isExposed := class.IsImmediatelyExposed()
		if isExposed {
			exposedUTXOs++
			exposedKoinu, err = safeAddUint64(exposedKoinu, entry.koinu)
			if err != nil {
				return nil, err
			}
		}
		if class.IsPQTemplate() {
			pqUTXOs++
			pqKoinu, err = safeAddUint64(pqKoinu, entry.koinu)
			if err != nil {
				return nil, err
			}
		}

		bi := bucketIndex(entry.koinu)
		buckets[bi].UTXOCount++
		buckets[bi].Koinu, err = safeAddUint64(buckets[bi].Koinu, entry.koinu)
		if err != nil {
			return nil, err
		}
		if isExposed {
			buckets[bi].ExposedUTXOs++
			buckets[bi].ExposedKoinu, err = safeAddUint64(buckets[bi].ExposedKoinu, entry.koinu)
			if err != nil {
				return nil, err
			}
		}
	}

	byClass := make([]ClassStats, 0, len(orderedClasses))
	for _, c := range orderedClasses {
		cnt := classCounts[c]
		k := classKoinu[c]
		byClass = append(byClass, ClassStats{
			Class:     c,
			Exposed:   c.IsImmediatelyExposed(),
			UTXOCount: cnt,
			Koinu:     k,
			DOGE:      FormatDOGE(k),
			PctUTXOs:  pct(cnt, totalUTXOs),
			PctSupply: pct(k, totalKoinu),
		})
	}
	for i := range buckets {
		buckets[i].DOGE = FormatDOGE(buckets[i].Koinu)
		buckets[i].ExposedDOGE = FormatDOGE(buckets[i].ExposedKoinu)
	}

	partialCaveat := false
	caveatNote := ""
	if a.sourceMode == "rpc_block_range" && a.startHeight > 0 {
		partialCaveat = true
		caveatNote = "Scan started above genesis (start_height > 0): historical P2PKH reuse prior to start_height is unobserved, so P2PKH-exposed may be understated and pre-existing UTXOs are excluded."
	} else if a.sourceMode == "snapshot" {
		caveatNote = "Offline snapshot audit: accuracy depends on completeness of the supplied UTXO set and exposed_p2pkh_hashes."
	}

	return &Report{
		ReadOnly:                true,
		PrivateKeysTouched:      false,
		SourceMode:              a.sourceMode,
		Network:                 a.network,
		StartHeight:             a.startHeight,
		EndHeight:               a.endHeight,
		BlocksScanned:           a.blocksScanned,
		PartialHistoryCaveat:    partialCaveat,
		CaveatNote:              caveatNote,
		TotalUTXOs:              totalUTXOs,
		TotalKoinu:              totalKoinu,
		TotalDOGE:               FormatDOGE(totalKoinu),
		UnspendableSkipped:      a.unspendableSkipped,
		ImmediatelyExposedUTXOs: exposedUTXOs,
		ImmediatelyExposedKoinu: exposedKoinu,
		ImmediatelyExposedDOGE:  FormatDOGE(exposedKoinu),
		ImmediatelyExposedPct:   pct(exposedKoinu, totalKoinu),
		PQTemplateUTXOs:         pqUTXOs,
		PQTemplateKoinu:         pqKoinu,
		PQTemplateDOGE:          FormatDOGE(pqKoinu),
		PQTemplatePct:           pct(pqKoinu, totalKoinu),
		ByClass:                 byClass,
		DistributionBuckets:     buckets,
	}, nil
}

// RenderJSON encodes the report as indented JSON.
func (r *Report) RenderJSON() ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

// RenderMarkdown formats the report as human-readable GitHub Flavored Markdown tables.
func (r *Report) RenderMarkdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Dogecoin Post-Quantum UTXO Exposure Audit Report\n\n")
	fmt.Fprintf(&b, "- **Mode**: `%s` (read-only: `%v`, private keys touched: `%v`)\n", r.SourceMode, r.ReadOnly, r.PrivateKeysTouched)
	fmt.Fprintf(&b, "- **Network**: `%s` | **Height Range**: `%d..%d` (blocks scanned: `%d`)\n", r.Network, r.StartHeight, r.EndHeight, r.BlocksScanned)
	fmt.Fprintf(&b, "- **Total Spendable UTXOs**: `%d` | **Total Supply Audited**: `%s DOGE` (`%d` koinu)\n", r.TotalUTXOs, r.TotalDOGE, r.TotalKoinu)
	fmt.Fprintf(&b, "- **Immediately Quantum-Exposed (P2PK + Reused P2PKH + Bare Multisig)**: `%d` UTXOs / **`%s DOGE` (%.2f%%)**\n",
		r.ImmediatelyExposedUTXOs, r.ImmediatelyExposedDOGE, r.ImmediatelyExposedPct)
	if r.PQTemplateUTXOs > 0 {
		fmt.Fprintf(&b, "- **PQ Output Templates Matched (pattern estimate; requires consensus activation)**: `%d` UTXOs / **`%s DOGE` (%.2f%%)**\n",
			r.PQTemplateUTXOs, r.PQTemplateDOGE, r.PQTemplatePct)
	}
	if r.UnspendableSkipped > 0 {
		fmt.Fprintf(&b, "- **Unspendable `OP_RETURN` Outputs Skipped**: `%d`\n", r.UnspendableSkipped)
	}
	if r.CaveatNote != "" {
		fmt.Fprintf(&b, "\n> **Note**: %s\n", r.CaveatNote)
	}

	fmt.Fprintf(&b, "\n## Exposure by Script Class\n\n")
	fmt.Fprintf(&b, "| Script Class | Exposed At Rest? | UTXO Count | DOGE Balance | %% of UTXOs | %% of Audited Supply |\n")
	fmt.Fprintf(&b, "|---|:---:|---:|---:|---:|---:|\n")
	for _, c := range r.ByClass {
		exp := "No"
		if c.Exposed {
			exp = "**Yes**"
		}
		fmt.Fprintf(&b, "| `%s` | %s | %d | %s | %.2f%% | %.2f%% |\n",
			c.Class, exp, c.UTXOCount, c.DOGE, c.PctUTXOs, c.PctSupply)
	}

	fmt.Fprintf(&b, "\n## Balance Distribution Buckets\n\n")
	fmt.Fprintf(&b, "| Bucket | Total UTXOs | Total DOGE | Exposed UTXOs | Exposed DOGE |\n")
	fmt.Fprintf(&b, "|---|---:|---:|---:|---:|\n")
	for _, bk := range r.DistributionBuckets {
		fmt.Fprintf(&b, "| %s | %d | %s | %d | %s |\n",
			bk.Label, bk.UTXOCount, bk.DOGE, bk.ExposedUTXOs, bk.ExposedDOGE)
	}
	return b.String()
}

// FormatDOGE formats an exact integer koinu value as a decimal DOGE string (8 fractional digits).
func FormatDOGE(koinu uint64) string {
	whole := koinu / KoinuPerDOGE
	frac := koinu % KoinuPerDOGE
	return fmt.Sprintf("%d.%08d", whole, frac)
}

func bucketIndex(koinu uint64) int {
	for i, b := range valueBuckets {
		if b.maxKoinu == 0 || koinu < b.maxKoinu {
			return i
		}
	}
	return len(valueBuckets) - 1
}

func pct(part, total uint64) float64 {
	if total == 0 {
		return 0
	}
	return float64(part) * 100.0 / float64(total)
}

func safeAddUint64(a, b uint64) (uint64, error) {
	if a > math.MaxUint64-b {
		return 0, ErrKoinuOverflow
	}
	return a + b, nil
}
