package migration

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
)

var ErrInventory = errors.New("migration: invalid Regtest inventory, destinations or batch policy")

// Inventory accepts Core 1.14.9 listunspent rows and locally verified dual
// receive scripts. It carries no credentials and confers no signing authority.
type Inventory struct {
	Chain   string   `json:"chain"`
	Unspent []Coin   `json:"unspent"`
	Targets []Target `json:"targets"`
}
type Coin struct {
	TxID          string          `json:"txid"`
	Vout          *uint32         `json:"vout"`
	Address       string          `json:"address"`
	Script        string          `json:"scriptPubKey"`
	Amount        json.RawMessage `json:"amount"`
	Confirmations int64           `json:"confirmations"`
	Spendable     bool            `json:"spendable"`
	Solvable      bool            `json:"solvable"`
	Account       string          `json:"account,omitempty"`
	RedeemScript  string          `json:"redeemScript,omitempty"`
	Safe          *bool           `json:"safe,omitempty"`
}
type Target struct {
	Dual   string `json:"dual_script"`
	Change string `json:"change_address,omitempty"`
	Keep   int64  `json:"keep_koinu"`
	Full   bool   `json:"full_batch"`
}
type Input struct {
	TxID    string `json:"txid"`
	Vout    uint32 `json:"vout"`
	Address string `json:"address"`
	Value   int64  `json:"value_koinu"`
}
type Batch struct {
	Inputs []Input `json:"inputs"`
	Target
	Fee      int64  `json:"fee_koinu"`
	Transfer int64  `json:"transfer_koinu"`
	Unsigned string `json:"unsigned_hex"`
}
type Preview struct {
	Chain   string         `json:"chain"`
	Skipped map[string]int `json:"skipped"`
	Batches []Batch        `json:"batches"`
	Digest  string         `json:"plan_id"`
}

// ReadInventory bounds both the document and parser depth. Reject duplicate
// and case-aliased keys before decoding to Go's case-insensitive struct fields.
func ReadInventory(r io.Reader) (Inventory, error) {
	var inv Inventory
	err := readDocument(r, 4<<20, 4, &inv)
	return inv, err
}

func readDocument(r io.Reader, limit int64, depth int, dst any) error {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || int64(len(data)) > limit {
		return ErrInventory
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if !uniqueFields(d, depth) {
		return ErrInventory
	}
	d = json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil || d.Decode(new(any)) != io.EOF {
		return ErrInventory
	}
	return nil
}

func uniqueFields(d *json.Decoder, remaining int) bool {
	if remaining < 0 {
		return false
	}
	tok, err := d.Token()
	if err != nil || tok == nil {
		return false
	}
	if tok != json.Delim('{') && tok != json.Delim('[') {
		return true
	}
	seen := map[string]bool{}
	for d.More() {
		if tok == json.Delim('{') {
			k, err := d.Token()
			key, ok := k.(string)
			if err != nil || !ok {
				return false
			}
			for _, c := range key {
				if c > 127 {
					return false
				}
			}
			key = strings.ToLower(key)
			if seen[key] {
				return false
			}
			seen[key] = true
		}
		if !uniqueFields(d, remaining-1) {
			return false
		}
	}
	_, err = d.Token()
	return err == nil
}

func amount(raw json.RawMessage) (int64, error) {
	whole, frac, point := strings.Cut(string(raw), ".")
	if whole == "" || (point && frac == "") || len(frac) > 8 || len(whole) > 11 || (len(whole) > 1 && whole[0] == '0') {
		return 0, ErrInventory
	}
	for _, c := range whole + frac {
		if c < '0' || c > '9' {
			return 0, ErrInventory
		}
	}
	v, err := strconv.ParseInt(whole+frac+strings.Repeat("0", 8-len(frac)), 10, 64)
	if err != nil || v <= 0 {
		return 0, ErrInventory
	}
	return v, nil
}

func legacyScript(addr string) []byte {
	if validateLegacyDogecoinAddress(addr, address.Regtest) != nil {
		return nil
	}
	b, err := base58Decode(addr)
	if err != nil || len(b) != 25 || b[0] != 0x6f || [20]byte(b[1:21]) == [20]byte{} {
		return nil
	}
	return append(append([]byte{0x76, 0xa9, 20}, b[1:21]...), 0x88, 0xac)
}

func dualScript(s string) []byte {
	if len(s) != 136 {
		return nil
	}
	b, err := hex.DecodeString(s)
	if err != nil || !bytes.HasPrefix(b, []byte{37, 'D', 'P', 'Q', 'H', 1}) ||
		!bytes.Equal(b[38:46], []byte{0x75, 0x6d, 0x6d, 0x6d, 0x6d, 0x76, 0xa9, 20}) ||
		!bytes.Equal(b[66:], []byte{0x88, 0xac}) || [32]byte(b[6:38]) == [32]byte{} || [20]byte(b[46:66]) == [20]byte{} {
		return nil
	}
	return b
}

// PlanRegtest sorts eligible outpoints before assigning exactly one fresh
// target per batch. Any failure invalidates the entire preview.
func PlanRegtest(inv Inventory, batchSize int, fee int64) (*Preview, error) {
	if inv.Chain != "regtest" || len(inv.Unspent) == 0 || len(inv.Unspent) > 4096 || batchSize < 1 || batchSize > 8 || fee <= 0 {
		return nil, ErrInventory
	}
	p := &Preview{Chain: inv.Chain, Skipped: map[string]int{}}
	var coins []Input
	seen := map[[36]byte]bool{}
	usedEC := map[[20]byte]bool{}
	usedPQ := map[[32]byte]bool{}
	for _, row := range inv.Unspent {
		id, err := hex.DecodeString(row.TxID)
		if err != nil || len(id) != 32 || [32]byte(id) == [32]byte{} || row.Vout == nil || *row.Vout == math.MaxUint32 {
			return nil, ErrInventory
		}
		key := [36]byte(binary.LittleEndian.AppendUint32(id, *row.Vout))
		if seen[key] {
			return nil, ErrInventory
		}
		seen[key] = true
		// Even skipped coins can reveal that a proposed change key is reused.
		script, err := hex.DecodeString(row.Script)
		if err != nil || len(script) == 0 {
			return nil, ErrInventory
		}
		p2pkh := len(script) == 25 && bytes.HasPrefix(script, []byte{0x76, 0xa9, 20}) && bytes.HasSuffix(script, []byte{0x88, 0xac})
		if p2pkh {
			usedEC[[20]byte(script[3:23])] = true
		}
		spk := legacyScript(row.Address)
		if spk != nil {
			usedEC[[20]byte(spk[3:23])] = true
		}
		if existing := dualScript(row.Script); existing != nil {
			usedPQ[[32]byte(existing[6:38])] = true
			usedEC[[20]byte(existing[46:66])] = true
		}
		switch {
		case !row.Spendable || !row.Solvable:
			p.Skipped["unavailable"]++
			continue
		case row.Confirmations < 1 || (row.Safe != nil && !*row.Safe):
			p.Skipped["pending_or_unsafe"]++
			continue
		}
		if !p2pkh {
			p.Skipped["unsupported_script"]++
			continue
		}
		if !bytes.Equal(script, spk) || row.RedeemScript != "" {
			return nil, ErrInventory
		}
		v, err := amount(row.Amount)
		if err != nil {
			return nil, err
		}
		coins = append(coins, Input{hex.EncodeToString(id), *row.Vout, row.Address, v})
	}
	if len(coins) == 0 || len(inv.Targets) != (len(coins)+batchSize-1)/batchSize {
		return nil, ErrInventory
	}
	slices.SortFunc(coins, func(a, b Input) int {
		if a.TxID != b.TxID {
			return strings.Compare(a.TxID, b.TxID)
		}
		return cmp.Compare(a.Vout, b.Vout)
	})
	for _, target := range inv.Targets {
		n := min(batchSize, len(coins))
		dest := dualScript(target.Dual)
		change := legacyScript(target.Change)
		if dest == nil || target.Keep < 0 || target.Full != (target.Keep == 0) || (target.Keep == 0 && target.Change != "") || (target.Keep > 0 && change == nil) {
			return nil, ErrInventory
		}
		target.Dual = hex.EncodeToString(dest)
		pq, ec := [32]byte(dest[6:38]), [20]byte(dest[46:66])
		if usedPQ[pq] || usedEC[ec] {
			return nil, ErrInventory
		}
		usedPQ[pq], usedEC[ec] = true, true
		if target.Keep > 0 {
			id := [20]byte(change[3:23])
			if usedEC[id] {
				return nil, ErrInventory
			}
			usedEC[id] = true
		}
		b := Batch{Inputs: coins[:n:n], Target: target, Fee: fee}
		coins = coins[n:]
		var total int64
		for _, in := range b.Inputs {
			if in.Value > math.MaxInt64-total {
				return nil, ErrInventory
			}
			total += in.Value
		}
		if fee >= total || target.Keep >= total-fee {
			return nil, ErrInventory
		}
		b.Transfer = total - fee - target.Keep
		b.Unsigned = encodeBatch(b, dest, change)
		p.Batches = append(p.Batches, b)
	}
	digest, err := batchDigest(p.Batches)
	if err != nil {
		return nil, err
	}
	p.Digest = digest
	return p, nil
}

func batchDigest(batches []Batch) (string, error) {
	raw, err := json.Marshal(batches)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(append([]byte("dogecoin-pq:regtest-plan:v1\x00"), raw...))
	return hex.EncodeToString(h[:]), nil
}

// Counts and script sizes are all below CompactSize's first boundary.
func encodeBatch(b Batch, dest, change []byte) string {
	le := binary.LittleEndian
	raw := append(le.AppendUint32(nil, 2), byte(len(b.Inputs)))
	for _, in := range b.Inputs {
		id, _ := hex.DecodeString(in.TxID)
		slices.Reverse(id)
		raw = append(raw, id...)
		raw = le.AppendUint32(raw, in.Vout)
		raw = le.AppendUint32(append(raw, 0), math.MaxUint32)
	}
	count := byte(1)
	if b.Keep > 0 {
		count++
	}
	raw = append(raw, count)
	output := func(value int64, script []byte) {
		raw = le.AppendUint64(raw, uint64(value))
		raw = append(raw, byte(len(script)))
		raw = append(raw, script...)
	}
	output(b.Transfer, dest)
	if b.Keep > 0 {
		output(b.Keep, change)
	}
	return hex.EncodeToString(le.AppendUint32(raw, 0))
}
