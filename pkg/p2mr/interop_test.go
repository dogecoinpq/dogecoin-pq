//go:build p2mrinterop

package p2mr

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
)

type vector struct {
	Name, Raw, Stripped, TxID, WTxID string
	Height                           uint32
	Weight                           int
	Fee                              uint64 `json:"fee_koinu"`
	Inputs                           []struct {
		Point   string `json:"outpoint_wire"`
		Prev    string `json:"prev_script"`
		Koinu   uint64
		Root    string
		Digest  string `json:"spend_digest"`
		Clauses []struct {
			Suite       byte
			Key, Pubkey string
			Digest      string `json:"sign_digest"`
		}
	}
	Outputs []struct {
		Address, Script string
		Koinu           uint64
	}
}

type corpus struct {
	Network, Genesis, Dip string
	Transactions, Reject  []vector
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, e := hex.DecodeString(s)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func match(t *testing.T, want string, b [32]byte) {
	t.Helper()
	if subtle.ConstantTimeCompare(unhex(t, want), b[:]) != 1 {
		t.Fatal("digest mismatch")
	}
}

func fixtures(t *testing.T, n string) corpus {
	t.Helper()
	path := os.Getenv("P2MR_VECTORS")
	if path == "" {
		t.Fatal("use integration/p2mr/check.sh")
	}
	data, err := os.ReadFile(filepath.Join(path, n+".json"))
	if err != nil {
		t.Fatal(err)
	}
	pin := map[string]string{"p2mr": "0a9e095782a22cef7535eed9531c8fdb285d3cc76dfb8b305963e3782d8ff607", "pstb": "d28909a35fb22e692abfc3f0d869bd96af8b4c3d0b0b52cedc68249c1fb5c418"}
	match(t, pin[n], sha256.Sum256(data))
	var f corpus
	if json.Unmarshal(data, &f) != nil || f.Network != "regtest" || f.Dip != n {
		t.Fatal("unexpected corpus")
	}
	genesis := (&transaction{}).prefix(nil)[1:33]
	slices.Reverse(genesis)
	match(t, f.Genesis, [32]byte(genesis))
	return f
}

func TestPinnedWireAndAddresses(t *testing.T) {
	all := map[string]bool{}
	for _, spec := range []struct {
		name             string
		count, addresses int
	}{{"p2mr", 5, 4}, {"pstb", 8, 9}} {
		f := fixtures(t, spec.name)
		found := map[string]bool{}
		if len(f.Transactions) != spec.count {
			t.Fatal("transaction count")
		}
		for _, row := range f.Transactions {
			b := unhex(t, row.Raw)
			info, e := Inspect(b)
			if e != nil || !bytes.Equal(info.Wire, b) || !bytes.Equal(info.Stripped, unhex(t, row.Stripped)) || info.Weight != row.Weight {
				t.Fatal(row.Name, e)
			}
			match(t, row.TxID, info.TxID)
			match(t, row.WTxID, info.WTxID)
			tx, _ := parse(b)
			if len(tx.outputs) != len(row.Outputs) {
				t.Fatal(row.Name)
			}
			for k, o := range row.Outputs {
				if o.Koinu != tx.outputs[k].value || !bytes.Equal(unhex(t, o.Script), tx.outputs[k].script) {
					t.Fatal(row.Name, "output", k)
				}
				if o.Address == "" {
					continue
				}
				root, e := address.DecodeP2MRRegtest(o.Address)
				script := append([]byte{0x52, 32}, root[:]...)
				if e != nil || !bytes.Equal(script, unhex(t, o.Script)) || !bytes.Equal(script, tx.outputs[k].script) {
					t.Fatal(row.Name, "program")
				}
				a, e := address.EncodeP2MRRegtest(root)
				if e != nil || a != o.Address {
					t.Fatal(row.Name, "address")
				}
				if _, e = address.DecodeDIP360Regtest(a, 2); e == nil {
					t.Fatal("DIP-360 overlap")
				}
				found[a] = true
				all[a] = true
			}
		}
		if len(found) != spec.addresses {
			t.Fatal("address count")
		}
		t.Logf("%s read only: %d wire/stripped/id/weight matches, %d addresses", spec.name, len(f.Transactions), len(found))
	}
	if len(all) != 13 {
		t.Fatal("distinct addresses")
	}
}

// Use the original funding transaction to build the UTXO view. Never
// take a verification digest, amount or key from a rejection candidate.
func TestPinnedSpends(t *testing.T) {
	f := fixtures(t, "p2mr")
	if len(f.Transactions) != 5 || len(f.Reject) != 18 {
		t.Fatal("fixture count")
	}
	funding := unhex(t, f.Transactions[0].Raw)
	tx, e := parse(funding)
	if e != nil || tx.witnessed {
		t.Fatal("funding transaction")
	}
	h := sha256.Sum256(funding)
	id := sha256.Sum256(h[:])
	coins := map[OutPoint]Coin{}
	for i, out := range tx.outputs[:4] {
		var point OutPoint
		copy(point[:], id[:])
		point[32] = byte(i)
		coins[point] = Coin{out.value, out.script}
	}
	for i, row := range f.Transactions[1:] {
		t.Run(row.Name, func(t *testing.T) {
			raw := unhex(t, row.Raw)
			result, e := VerifyRegtest(raw, coins, row.Height)
			if e != nil || len(result.Policies) != 1 || result.Policies[0] != "ABCD"[i:i+1] || result.FeeKoinu != row.Fee || result.Units != []int64{2650, 750, 350, 1100}[i] {
				t.Fatal(result, e)
			}
			parsed, _ := parse(raw)
			input := row.Inputs[0]
			in := parsed.inputs[0]
			if !bytes.Equal(in.point[:], unhex(t, input.Point)) || coins[in.point].Koinu != input.Koinu || !bytes.Equal(coins[in.point].Script, unhex(t, input.Prev)) {
				t.Fatal("fixture prevout")
			}
			sp, e := decodeSpend(in.witness, coins[in.point].Script[2:])
			if e != nil || len(sp.clauses) != len(input.Clauses) {
				t.Fatal(e)
			}
			match(t, input.Root, sp.root)
			prefix := parsed.prefix(coins)
			d := sp.digest(prefix, 0)
			match(t, input.Digest, d)
			for j, c := range sp.clauses {
				ref := input.Clauses[j]
				if ref.Suite != c.suite || !bytes.Equal(c.key, unhex(t, ref.Pubkey)) {
					t.Fatal("signer")
				}
				match(t, ref.Key, c.commitment)
				match(t, ref.Digest, c.digest(d, j))
			}
			t.Log("policy", result.Policies[0], "verified clauses", len(sp.clauses), "units", result.Units)
		})
	}
	for _, row := range f.Reject {
		t.Run(row.Name, func(t *testing.T) {
			raw := unhex(t, row.Raw)
			info, e := Inspect(raw)
			if e != nil || !bytes.Equal(raw, info.Wire) {
				t.Fatal("negative wire")
			}
			want := ErrSignature
			switch {
			case row.Name == "before-activation":
				want = ErrInactive
			case strings.HasSuffix(row.Name, "-root"):
				want = ErrRoot
			case strings.HasSuffix(row.Name, "-control"):
				want = ErrControl
			}
			got, err := VerifyRegtest(raw, coins, row.Height)
			if !errors.Is(err, want) || got.Policies != nil || got.Units != 0 || got.FeeKoinu != 0 {
				t.Fatal("wrong failure", err)
			}
			if want == ErrSignature {
				clause := "clause 0"
				if row.Name == "D-second-signature" {
					clause = "clause 1"
				}
				if !strings.Contains(err.Error(), clause) {
					t.Fatal(err)
				}
			}
			t.Log(err)
		})
	}
}
