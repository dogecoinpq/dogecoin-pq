package migration

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
)

// Replay a one-input RPC transcript with freshly generated keys and real
// signatures. The Core suite separately exercises the wire and wallet DB.
type upgradeFixture struct {
	wallets      UpgradeWallets
	source       string
	sends, signs atomic.Int32
	stale        atomic.Bool
}

func newUpgradeFixture(t *testing.T, fault string) *upgradeFixture {
	t.Helper()
	old, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(old.Zero)
	pub := old.PubKey().SerializeCompressed()
	f := &upgradeFixture{source: testAddress(pub)}
	script := legacyScript(f.source)
	coin := nativeFixture(t, 1).Unspent[0]
	coin.Address = f.source
	coin.Script = hex.EncodeToString(script)
	pk, sk, err := mldsa44.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	program := sha256.Sum256(append([]byte{1}, pk.Bytes()...))
	dest, err := address.EncodeDIP360Regtest(3, program)
	if err != nil {
		t.Fatal(err)
	}
	id := sha256.Sum256(append([]byte("dogecoin-pq:regtest:dip360-recipient:v1\x00\x53\x20"), program[:]...))
	rpc := func(instance byte) UpgradeRPC {
		return func(_ context.Context, method string, dst any, args ...any) error {
			tip := strings.Repeat("ab", 32)
			if f.stale.Load() {
				tip = strings.Repeat("ac", 32)
			}
			var result any
			switch method {
			case "getnetworkinfo":
				result = map[string]any{"relayfee": json.RawMessage("0.01000000")}
				if fault == "fee" {
					result = map[string]any{"relayfee": 1}
				}
			case "getblockchaininfo":
				result = map[string]any{"chain": "regtest", "bestblockhash": tip}
			case "validateaddress":
				result = map[string]any{"ismine": fault != "foreign", "scriptPubKey": coin.Script}
			case "listunspent":
				result = []Coin{coin}
			case "gettxout":
				row := map[string]any{"bestblock": tip, "value": coin.Amount, "confirmations": 1, "coinbase": false, "scriptPubKey": map[string]any{"hex": coin.Script}}
				switch fault {
				case "value":
					row["value"] = 2
				case "tip":
					row["bestblock"] = strings.Repeat("cd", 32)
				case "early-reward":
					row["coinbase"] = true
				case "immature":
					row["confirmations"] = 0
				case "script":
					row["scriptPubKey"] = map[string]any{"hex": "00"}
				}
				if fault != "missing" {
					result = row
				}
			case "getnewdip360hdrecipient", "getdip360hdrecipient":
				addr := dest
				if fault == "readback" && method == "getdip360hdrecipient" && instance == 2 && args[2] == uint32(0) {
					addr = ""
				}
				result = map[string]any{"index": 0, "address": addr, "recipient_id": hex.EncodeToString(id[:])}
			case "provedip360upgrade":
				owner := [32]byte{instance}
				plan, _ := hex.DecodeString(args[3].(string))
				nonce, _ := hex.DecodeString(args[4].(string))
				h := sha256.New()
				h.Write([]byte("dogecoin-pq:regtest:dip360-upgrade-proof:v1\x00"))
				h.Write([]byte{args[2].(byte)})
				h.Write(plan)
				h.Write(nonce)
				h.Write(owner[:])
				sig := make([]byte, mldsa44.SignatureSize)
				if err := mldsa44.SignTo(sk, h.Sum(nil), nil, false, sig); err != nil {
					return err
				}
				result = upgradeProof{hex.EncodeToString(owner[:]), hex.EncodeToString(pk.Bytes()), hex.EncodeToString(sig)}
			case "recoverdip360hd":
				n := 1
				if fault == "gap" {
					n = 0
				}
				result = map[string]int{"receive_count": n}
			case "signrawtransaction":
				f.signs.Add(1)
				raw, _ := hex.DecodeString(args[0].(string))
				pre := append(bytes.Clone(raw[:41]), 25)
				pre = append(pre, script...)
				pre = append(pre, raw[42:]...)
				digest := legacyDigest(append(pre, 1, 0, 0, 0))
				der := ecdsa.Sign(old, digest[:]).Serialize()
				unlock := append([]byte{byte(len(der) + 1)}, der...)
				unlock = append(unlock, 1, 33)
				unlock = append(unlock, pub...)
				signed := slices.Replace(raw, 41, 42, append([]byte{byte(len(unlock))}, unlock...)...)
				if fault == "corrupt" {
					signed[len(signed)-1] ^= 1
				}
				if fault == "during-sign" {
					f.stale.Store(true)
				}
				result = map[string]any{"complete": true, "hex": hex.EncodeToString(signed)}
			case "sendrawtransaction":
				f.sends.Add(1)
				if fault == "timeout" {
					return context.DeadlineExceeded
				}
				raw, _ := hex.DecodeString(args[0].(string))
				result = observedID(raw)
				if fault == "wrong-id" {
					result = tip
				}
			default:
				return ErrNativeDriver
			}
			data, err := json.Marshal(result)
			if err != nil {
				return err
			}
			return json.Unmarshal(data, dst)
		}
	}
	f.wallets = UpgradeWallets{rpc(3), rpc(1), rpc(2)}
	if fault == "same" {
		f.wallets.Restored = f.wallets.Active
	}
	return f
}

func TestUpgradeFailures(t *testing.T) {
	for _, fault := range []string{"foreign", "fee", "early-reward", "missing", "value", "tip", "immature", "script", "same", "gap", "readback", "during-approval", "during-sign", "corrupt", "timeout", "wrong-id", "ok"} {
		t.Run(fault, func(t *testing.T) {
			f := newUpgradeFixture(t, fault)
			dir := t.TempDir()
			if os.Chmod(dir, 0700) != nil {
				t.Fatal("private dir")
			}
			r, err := f.wallets.UpgradeOnce(context.Background(), dir, f.source, 0, 1000000, func(UpgradeReview) bool {
				if fault == "during-approval" {
					f.stale.Store(true)
				}
				return true
			})
			_, fileErr := os.Stat(filepath.Join(dir, "upgrade-attempt.json"))
			switch fault {
			case "timeout", "wrong-id", "ok":
				if (fault == "ok" && err != nil) || (fault != "ok" && !errors.Is(err, ErrUpgradeUncertain)) || f.sends.Load() != 1 || fileErr != nil || len(r.TxID) != 64 {
					t.Fatal("relay outcome", err)
				}
			default:
				if err == nil || !os.IsNotExist(fileErr) || f.sends.Load() != 0 || (fault != "corrupt" && fault != "during-sign" && f.signs.Load() != 0) {
					t.Fatal("unsafe attempt", err)
				}
			}
		})
	}
}

func TestUpgradePublicationRace(t *testing.T) {
	f := newUpgradeFixture(t, "ok")
	dir := t.TempDir()
	if os.Chmod(dir, 0700) != nil {
		t.Fatal("dir")
	}
	var barrier sync.WaitGroup
	barrier.Add(2)
	results := make(chan error, 2)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	for range 2 {
		go func() {
			defer barrier.Done()
			_, err := f.wallets.UpgradeOnce(ctx, dir, f.source, 0, 1000000, func(UpgradeReview) bool {
				entered <- struct{}{}
				select {
				case <-release:
					return true
				case <-ctx.Done():
					return false
				}
			})
			results <- err
		}()
	}
	for range 2 {
		select {
		case <-entered:
		case err := <-results:
			t.Fatal("early return", err)
		case <-ctx.Done():
			t.Fatal("approval timeout")
		}
	}
	close(release)
	barrier.Wait()
	a, b := <-results, <-results
	if (a == nil) == (b == nil) || f.sends.Load() != 1 {
		t.Fatal("publication race", a, b)
	}
}

func TestUpgradeWatch(t *testing.T) {
	src := nativeFixture(t, 1).Unspent[0]
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	round := 0
	rpc := func(_ context.Context, method string, dst any, _ ...any) error {
		var v any
		switch method {
		case "getblockchaininfo":
			v = map[string]any{"chain": "regtest", "bestblockhash": strings.Repeat("ab", 32)}
		case "validateaddress":
			v = map[string]any{"ismine": true, "scriptPubKey": src.Script}
		case "listunspent":
			round++
			if round > 4 {
				return ErrInventory
			}
			v = []Coin{src}
			if round == 3 {
				v = []Coin{}
			}
		default:
			return ErrCheckpoint
		}
		b, _ := json.Marshal(v)
		return json.Unmarshal(b, dst)
	}
	var counts []int
	err := watchLegacy(ctx, rpc, src.Address, 0, func(s LegacySnapshot) error {
		counts = append(counts, len(s.Inputs))
		if len(s.Inputs) > 0 {
			s.Inputs[0].Value = 0
		}
		if round == 4 {
			cancel()
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) || !slices.Equal(counts, []int{1, 0, 1}) {
		t.Fatal("snapshot sequence", counts, err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	_, err = legacyView(ctx, func(context.Context, string, any, ...any) error { cancel(); return errors.New("transport") }, src.Address)
	if !errors.Is(err, context.Canceled) {
		t.Fatal("lost cancellation")
	}
	for _, kind := range []string{"mid-poll", "overflow"} {
		checks := 0
		round = 0
		_, err = legacyView(context.Background(), func(c context.Context, m string, dst any, args ...any) error {
			if m == "getblockchaininfo" {
				checks++
			}
			if m == "listunspent" && kind == "overflow" {
				rows := make([]Coin, 257)
				b, _ := json.Marshal(rows)
				return json.Unmarshal(b, dst)
			}
			if checks == 2 {
				return json.Unmarshal([]byte(`{"chain":"regtest","bestblockhash":"`+strings.Repeat("cd", 32)+`"}`), dst)
			}
			return rpc(c, m, dst, args...)
		}, src.Address)
		if err == nil {
			t.Fatal(kind)
		}
	}
}
