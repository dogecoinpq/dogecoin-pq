package migration

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
)

func TestPagedInventory(t *testing.T) {
	rows := nativeFixture(t, 1024).Unspent
	if _, err := nativeInputs(rows); err == nil {
		t.Fatal("unpaged bound changed")
	}
	inputs, err := boundedNativeInputs(rows, 1024)
	if err != nil {
		t.Fatal(err)
	}
	groups, err := partitionWallet(LegacySnapshot{Inputs: inputs}, 1000000, MaxWalletFeeKoinu, maxWalletBatches)
	if err != nil || len(groups) != 128 {
		t.Fatal("full pages", err)
	}
	if _, err = boundedNativeInputs(append(rows, rows[0]), 1024); err == nil {
		t.Fatal("oversize")
	}
	rows[1023] = rows[0]
	if _, err = boundedNativeInputs(rows, 1024); err == nil {
		t.Fatal("cross-page duplicate")
	}
}

func TestPagedCapacityAndProgress(t *testing.T) {
	for _, tc := range []struct {
		next             uint32
		issued, approved bool
	}{{130, false, false}, {129, false, false}, {128, false, false}, {1, true, false}, {0, true, true}} {
		f := sweepFixture(t, "ok")
		rpc := f.wallets.Active
		issued := false
		f.wallets.Active = func(ctx context.Context, m string, out any, a ...any) error {
			switch m {
			case "getdip360hdbalance":
				info := map[string]any{"next_receive": tc.next, "bestblock": strings.Repeat("ab", 32)}
				switch tc.next {
				case 129:
					delete(info, "next_receive")
				case 130:
					info["bestblock"] = strings.Repeat("cd", 32)
					info["next_receive"] = 0
				}
				data, _ := json.Marshal(info)
				return json.Unmarshal(data, out)
			case "getnewdip360hdrecipient":
				issued = true
			case "getnetworkinfo":
				return json.Unmarshal([]byte("{\"relayfee\":0.001}"), out)
			}
			return rpc(ctx, m, out, a...)
		}
		var key [32]byte
		rand.Read(key[:])
		var phases []string
		approved := false
		_, err := f.wallets.UpgradeWalletPages(context.Background(), sweepDir(t), key, 0, 1000000, func(r WalletReview) bool {
			approved = true
			if r.Rate != 1000000 || r.Fee != 234000 {
				t.Fatal("miner floor")
			}
			return true
		}, func(p WalletProgress) { phases = append(phases, p.Stage) })
		if issued != tc.issued || approved != tc.approved || (err == nil) != tc.approved {
			t.Fatal(tc, err)
		}
		if tc.approved {
			if !slices.Equal(phases, []string{"scanning", "preparing", "proving", "signing", "saved", "submitting"}) {
				t.Fatal("progress order")
			}
		} else if f.signs.Load()+f.sends.Load() != 0 {
			t.Fatal("capacity failure reached signing")
		}
	}
}

func TestReconcileWalletBoundaries(t *testing.T) {
	f := sweepFixture(t, "ok")
	dir := sweepDir(t)
	var key [32]byte
	rand.Read(key[:])
	var b UpgradeReview
	ctx := context.Background()
	a, err := f.wallets.UpgradeWalletOnce(ctx, dir, key, 0, 1000000, func(r WalletReview) bool { b = r.Batches[0]; return true })
	if err != nil {
		t.Fatal(err)
	}
	program, err := address.DecodeDIP360Regtest(b.Destination, 3)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"confirmed", "pool", "visible", "missing", "wrong-script", "wrong-amount", "bad-depth", "missing-depth", "coinbase", "wrong-tip", "reorg", "wrong-network", "offline"} {
		t.Run(fault, func(t *testing.T) {
			tip := b.Tip
			tips := 0
			rpc := func(ctx context.Context, method string, dst any, args ...any) error {
				var reply any
				switch method {
				case "getblockchaininfo":
					tips++
					chain := "regtest"
					if fault == "wrong-network" {
						chain = "main"
					}
					if fault == "reorg" && tips > 1 {
						tip = strings.Repeat("cd", 32)
					}
					reply = map[string]string{"chain": chain, "bestblockhash": tip}
				case "gettxout":
					if fault == "offline" {
						return errors.New("private error")
					}
					if fault == "missing" {
						return json.Unmarshal([]byte("null"), dst)
					}
					if fault == "visible" {
						if sameID(args[0].(string), a.TxIDs[0]) {
							return json.Unmarshal([]byte("null"), dst)
						}
						return f.wallets.Active(ctx, method, dst, args...)
					}
					script := "5320" + hex.EncodeToString(program[:])
					if fault == "wrong-script" {
						script = "00"
					}
					conf := 1
					if fault == "pool" {
						conf = 0
					}
					if fault == "bad-depth" {
						conf = -1
					}
					value := b.Transfer
					if fault == "wrong-amount" {
						value++
					}
					coin := json.Number(fmt.Sprintf("%d.%08d", value/100000000, value%100000000))
					out := map[string]any{"bestblock": tip, "coinbase": fault == "coinbase", "confirmations": conf, "value": coin, "scriptPubKey": map[string]string{"hex": script}}
					if fault == "missing-depth" {
						delete(out, "confirmations")
					}
					if fault == "wrong-tip" {
						out["bestblock"] = strings.Repeat("cd", 32)
					}
					reply = out
				default:
					t.Fatal("not read only", method)
				}
				data, _ := json.Marshal(reply)
				return json.Unmarshal(data, dst)
			}
			status, err := ReconcileWalletRegtest(ctx, rpc, dir, key, a.PlanID, nil)
			want := map[string]string{"confirmed": "confirmed", "pool": "mempool", "visible": "inputs-visible", "missing": "unresolved"}[fault]
			if want == "" {
				if err == nil || len(status.Rows) != 0 || strings.Contains(err.Error(), "private") {
					t.Fatal("untrusted observation")
				}
			} else if err != nil || len(status.Rows) != 1 || status.Rows[0].State != want {
				t.Fatal(fault, err)
			}
		})
	}
}

func TestCompetingSpendOnSecondPage(t *testing.T) {
	groups := make([]Batch, WalletPageSize+2)
	for i := range groups {
		groups[i].Unsigned = fmt.Sprint(i)
	}
	sent := 0
	err := (walletRun{limit: maxWalletBatches}).relayPages(groups, func(g Batch) error {
		if g.Unsigned == groups[len(groups)-1].Unsigned && sent == WalletPageSize {
			return ErrCheckpoint
		}
		return nil
	}, func(i int) error {
		if i != sent {
			t.Fatal("relay order")
		}
		sent++
		return nil
	})
	if !errors.Is(err, ErrUpgradeUncertain) || sent != WalletPageSize {
		t.Fatal("partial second page", sent, err)
	}
}
