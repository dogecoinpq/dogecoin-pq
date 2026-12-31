package migration

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
)

func TestUpgradeProofBinding(t *testing.T) {
	pub, priv, err := mldsa44.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := sha256.Sum256(append([]byte{1}, pub.Bytes()...))
	plan, nonce, instance := [32]byte{2}, [32]byte{3}, [32]byte{4}
	proof := func(tag string) upgradeProof {
		h := sha256.New()
		h.Write([]byte(tag))
		h.Write([]byte{1})
		h.Write(plan[:])
		h.Write(nonce[:])
		h.Write(instance[:])
		sig := make([]byte, mldsa44.SignatureSize)
		if err := mldsa44.SignTo(priv, h.Sum(nil), nil, false, sig); err != nil {
			t.Fatal(err)
		}
		return upgradeProof{hex.EncodeToString(instance[:]), hex.EncodeToString(pub.Bytes()), hex.EncodeToString(sig)}
	}
	const tag = "dogecoin-pq:regtest:dip360-upgrade-proof:v1\x00"
	p := proof(tag)
	if !p.verify(key, 1, plan, nonce) || p.verify(key, 2, plan, nonce) || p.verify(key, 1, nonce, plan) || p.verify(key, 1, plan, plan) || p.verify(nonce, 1, plan, nonce) || proof("other\x00").verify(key, 1, plan, nonce) {
		t.Fatal("proof binding")
	}
	for _, edit := range []func(*upgradeProof){
		func(q *upgradeProof) { q.PublicKey = q.PublicKey[2:] },
		func(q *upgradeProof) { q.Signature = q.Signature[2:] },
		func(q *upgradeProof) { q.Instance = strings.Repeat("00", 32) },
		func(q *upgradeProof) { q.Instance = strings.Repeat("ff", 32) },
		func(q *upgradeProof) { q.PublicKey = strings.Repeat("zz", mldsa44.PublicKeySize) },
		func(q *upgradeProof) {
			sig, _ := hex.DecodeString(q.Signature)
			sig[50] ^= 1
			q.Signature = hex.EncodeToString(sig)
		},
	} {
		changed := p
		edit(&changed)
		if changed.verify(key, 1, plan, nonce) {
			t.Fatal("bad proof accepted")
		}
	}
}

func TestUpgradeBounds(t *testing.T) {
	inv := nativeFixture(t, 9)
	inputs, err := nativeInputs(inv.Unspent)
	if err != nil {
		t.Fatal(err)
	}
	index := uint32(127)
	target := inv.Targets[0]
	d := upgradeDestination{target.Destination, target.RecipientID, &index}
	view := LegacySnapshot{inv.Tip, inputs[:8]}
	r, b, err := upgradePlan(view, d, 1, inv.Fee)
	if err != nil || r.Transfer != 8*inputs[0].Value-inv.Fee || b.Keep != 0 {
		t.Fatal("sweep")
	}
	raw, err := hex.DecodeString(b.Unsigned)
	if err != nil || len(raw) != 5+41*8+1+8+1+34+4 || raw[4] != 8 || raw[5+41*8] != 1 {
		t.Fatal("wire shape")
	}
	other, _, err := upgradePlan(view, d, 2, inv.Fee)
	if err != nil || sameID(other.PlanID, r.PlanID) {
		t.Fatal("unbound account")
	}
	for _, n := range []int{0, 9} {
		if _, _, err = upgradePlan(LegacySnapshot{inv.Tip, inputs[:n]}, d, 1, inv.Fee); err == nil {
			t.Fatal("partial selection")
		}
	}
	for _, fee := range []int64{0, -1, 100000001} {
		if _, _, err = upgradePlan(view, d, 1, fee); err == nil {
			t.Fatal("fee")
		}
	}
	for _, edit := range []func(*upgradeDestination){
		func(q *upgradeDestination) { q.Address += "x" },
		func(q *upgradeDestination) { q.ID = strings.Repeat("00", 32) },
		func(q *upgradeDestination) { q.Index = nil },
		func(q *upgradeDestination) { i := uint32(128); q.Index = &i },
	} {
		q := d
		edit(&q)
		if _, _, err = upgradePlan(view, q, 1, inv.Fee); err == nil {
			t.Fatal("invalid target")
		}
	}
	view.Inputs[0].Value = maxNativeValue
	if _, _, err = upgradePlan(view, d, 1, inv.Fee); err == nil {
		t.Fatal("overflow")
	}
	view.Inputs[0].Value = inv.Fee + 999999
	view.Inputs = view.Inputs[:1]
	if _, _, err = upgradePlan(view, d, 1, inv.Fee); err == nil {
		t.Fatal("dust")
	}
}

func TestUpgradeIsolation(t *testing.T) {
	ctx := context.Background()
	source := nativeFixture(t, 1).Unspent[0].Address
	calls := 0
	other := func(_ context.Context, method string, out any, args ...any) error {
		calls++
		if method != "getblockchaininfo" {
			t.Fatal("unexpected call")
		}
		return json.Unmarshal([]byte(`{"chain":"main","bestblockhash":"`+strings.Repeat("ab", 32)+`"}`), out)
	}
	w := UpgradeWallets{Legacy: other, Active: other, Restored: other}
	confirm := func(UpgradeReview) bool { t.Fatal("mainnet preview"); return false }
	dir := t.TempDir()
	if os.Chmod(dir, 0700) != nil {
		t.Fatal("dir")
	}
	if _, err := w.UpgradeOnce(ctx, dir, source, 0, 1000000, confirm); !errors.Is(err, ErrInventory) || calls != 1 {
		t.Fatal("chain guard")
	}
	if err := WatchLegacyDIP360Regtest(ctx, other, source, time.Second, func(LegacySnapshot) error { t.Fatal("mainnet watch"); return nil }); !errors.Is(err, ErrInventory) || calls != 2 {
		t.Fatal("watch guard")
	}
	path := filepath.Join(dir, "upgrade-attempt.json")
	if err := os.WriteFile(path, []byte("pending"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := w.UpgradeOnce(ctx, dir, source, 0, 1000000, confirm); !errors.Is(err, ErrCheckpoint) || calls != 2 {
		t.Fatal("receipt replay")
	}
	b, e := os.ReadFile(path)
	if e != nil || string(b) != "pending" {
		t.Fatal("overwrote receipt")
	}
}
