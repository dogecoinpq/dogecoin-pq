package migration

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"time"
)

const walletFile = "wallet-attempt.dpq"
const watchFile = "wallet-watch.dpq"

type walletRecord struct {
	Plan    WalletReview
	Attempt WalletAttempt
}

// A new process can distinguish a late payment from a known balance.
// Previous is the last delivered state, initially the approved inventory.
type WalletUpdate struct {
	Attempt           WalletAttempt
	Previous, Current LegacySnapshot
}

func walletCipher(key [32]byte, plan, name string) (cipher.AEAD, []byte, error) {
	var id [32]byte
	if key == [32]byte{} || len(plan) != 64 {
		return nil, nil, ErrJournal
	}
	if _, err := hex.Decode(id[:], []byte(plan)); err != nil {
		return nil, nil, ErrJournal
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, nil, ErrJournal
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, nil, ErrJournal
	}
	return aead, append([]byte("dogecoin-pq:regtest:wallet-store:v1\x00"+name+"\x00"), id[:]...), nil
}

func writeWallet(root *os.Root, key [32]byte, plan, name string, v any) error {
	aead, aad, err := walletCipher(key, plan, name)
	if err != nil {
		return err
	}
	plain, err := json.Marshal(v)
	if err != nil {
		return ErrJournal
	}
	defer clear(plain)
	data := aead.Seal(nil, nil, plain, aad)
	if name == walletFile {
		if publishRecord(root, name, data) != nil {
			return ErrJournal
		}
		return nil
	}
	// The caller holds the directory lock. A crash before replacement leaves
	// the previous snapshot usable. An undelivered event must never be skipped.
	tmp := ".watch-" + rand.Text()
	if publishRecord(root, tmp, data) != nil {
		return ErrJournal
	}
	defer root.Remove(tmp)
	if root.Rename(tmp, name) != nil {
		return ErrJournal
	}
	dir, err := root.Open(".")
	if err != nil {
		return ErrJournal
	}
	defer dir.Close()
	if dir.Sync() != nil {
		return ErrJournal
	}
	return nil
}

func readWallet(root *os.Root, key [32]byte, plan, name string, dst any) error {
	aead, aad, err := walletCipher(key, plan, name)
	if err != nil {
		return err
	}
	const limit = 512 << 10
	data, err := readRecord(root, name, limit)
	if err != nil {
		return ErrJournal
	}
	raw, err := aead.Open(nil, nil, data, aad)
	if err != nil {
		return ErrJournal
	}
	defer clear(raw)
	return readDocument(bytes.NewReader(raw), limit, 8, dst)
}

func saveWallet(root *os.Root, key [32]byte, r WalletReview, a WalletAttempt) error {
	if err := writeWallet(root, key, r.PlanID, walletFile, walletRecord{r, a}); err != nil {
		return err
	}
	check, err := loadWallet(root, key, r.PlanID)
	if err != nil || len(check.Attempt.TxIDs) != len(a.TxIDs) {
		return ErrJournal
	}
	for i, id := range check.Attempt.TxIDs {
		if !sameID(id, a.TxIDs[i]) {
			return ErrJournal
		}
	}
	return nil
}

func loadWallet(root *os.Root, key [32]byte, plan string) (walletRecord, error) {
	var saved walletRecord
	if readWallet(root, key, plan, walletFile, &saved) != nil ||
		!sameID(saved.Plan.digest(), plan) || !sameID(saved.Plan.PlanID, plan) ||
		!sameID(saved.Attempt.PlanID, plan) || len(saved.Attempt.TxIDs) != len(saved.Plan.Batches) {
		return walletRecord{}, ErrJournal
	}
	return saved, nil
}

// ReadWalletAttempt recovers all candidate transaction IDs without a node.
// Always reconcile the full list, including after an interrupted submission.
func ReadWalletAttempt(dir string, key [32]byte, plan string) (WalletAttempt, error) {
	root, err := privateRoot(dir)
	if err != nil {
		return WalletAttempt{}, err
	}
	defer root.Close()
	saved, err := loadWallet(root, key, plan)
	if err != nil {
		return WalletAttempt{}, ErrJournal
	}
	return saved.Attempt, nil
}

// WatchWalletRegtest needs only a locked legacy wallet. It emits replacement
// snapshots on start and change. Notification precedes checkpointing, so
// consumers must accept duplicates following a crash or delivery error.
func WatchWalletRegtest(ctx context.Context, legacy UpgradeRPC, dir string, key [32]byte, plan string, interval time.Duration, notify func(WalletUpdate) error) error {
	if interval < time.Second || notify == nil {
		return ErrNativeDriver
	}
	root, err := privateRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	lock, err := lockUpgradeRoot(root)
	if err != nil {
		return err
	}
	defer lock.Close()
	saved, err := loadWallet(root, key, plan)
	if err != nil {
		return ErrJournal
	}
	var sources []string
	prev := LegacySnapshot{Tip: saved.Plan.Tip}
	for _, b := range saved.Plan.Batches {
		if len(sources) == 0 || sources[len(sources)-1] != b.Source {
			sources = append(sources, b.Source)
		}
		prev.Inputs = append(prev.Inputs, b.Inputs...)
	}
	if len(sources) == 0 {
		return ErrJournal
	}
	if _, err = root.Lstat(watchFile); err == nil {
		var snap LegacySnapshot
		if readWallet(root, key, plan, watchFile, &snap) != nil || snap.Inputs == nil || len(snap.Inputs) > 8*maxWalletBatches || len(snap.Tip) != 64 {
			return ErrJournal
		}
		prev = snap
	} else if !os.IsNotExist(err) {
		return ErrJournal
	}
	for initial := true; ; initial = false {
		live, err := walletView(ctx, legacy, sources, maxWalletBatches)
		if err != nil {
			return err
		}
		if initial || !sameID(live.Tip, prev.Tip) || !sameUpgradeInputs(live.Inputs, prev.Inputs) {
			// The receiver cannot mutate the checkpoint or subsequent deliveries.
			event := WalletUpdate{saved.Attempt, prev, live}
			event.Current.Inputs = append([]Input{}, live.Inputs...)
			event.Attempt.TxIDs = append([]string{}, saved.Attempt.TxIDs...)
			if err = notify(event); err != nil {
				return err
			}
			if err = writeWallet(root, key, plan, watchFile, live); err != nil {
				return err
			}
			prev = live
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}
	}
}
