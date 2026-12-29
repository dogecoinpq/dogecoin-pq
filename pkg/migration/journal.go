package migration

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
)

const (
	maxSnapshot    = 16 << 20
	maxJournalSize = 128 << 20
	maxRecords     = 256
)

var ErrJournal = errors.New("migration: journal unavailable, inconsistent or stale; inspect before retrying")

// JournalRequest uses a trusted private directory dedicated to one plan.
// Head is "empty" for creation, "inspect" for unanchored read-only discovery,
// or a previously saved digest for a checked read, append or export.
type JournalRequest struct {
	Directory, PlanID, Head string
	Anchor                  string // Optional independent private receipt directory.
	Append                  io.Reader
	Restore                 string
}

type JournalStatus struct {
	Anchored      bool    `json:"anchored,omitempty"`
	Count         int     `json:"count"`
	Head          string  `json:"head"`
	InspectedOnly bool    `json:"inspect_only"`
	Report        *Report `json:"report,omitempty"`
}

func privateRoot(path string) (*os.Root, error) {
	if path == "" || filepath.Clean(path) != path {
		return nil, ErrJournal
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return nil, ErrJournal
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, ErrJournal
	}
	actual, err := root.Stat(".")
	if err != nil || actual.Mode().Perm() != 0700 || !os.SameFile(info, actual) {
		root.Close()
		return nil, ErrJournal
	}
	return root, nil
}

// JournalRegtest verifies the complete chain before returning or appending.
// Errors after publishing may leave a committed record: inspect before retry.
func JournalRegtest(req JournalRequest, key []byte) (*JournalStatus, error) {
	var previous *Checkpoint
	return journal(req, key, "", "dogecoin-pq:journal:regtest:v1\x00", func(data []byte) (*Report, error) {
		var c Checkpoint
		if readDocument(bytes.NewReader(data), maxSnapshot, 5, &c) != nil {
			return nil, ErrJournal
		}
		report, err := checkSnapshot(&c, req.PlanID)
		if err != nil || !continuous(previous, &c) {
			return nil, ErrJournal
		}
		previous = &c
		return report, nil
	})
}

func journal(req JournalRequest, key []byte, parent, domain string, validate func([]byte) (*Report, error)) (*JournalStatus, error) {
	if len(key) != 32 || len(req.PlanID) != 64 || req.Head == "" || (req.Append != nil && req.Restore != "") ||
		(req.Head == "inspect" && (req.Append != nil || req.Restore != "")) {
		return nil, ErrJournal
	}
	plan, err := hex.DecodeString(req.PlanID)
	if err != nil {
		return nil, ErrJournal
	}
	root, err := privateRoot(req.Directory)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrJournal
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, ErrJournal
	}
	dir, err := root.Open(".")
	if err != nil {
		return nil, ErrJournal
	}
	defer dir.Close()
	names, err := dir.Readdirnames(maxRecords + 65)
	if (err != nil && err != io.EOF) || len(names) >= maxRecords+65 {
		return nil, ErrJournal
	}
	count := 0
	for _, name := range names {
		if strings.HasPrefix(name, ".pending-") {
			continue
		}
		if !strings.HasSuffix(name, ".dpqj") {
			return nil, ErrJournal
		}
		count++
	}
	if count > maxRecords {
		return nil, ErrJournal
	}
	var receipts *receiptLog
	if req.Anchor != "" {
		receipts, err = openReceipts(req, count, plan, key)
		if err != nil {
			return nil, err
		}
		defer receipts.close()
	} else if req.Head == "anchored" {
		return nil, ErrAnchor
	}
	status := &JournalStatus{Head: "empty", InspectedOnly: req.Head == "inspect"}
	var prev [32]byte
	var latest []byte
	defer func() { clear(latest) }()
	total := 0
	for seq := 1; seq <= count+1; seq++ {
		appending := seq > count
		if appending {
			if parent != "" && !sameID(parent, status.Head) {
				return nil, ErrJournal
			}
			if req.Head != "anchored" && !status.InspectedOnly && !(req.Head == "empty" && count == 0) && !sameID(req.Head, status.Head) {
				return nil, ErrJournal
			}
			if req.Append == nil {
				break
			}
			if seq > maxRecords {
				return nil, ErrJournal
			}
		}
		name := fmt.Sprintf("%06d.dpqj", seq)
		aad := append([]byte(domain), plan...)
		aad = binary.BigEndian.AppendUint32(aad, uint32(seq))
		aad = append(aad, prev[:]...)
		clear(latest)
		var sealed []byte
		if appending {
			latest, err = io.ReadAll(io.LimitReader(req.Append, maxSnapshot+1))
			if err != nil || len(latest) > maxSnapshot {
				return nil, ErrJournal
			}
			sealed = aead.Seal(nil, nil, latest, aad)
		} else {
			sealed, err = readRecord(root, name, maxSnapshot+aead.Overhead())
			if err != nil {
				return nil, ErrJournal
			}
			latest, err = aead.Open(nil, nil, sealed, aad)
			if err != nil {
				return nil, ErrJournal
			}
		}
		total += len(sealed)
		if total > maxJournalSize {
			return nil, ErrJournal
		}
		report, err := validate(latest)
		if err != nil {
			return nil, ErrJournal
		}
		if appending && publishRecord(root, name, sealed) != nil {
			return nil, ErrJournal
		}
		h := sha256.New()
		h.Write([]byte("dogecoin-pq:journal-head:v1\x00"))
		h.Write(aad)
		h.Write(sealed)
		prev = [32]byte(h.Sum(nil))
		if receipts != nil && receipts.check(seq, prev) != nil {
			return nil, ErrAnchor
		}
		status.Count, status.Head, status.Report = seq, hex.EncodeToString(prev[:]), report
	}
	if receipts != nil {
		if err := receipts.commit(); err != nil {
			return nil, err
		}
		status.Anchored = true
	}
	if req.Restore != "" {
		if status.Count == 0 || filepath.Clean(req.Restore) != req.Restore || strings.HasPrefix(filepath.Base(req.Restore), ".pending-") || strings.HasSuffix(req.Restore, ".dpqj") {
			return nil, ErrJournal
		}
		dst, err := privateRoot(filepath.Dir(req.Restore))
		if err != nil {
			return nil, ErrJournal
		}
		defer dst.Close()
		here, err := root.Stat(".")
		there, e := dst.Stat(".")
		if err != nil || e != nil || os.SameFile(here, there) || publishRecord(dst, filepath.Base(req.Restore), latest) != nil {
			return nil, ErrJournal
		}
	}
	return status, nil
}

func continuous(old, next *Checkpoint) bool {
	if old == nil {
		return true
	}
	if old.BatchSize != next.BatchSize || old.Fee != next.Fee || !reflect.DeepEqual(old.Inventory, next.Inventory) || len(old.Observations) != len(next.Observations) {
		return false
	}
	for i, a := range old.Observations {
		b := next.Observations[i]
		if a.SignedHex != "" && (!sameID(a.TxID, b.TxID) || !strings.EqualFold(a.SignedHex, b.SignedHex)) {
			return false
		}
		if (*a.WasConfirmed || *a.Confirmations > 0) && !*b.WasConfirmed {
			return false
		}
	}
	return true
}

func readRecord(root *os.Root, name string, limit int) ([]byte, error) {
	st, err := root.Lstat(name)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Size() > int64(limit) {
		return nil, ErrJournal
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, ErrJournal
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || actual.Mode().Perm() != 0600 || !os.SameFile(st, actual) {
		return nil, ErrJournal
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil || int64(len(data)) != st.Size() {
		return nil, ErrJournal
	}
	return data, nil
}

// Linking a synced temporary file publishes a complete, non-replaceable
// sequence number. Two writers with the same parent cannot both win.
func publishRecord(root *os.Root, name string, data []byte) error {
	temp := ".pending-" + rand.Text()
	f, err := root.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer root.Remove(temp)
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		return ErrJournal
	}
	if err = root.Link(temp, name); err != nil {
		return err
	}
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
