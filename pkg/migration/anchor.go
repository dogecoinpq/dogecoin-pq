package migration

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ErrAnchor also covers a crash after journal publication but before the
// separate receipt was synced. Never automatically trust the newer side.
var ErrAnchor = errors.New("migration: external receipt missing or inconsistent; stop and reconcile independently")

type receiptLog struct {
	root    *os.Root
	count   int
	key     []byte
	missing [][32]byte
}

func (l *receiptLog) close() { clear(l.key); l.root.Close() }

func separateDirs(a, b string) bool {
	resolve := func(p string) string {
		abs, err := filepath.Abs(p)
		if err != nil {
			return ""
		}
		real, err := filepath.EvalSymlinks(abs)
		if err != nil {
			return ""
		}
		return real
	}
	a, b = resolve(a), resolve(b)
	if a == "" || b == "" {
		return false
	}
	// Compare physical directory identities, including case-insensitive aliases.
	outside := func(path, other string) bool {
		st, err := os.Stat(other)
		if err != nil {
			return false
		}
		for {
			current, err := os.Stat(path)
			if err != nil || os.SameFile(current, st) {
				return false
			}
			parent := filepath.Dir(path)
			if parent == path {
				return true
			}
			path = parent
		}
	}
	return outside(a, b) && outside(b, a)
}

func openReceipts(req JournalRequest, count int, plan, key []byte) (*receiptLog, error) {
	if req.Head == "inspect" || !separateDirs(req.Directory, req.Anchor) ||
		(req.Restore != "" && !separateDirs(filepath.Dir(req.Restore), req.Anchor)) {
		return nil, ErrAnchor
	}
	root, err := privateRoot(req.Anchor)
	if err != nil {
		return nil, ErrAnchor
	}
	ok := false
	defer func() {
		if !ok {
			root.Close()
		}
	}()
	dir, err := root.Open(".")
	if err != nil {
		return nil, ErrAnchor
	}
	defer dir.Close()
	names, err := dir.Readdirnames(maxRecords + 65)
	if (err != nil && err != io.EOF) || len(names) >= maxRecords+65 {
		return nil, ErrAnchor
	}
	n := 0
	for _, s := range names {
		if strings.HasPrefix(s, ".pending-") {
			continue
		}
		if !strings.HasSuffix(s, ".dpqa") {
			return nil, ErrAnchor
		}
		n++
	}
	if n > count {
		return nil, ErrAnchor
	}
	switch req.Head {
	case "empty":
		if count != 0 || req.Append == nil {
			return nil, ErrAnchor
		}
	case "anchored":
		if count == 0 || n != count {
			return nil, ErrAnchor
		}
	default:
		// Only explicit, independently pinned read-only enrollment can fill
		// missing receipts. No publication until the ENTIRE journal matches.
		if req.Append != nil || req.Restore != "" || count == 0 {
			return nil, ErrAnchor
		}
	}
	derived, err := hkdf.Key(sha256.New, key, plan, "dogecoin-pq:journal-anchor-key:v1\x00", 32)
	if err != nil {
		return nil, ErrAnchor
	}
	ok = true
	return &receiptLog{root: root, count: n, key: derived}, nil
}

func receiptName(seq int) string { return fmt.Sprintf("%06d.dpqa", seq) }

func (l *receiptLog) check(seq int, head [32]byte) error {
	mac := hmac.New(sha256.New, l.key)
	mac.Write([]byte("dogecoin-pq:journal-anchor:v1\x00"))
	mac.Write(binary.BigEndian.AppendUint32(nil, uint32(seq)))
	mac.Write(head[:])
	tag := mac.Sum(nil)
	if seq > l.count {
		l.missing = append(l.missing, [32]byte(tag))
		return nil
	}
	saved, err := readRecord(l.root, receiptName(seq), 32)
	if err != nil || !hmac.Equal(tag, saved) {
		return ErrAnchor
	}
	return nil
}

func (l *receiptLog) commit() error {
	for i, tag := range l.missing {
		if publishRecord(l.root, receiptName(l.count+i+1), tag[:]) != nil {
			return ErrAnchor
		}
	}
	return nil
}
