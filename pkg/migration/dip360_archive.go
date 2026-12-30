package migration

import (
	"bytes"
	"compress/zlib"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"strings"
)

const (
	nativeArchiveName = "history.dpqz"
	archiveLimit      = maxJournalSize + (1 << 20)
)

// NativeArchive describes historical evidence only. The authenticated
// source head must be retained separately. No archived progress is live.
type NativeArchive struct {
	Head                        string
	SnapshotBytes, ArchiveBytes int
	Entries                     []ArchiveEntry
}

type ArchiveEntry struct {
	Progress    NativeProgress
	NeedsReview bool
}

func (a *NativeArchive) add(report *Report, size int) {
	progress, err := nativeProgress(report)
	a.Entries = append(a.Entries, ArchiveEntry{Progress: progress, NeedsReview: err != nil})
	a.SnapshotBytes += size
}

func archiveCipher(planID, head string, key []byte) (cipher.AEAD, []byte, error) {
	if len(key) != 32 || len(planID) != 64 || len(head) != 64 {
		return nil, nil, ErrJournal
	}
	plan, e := hex.DecodeString(planID)
	pin, err := hex.DecodeString(head)
	if e != nil || err != nil {
		return nil, nil, ErrJournal
	}
	derived, err := hkdf.Key(sha256.New, key, plan, "dogecoin-pq:dip360-archive-key:v1\x00", 32)
	if err != nil {
		return nil, nil, ErrJournal
	}
	defer clear(derived)
	block, err := aes.NewCipher(derived)
	if err != nil {
		return nil, nil, ErrJournal
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, nil, ErrJournal
	}
	aad := append([]byte("dogecoin-pq:dip360-archive:v1\x00"), plan...)
	return aead, append(aad, pin...), nil
}

// ArchiveDIP360Regtest exports every validated snapshot under both writer
// locks. Use an empty private directory separate from journal and receipts.
// The original records are never rewritten or deleted. Keep the source
// head separately for InspectDIP360Archive. Archive length is sensitive.
func ArchiveDIP360Regtest(r JournalRequest, key []byte, directory string) (*NativeArchive, error) {
	if r.Anchor == "" {
		return nil, ErrAnchor
	}
	if r.Head != "anchored" || r.Append != nil || r.Restore != "" || len(key) != 32 ||
		!separateDirs(directory, r.Directory) || !separateDirs(directory, r.Anchor) {
		return nil, ErrJournal
	}
	release, err := claimNative(r)
	if err != nil {
		return nil, err
	}
	defer release()
	dst, err := privateRoot(directory)
	if err != nil {
		return nil, ErrJournal
	}
	defer dst.Close()
	d, err := dst.Open(".")
	if err != nil {
		return nil, ErrJournal
	}
	names, err := d.Readdirnames(1)
	d.Close()
	if err != io.EOF || len(names) != 0 {
		return nil, ErrJournal
	}

	var buf bytes.Buffer
	defer func() { clear(buf.Bytes()) }()
	// The count is inside the sealed payload, before a single zlib stream.
	buf.Write(make([]byte, 4))
	w := zlib.NewWriter(&buf)
	result := new(NativeArchive)
	validate := nativeValidator(r.PlanID, nil)
	status, err := journal(r, key, "", nativeJournalDomain, func(raw []byte) (*Report, error) {
		report, err := validate(raw)
		if err != nil {
			return nil, err
		}
		if err := binary.Write(w, binary.BigEndian, uint32(len(raw))); err != nil {
			return nil, ErrJournal
		}
		if _, err := w.Write(raw); err != nil {
			return nil, ErrJournal
		}
		result.add(report, len(raw))
		return report, nil
	})
	// No publication before the entire chain and every receipt have passed.
	closeErr := w.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil || !status.Anchored || status.Count != len(result.Entries) || status.Count == 0 {
		return nil, ErrJournal
	}
	result.Head = status.Head
	binary.BigEndian.PutUint32(buf.Bytes(), uint32(status.Count))
	aead, aad, err := archiveCipher(r.PlanID, status.Head, key)
	if err != nil || buf.Len() > archiveLimit-aead.Overhead() {
		return nil, ErrJournal
	}
	sealed := aead.Seal(nil, nil, buf.Bytes(), aad)
	if publishRecord(dst, nativeArchiveName, sealed) != nil {
		return nil, ErrJournal
	}
	result.ArchiveBytes = len(sealed)
	return result, nil
}

// InspectDIP360Archive authenticates a private export against an independently
// saved plan and source head before decompressing. It does not enroll receipts,
// return signed bytes, restore a live journal, or authorize a new submission.
func InspectDIP360Archive(directory, planID, head string, key []byte) (*NativeArchive, error) {
	aead, aad, err := archiveCipher(planID, head, key)
	if err != nil {
		return nil, ErrJournal
	}
	root, err := privateRoot(directory)
	if err != nil {
		return nil, ErrJournal
	}
	defer root.Close()
	sealed, err := readRecord(root, nativeArchiveName, archiveLimit)
	if err != nil {
		return nil, ErrJournal
	}
	plain, err := aead.Open(nil, nil, sealed, aad)
	if err != nil {
		return nil, ErrJournal
	}
	defer clear(plain)
	result, err := replayArchive(plain, planID, maxJournalSize)
	if err != nil {
		return nil, ErrJournal
	}
	result.Head = strings.ToLower(head)
	result.ArchiveBytes = len(sealed)
	return result, nil
}

func replayArchive(plain []byte, planID string, limit int) (*NativeArchive, error) {
	if len(plain) < 4 {
		return nil, ErrJournal
	}
	count := binary.BigEndian.Uint32(plain)
	if count == 0 || count > maxRecords {
		return nil, ErrJournal
	}
	src := bytes.NewReader(plain[4:])
	z, err := zlib.NewReader(src)
	if err != nil {
		return nil, ErrJournal
	}
	defer z.Close()
	validate := nativeValidator(planID, nil)
	result := new(NativeArchive)
	for range count {
		var size uint32
		if binary.Read(z, binary.BigEndian, &size) != nil || size == 0 || size > maxSnapshot || int(size) > limit-result.SnapshotBytes {
			return nil, ErrJournal
		}
		raw := make([]byte, size)
		if _, err := io.ReadFull(z, raw); err != nil {
			clear(raw)
			return nil, ErrJournal
		}
		report, err := validate(raw)
		clear(raw)
		if err != nil {
			return nil, ErrJournal
		}
		result.add(report, int(size))
	}
	// Require the checksum, exact record count, and no trailing input.
	var extra [1]byte
	if n, err := z.Read(extra[:]); n != 0 || err != io.EOF || src.Len() != 0 {
		return nil, ErrJournal
	}
	return result, nil
}
