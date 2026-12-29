package migration

import (
	"bytes"
	"compress/zlib"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestNativeArchive(t *testing.T) {
	inv := nativeFixture(t, 16)
	plan, err := PlanDIP360Regtest(inv)
	if err != nil {
		t.Fatal(err)
	}
	c, err := StartDIP360Regtest(inv, plan.PlanID)
	if err != nil {
		t.Fatal(err)
	}
	r := JournalRequest{Directory: journalDir(t), Anchor: journalDir(t), Head: "empty", PlanID: plan.PlanID}
	key := make([]byte, 32)
	rand.Read(key)
	defer clear(key)
	st, err := appendNative(c, r, key, "")
	if err != nil {
		t.Fatal(err)
	}
	r.Head = "anchored"
	old := st.Head
	*c.Observations[0].Inputs[0].Available = false
	st, err = appendNative(c, r, key, old)
	if err != nil {
		t.Fatal(err)
	}
	dir := journalDir(t)
	unlock, err := claimNative(r)
	if err != nil {
		t.Fatal(err)
	}
	_, busy := ArchiveDIP360Regtest(r, key, dir)
	unlock()
	if busy != ErrNativeBusy {
		t.Fatal("archive ignored writer")
	}
	for _, path := range []string{r.Directory, r.Anchor, filepath.Dir(r.Directory)} {
		if _, err := ArchiveDIP360Regtest(r, key, path); err == nil {
			t.Fatal("overlapping stores")
		}
	}
	missing := r
	missing.Anchor = ""
	if _, err := ArchiveDIP360Regtest(missing, key, dir); err != ErrAnchor {
		t.Fatal("expected missing anchor error")
	}
	missing.Anchor = journalDir(t)
	if _, err := ArchiveDIP360Regtest(missing, key, dir); err != ErrAnchor {
		t.Fatal("missing anchor")
	}
	if _, err := ArchiveDIP360Regtest(r, make([]byte, 32), dir); err == nil {
		t.Fatal("wrong key")
	}
	if names, err := os.ReadDir(dir); err != nil || len(names) != 0 {
		t.Fatal("partial archive")
	}
	a, err := ArchiveDIP360Regtest(r, key, dir)
	if err != nil || !sameID(a.Head, st.Head) || len(a.Entries) != 2 || a.Entries[0].NeedsReview || !a.Entries[1].NeedsReview || a.ArchiveBytes >= a.SnapshotBytes {
		t.Fatal("archive", err)
	}
	if _, err := ArchiveDIP360Regtest(r, key, dir); err == nil {
		t.Fatal("overwritten archive")
	}
	reopened, err := InspectDIP360Archive(dir, strings.ToUpper(r.PlanID), strings.ToUpper(st.Head), key)
	if err != nil || reopened.Head != strings.ToLower(reopened.Head) || !sameID(reopened.Head, a.Head) || !slices.Equal(a.Entries, reopened.Entries) || a.ArchiveBytes != reopened.ArchiveBytes || a.SnapshotBytes != reopened.SnapshotBytes {
		t.Fatal("replay", err)
	}
	for _, bad := range []struct {
		plan, head string
		key        []byte
	}{
		{r.PlanID, old, key}, {r.PlanID, st.Head, key[:31]}, {r.PlanID, st.Head, make([]byte, 32)}, {strings.Repeat("ab", 32), st.Head, key}, {r.PlanID, "anchored", key},
	} {
		if got, err := InspectDIP360Archive(dir, bad.plan, bad.head, bad.key); got != nil || err != ErrJournal {
			t.Fatal("invalid archive binding")
		}
	}
	file := filepath.Join(dir, nativeArchiveName)
	for path, mode := range map[string]os.FileMode{dir: 0700, file: 0600} {
		if err := os.Chmod(path, mode|0040); err != nil {
			t.Fatal(err)
		}
		got, err := InspectDIP360Archive(dir, r.PlanID, st.Head, key)
		if reset := os.Chmod(path, mode); reset != nil {
			t.Fatal(reset)
		}
		if got != nil || err != ErrJournal {
			t.Fatal("insecure archive permissions")
		}
	}
	sealed, err := os.ReadFile(file)
	if err != nil || len(sealed) != a.ArchiveBytes || bytes.Contains(sealed, []byte(inv.Unspent[0].Address)) {
		t.Fatal("unexpected publication")
	}
	broken := journalDir(t)
	sealed[len(sealed)-1] ^= 1
	if err := os.WriteFile(filepath.Join(broken, nativeArchiveName), sealed, 0600); err != nil {
		t.Fatal(err)
	}
	link := journalDir(t)
	if err := os.Symlink(file, filepath.Join(link, nativeArchiveName)); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{broken, link} {
		if got, err := InspectDIP360Archive(path, r.PlanID, st.Head, key); got != nil || err != ErrJournal {
			t.Fatal("damaged or linked archive")
		}
	}
	_, unchanged, err := ResumeDIP360Regtest(r, key)
	if err != nil || unchanged.Count != 2 || !sameID(st.Head, unchanged.Head) {
		t.Fatal("live journal changed")
	}
}

func TestNativeArchiveFraming(t *testing.T) {
	inv := nativeFixture(t, 2)
	plan, err := PlanDIP360Regtest(inv)
	if err != nil {
		t.Fatal(err)
	}
	c, err := StartDIP360Regtest(inv, plan.PlanID)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	// Feed the bounded decoder directly to cover errors behind authentication.
	encode := func(n, size uint32, suffix []byte) []byte {
		var b bytes.Buffer
		b.Write(binary.BigEndian.AppendUint32(nil, n))
		w := zlib.NewWriter(&b)
		if err := binary.Write(w, binary.BigEndian, size); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(raw); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(suffix); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	size := uint32(len(raw))
	data := encode(1, size, nil)
	if _, err := replayArchive(data, plan.PlanID, maxJournalSize); err != nil {
		t.Fatal(err)
	}
	// Use a smaller budget to exercise the cumulative cap without a huge fixture.
	*c.Observations[0].Inputs[0].Available = false
	second, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	pair := encode(2, size, append(binary.BigEndian.AppendUint32(nil, uint32(len(second))), second...))
	total := len(raw) + len(second)
	if a, err := replayArchive(pair, plan.PlanID, total); err != nil || len(a.Entries) != 2 {
		t.Fatal("exact budget", err)
	}
	if a, err := replayArchive(pair, plan.PlanID, total-1); err != ErrJournal || a != nil {
		t.Fatal("exceeded cumulative budget")
	}
	for _, bad := range [][]byte{nil, encode(0, size, nil), encode(maxRecords+1, size, nil), encode(1, maxSnapshot+1, nil), encode(1, 0, nil), encode(2, size, nil), encode(1, size-1, nil), encode(1, size+1, nil), encode(1, size, []byte{1}), data[:len(data)-1], append(bytes.Clone(data), data[4:]...)} {
		if a, err := replayArchive(bad, plan.PlanID, maxJournalSize); a != nil || err != ErrJournal {
			t.Fatal("bad framing accepted")
		}
	}
}
