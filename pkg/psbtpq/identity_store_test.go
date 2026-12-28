package psbtpq

import (
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestIdentityFile(t *testing.T) {
	dir := t.TempDir()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(os.Chmod(dir, 0700))
	key := make([]byte, 32)
	rand.Read(key)
	reject := func(k []byte) {
		t.Helper()
		if id, _, err := RestoreIdentity(dir, k); err != ErrIdentity || id != nil {
			t.Fatal("invalid restore did not fail closed")
		}
	}
	reject(key)
	if _, err := ProvisionIdentity(dir, key[:31]); err == nil {
		t.Fatal("short key")
	}
	pin, err := ProvisionIdentity(dir, key)
	check(err)
	path := filepath.Join(dir, identityName)
	raw, err := os.ReadFile(path)
	check(err)
	if bytes.Contains(raw, pin.CertificateDER) {
		t.Fatal("plaintext identity")
	}
	other := make([]byte, 32)
	rand.Read(other)
	if _, err := ProvisionIdentity(dir, other); err == nil {
		t.Fatal("replaced identity")
	}
	reject(other)
	reject(key[:31])
	id, again, err := RestoreIdentity(dir, key)
	check(err)
	id.Close()
	if !bytes.Equal(pin.CertificateDER, again.CertificateDER) || !bytes.Equal(pin.MLDSA44, again.MLDSA44) {
		t.Fatal("changed identity")
	}
	aead, err := identityCipher(key)
	check(err)
	plain, err := aead.Open(nil, nil, raw, []byte(identityDomain))
	check(err)
	defer clear(plain)
	if _, _, err := unpackIdentity(plain, time.Now().Add(366*24*time.Hour)); err == nil {
		t.Fatal("expired identity")
	}
	plain[0] ^= 1
	if _, _, err := unpackIdentity(plain, time.Now()); err == nil {
		t.Fatal("mismatched certificate")
	}
	check(os.Chmod(dir, 0755))
	reject(key)
	check(os.Chmod(dir, 0700))
	check(os.Chmod(path, 0644))
	reject(key)
	check(os.Chmod(path, 0600))
	bad := bytes.Clone(raw)
	bad[len(bad)-1] ^= 1
	for _, data := range [][]byte{nil, raw[:len(raw)-1], bad, make([]byte, identityLimit+1)} {
		check(os.WriteFile(path, data, 0600))
		reject(key)
	}
	check(os.WriteFile(path, raw, 0600))
	check(os.Rename(path, path+".copy"))
	check(os.Symlink(filepath.Base(path)+".copy", path))
	reject(key)
}
