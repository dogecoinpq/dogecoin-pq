//go:build darwin || linux || freebsd || netbsd || openbsd || dragonfly

package migration

import (
	"os"
	"syscall"
)

// Lock the actual directories. A replaceable lock file could split ownership
// during cleanup. Closing the last descriptor releases the advisory lock,
// including on abrupt process exit. These dedicated paths must remain stable.
func lockNativeStores(r JournalRequest) (func(), error) {
	if r.Directory == "" || r.Anchor == "" || !separateDirs(r.Directory, r.Anchor) {
		return nil, ErrAnchor
	}
	var dirs []*os.File
	release := func() {
		for _, dir := range dirs {
			dir.Close()
		}
	}
	for i, path := range []string{r.Directory, r.Anchor} {
		failure := ErrJournal
		if i == 1 {
			failure = ErrAnchor
		}
		root, err := privateRoot(path)
		if err != nil {
			release()
			return nil, failure
		}
		dir, err := root.Open(".")
		root.Close()
		if err != nil {
			release()
			return nil, failure
		}
		dirs = append(dirs, dir)
		if err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			release()
			if err == syscall.EWOULDBLOCK {
				return nil, ErrNativeBusy
			}
			return nil, failure
		}
	}
	return release, nil
}
