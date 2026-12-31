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
		dir, err := lockUpgradeRoot(root)
		root.Close()
		if err != nil {
			release()
			if err == ErrNativeBusy {
				return nil, err
			}
			return nil, failure
		}
		dirs = append(dirs, dir)
	}
	return release, nil
}

func lockUpgradeRoot(root *os.Root) (*os.File, error) {
	dir, err := root.Open(".")
	if err != nil {
		return nil, ErrJournal
	}
	if err = syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		dir.Close()
		if err == syscall.EWOULDBLOCK {
			return nil, ErrNativeBusy
		}
		return nil, ErrJournal
	}
	return dir, nil
}
