//go:build !darwin && !linux && !freebsd && !netbsd && !openbsd && !dragonfly

package migration

// Without a supported cross-process lock, leave read-only recovery available.
func lockNativeStores(JournalRequest) (func(), error) { return nil, ErrJournal }
