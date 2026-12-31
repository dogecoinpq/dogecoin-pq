//go:build !p2mrinterop

package p2mr

// No fallback to another signature scheme or unchecked success.
func verifyPQ(clause, [32]byte) error { return ErrProvider }
