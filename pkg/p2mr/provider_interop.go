//go:build p2mrinterop

package p2mr

import (
	"dogego/pqcrypto/falconpadded"
	"dogego/pqcrypto/shrincs"
)

// The isolated build imports only the signature providers from the pin.
func verifyPQ(c clause, digest [32]byte) error {
	switch c.suite {
	case shrincsID:
		if shrincs.Verify(c.key, c.sig, digest) {
			return nil
		}
	case falconID:
		if falconpadded.Verify(c.key, digest[:], c.sig) {
			return nil
		}
	}
	return ErrSignature
}
