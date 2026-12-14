// Copyright (c) 2026 XDC Network

package pqsig

import "github.com/lattice-safe/falcon-go/native"

// verifyFalcon checks the round-3 padded header (0x20|logn) and then verifies
// the same bytes with the library header (0x30|logn). A wrong header is
// malformed. A library rejection is invalid.
func verifyFalcon(logn int, pk, sig, msg []byte) Status {
	if logn != 9 && logn != 10 {
		return StatusInvalid
	}
	wantKey := byte(logn) // 0x00|logn
	wantSig := byte(0x20 | logn)
	if len(pk) == 0 || len(sig) == 0 || pk[0] != wantKey || sig[0] != wantSig {
		return StatusMalformed
	}
	wired := make([]byte, len(sig))
	copy(wired, sig)
	wired[0] = byte(0x30 | logn)
	if native.FalconVerify(wired, native.SigPadded, pk, msg, nil) != 0 {
		return StatusInvalid
	}
	return StatusOK
}
