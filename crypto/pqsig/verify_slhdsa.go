// Copyright (c) 2026 XDC Network

package pqsig

import "github.com/cloudflare/circl/sign/slhdsa"

func slhID(id uint16) (slhdsa.ID, bool) {
	switch id {
	case AlgSLHDSA128s:
		return slhdsa.SHA2_128s, true
	case AlgSLHDSA128f:
		return slhdsa.SHA2_128f, true
	case AlgSLHDSA192s:
		return slhdsa.SHA2_192s, true
	case AlgSLHDSA192f:
		return slhdsa.SHA2_192f, true
	case AlgSLHDSA256s:
		return slhdsa.SHA2_256s, true
	case AlgSLHDSA256f:
		return slhdsa.SHA2_256f, true
	case AlgSLHDSAShake128s:
		return slhdsa.SHAKE_128s, true
	case AlgSLHDSAShake128f:
		return slhdsa.SHAKE_128f, true
	case AlgSLHDSAShake192s:
		return slhdsa.SHAKE_192s, true
	case AlgSLHDSAShake192f:
		return slhdsa.SHAKE_192f, true
	case AlgSLHDSAShake256s:
		return slhdsa.SHAKE_256s, true
	case AlgSLHDSAShake256f:
		return slhdsa.SHAKE_256f, true
	default:
		return 0, false
	}
}

func verifySLHDSA(id uint16, pk, sig, msg []byte) bool {
	sid, ok := slhID(id)
	if !ok {
		return false
	}
	key := slhdsa.PublicKey{ID: sid}
	if key.UnmarshalBinary(pk) != nil {
		return false
	}
	return slhdsa.Verify(&key, slhdsa.NewMessage(msg), sig, nil)
}

// verifySLHDSASHA2128s stays for the existing vector test.
func verifySLHDSASHA2128s(pk, sig, msg, ctx []byte) bool {
	key := slhdsa.PublicKey{ID: slhdsa.SHA2_128s}
	if key.UnmarshalBinary(pk) != nil {
		return false
	}
	return slhdsa.Verify(&key, slhdsa.NewMessage(msg), sig, ctx)
}
