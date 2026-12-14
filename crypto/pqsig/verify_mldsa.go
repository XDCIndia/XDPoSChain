// Copyright (c) 2026 XDC Network

package pqsig

import (
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

func verifyMLDSA(id uint16, pk, sig, msg []byte) bool {
	switch id {
	case AlgMLDSA44:
		var key mldsa44.PublicKey
		if key.UnmarshalBinary(pk) != nil {
			return false
		}
		return mldsa44.Verify(&key, msg, nil, sig)
	case AlgMLDSA65:
		return verifyMLDSA65(pk, sig, msg, nil)
	case AlgMLDSA87:
		var key mldsa87.PublicKey
		if key.UnmarshalBinary(pk) != nil {
			return false
		}
		return mldsa87.Verify(&key, msg, nil, sig)
	default:
		return false
	}
}

// SignMLDSA signs msg with a 32-byte seed in pure mode and an empty context.
// The signature has the table length for id.
func SignMLDSA(id uint16, seed []byte, msg []byte) ([]byte, bool) {
	if len(seed) != MLDSA65SeedSize {
		return nil, false
	}
	var seed32 [32]byte
	copy(seed32[:], seed)
	switch id {
	case AlgMLDSA44:
		_, sk := mldsa44.NewKeyFromSeed(&seed32)
		buf := make([]byte, mldsa44.SignatureSize)
		if mldsa44.SignTo(sk, msg, nil, false, buf) != nil {
			return nil, false
		}
		return buf, true
	case AlgMLDSA65:
		return MLDSA65Sign(seed32, msg)
	case AlgMLDSA87:
		_, sk := mldsa87.NewKeyFromSeed(&seed32)
		buf := make([]byte, mldsa87.SignatureSize)
		if mldsa87.SignTo(sk, msg, nil, false, buf) != nil {
			return nil, false
		}
		return buf, true
	default:
		return nil, false
	}
}

// PublicKeyMLDSA returns the encoded public key for a 32-byte seed.
func PublicKeyMLDSA(id uint16, seed []byte) []byte {
	if len(seed) != MLDSA65SeedSize {
		return nil
	}
	var seed32 [32]byte
	copy(seed32[:], seed)
	switch id {
	case AlgMLDSA44:
		pk, _ := mldsa44.NewKeyFromSeed(&seed32)
		b, err := pk.MarshalBinary()
		if err != nil {
			return nil
		}
		return b
	case AlgMLDSA65:
		return MLDSA65KeyFromSeed(seed32)
	case AlgMLDSA87:
		pk, _ := mldsa87.NewKeyFromSeed(&seed32)
		b, err := pk.MarshalBinary()
		if err != nil {
			return nil
		}
		return b
	default:
		return nil
	}
}
