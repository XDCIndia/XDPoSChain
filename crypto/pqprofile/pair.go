// Copyright (c) 2026 XDC Network

package pqprofile

import (
	"fmt"

	"github.com/XinFinOrg/XDPoSChain/crypto/pqsig"
)

// Pair is the signature pair of a profile: ECDSA then one PQ signature.
type Pair int

const (
	PairNone Pair = iota
	PairLeanXMSS
	PairMLDSA65
	PairFalcon512
	PairFalcon1024
)

// ParsePair maps the genesis names of xOneRS (xone-chainspec PqPair).
func ParsePair(s string) (Pair, error) {
	switch s {
	case "ecdsa+leanxmss":
		return PairLeanXMSS, nil
	case "ecdsa+mldsa65":
		return PairMLDSA65, nil
	case "ecdsa+falcon512":
		return PairFalcon512, nil
	case "ecdsa+falcon1024":
		return PairFalcon1024, nil
	}
	return PairNone, fmt.Errorf("unknown profile pair %q", s)
}

func (p Pair) String() string {
	switch p {
	case PairLeanXMSS:
		return "ecdsa+leanxmss"
	case PairMLDSA65:
		return "ecdsa+mldsa65"
	case PairFalcon512:
		return "ecdsa+falcon512"
	case PairFalcon1024:
		return "ecdsa+falcon1024"
	}
	return "none"
}

// Sizes is (public key bytes, signature bytes) of the PQ half.
func (p Pair) Sizes() (int, int) {
	switch p {
	case PairLeanXMSS:
		return LeanXMSSPublicKeySize, LeanXMSSSignatureSize
	case PairMLDSA65:
		return pqsig.MLDSA65PublicKeySize, pqsig.MLDSA65SignatureSize
	case PairFalcon512:
		return 897, 666
	case PairFalcon1024:
		return fndsa1024KeyLen, fndsa1024SigLen
	}
	return 0, 0
}

// Stateful reports whether a signature carries a leaf that must equal the rule.
func (p Pair) Stateful() bool { return p == PairLeanXMSS }

// ItemSize is 65 (ECDSA) plus the PQ signature.
func (p Pair) ItemSize() int {
	_, s := p.Sizes()
	if s == 0 {
		return 0
	}
	return 65 + s
}

// verifyRaw is the signature check alone with ctx as the context string. It
// returns the carried leaf of a stateful pair.
func (p Pair) verifyRaw(pk []byte, m *Msg36, ctx, sig []byte) (leaf uint32, carried bool, ok bool) {
	pkLen, sigLen := p.Sizes()
	if pkLen == 0 || len(pk) != pkLen || len(sig) != sigLen {
		return 0, false, false
	}
	switch p {
	case PairLeanXMSS:
		leaf, ok := VerifyLeanXMSS(pk, m[:], sig)
		return leaf, true, ok
	case PairMLDSA65:
		return 0, false, pqsig.VerifyMLDSA65Context(pk, m[:], ctx, sig)
	case PairFalcon512:
		return 0, false, VerifyFalcon512(pk, m[:], ctx, sig)
	case PairFalcon1024:
		return 0, false, VerifyFalcon1024(pk, m[:], ctx, sig)
	}
	return 0, false, false
}

// Verify checks the trailer first, then the PQ half over the 36 bytes with the
// kind's tag as the context. ok false is a refusal.
func (p Pair) Verify(pk []byte, m *Msg36, kind Kind, sig []byte) (leaf uint32, carried bool, ok bool) {
	if !kind.Valid() || !TrailerOK(m, kind) {
		return 0, false, false
	}
	return p.verifyRaw(pk, m, kind.Tag(), sig)
}
