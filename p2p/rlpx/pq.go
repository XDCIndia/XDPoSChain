// Copyright 2026 XDC Network
// BEP-708 RLPx v5: hybrid X25519MLKEM768 share in the EIP-8 tail of auth and
// ack, and the HKDF-SHA256 key schedule. Byte format: docs/xdc/pq-5051-format.md
// section 9. The ECIES envelope, the frame layer and the MAC construction stay v4.

package rlpx

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/rlp"
)

// PQMode selects how the RLPx handshake uses BEP-708 v5.
type PQMode uint8

const (
	PQOff    PQMode = iota // v4 only (default)
	PQCompat               // offer v5 if the peer's ENR has pqkex >= 1, answer v5 when offered
	PQOn                   // always offer v5, accept a v4 answer and answer v4 to a v4 auth
	PQStrict               // v5 or nothing
)

var pqModeNames = [...]string{"off", "compat", "on", "strict"}

func (m PQMode) String() string {
	if int(m) < len(pqModeNames) {
		return pqModeNames[m]
	}
	return fmt.Sprintf("PQMode(%d)", m)
}

// ParsePQMode parses off, compat, on or strict.
func ParsePQMode(s string) (PQMode, error) {
	for i, n := range pqModeNames {
		if s == n {
			return PQMode(i), nil
		}
	}
	return PQOff, fmt.Errorf("invalid rlpx pq mode %q, want off, compat, on or strict", s)
}

func (m PQMode) MarshalText() ([]byte, error) { return []byte(m.String()), nil }

func (m *PQMode) UnmarshalText(b []byte) (err error) {
	*m, err = ParsePQMode(string(b))
	return err
}

// pqRefusedChains are the public networks where v5 stays off.
var pqRefusedChains = map[uint64]bool{50: true, 51: true, 1: true, 11155111: true, 17000: true, 560048: true}

// CheckChain refuses a mode other than off on a public network.
func (m PQMode) CheckChain(chainID uint64) error {
	if m != PQOff && pqRefusedChains[chainID] {
		return fmt.Errorf("rlpx pq mode %q is not allowed on chain %d, a public network: want off", m, chainID)
	}
	return nil
}

// offersV5 says whether the first auth to a peer is v5.
func (m PQMode) offersV5(peerPQKex bool) bool {
	return m == PQOn || m == PQStrict || (m == PQCompat && peerPQKex)
}

const (
	pqGroup        = 0x11EC // X25519MLKEM768, the IANA TLS NamedGroup
	pqVersion      = 5
	pqInitShareLen = mlkem.EncapsulationKeySize768 + 32 // ek || x25519 pub
	pqRespShareLen = mlkem.CiphertextSize768 + 32       // ct || x25519 pub
	pqInfoLabel    = "rlpx-v5 keys"
)

// ErrPQRequired is returned when --rlpx.pq is strict and the handshake would end as v4.
var ErrPQRequired = errors.New("rlpx: strict pq mode needs a v5 handshake, the peer used v4")

// ErrPQInvalid wraps every error of a v5 tail that does not pass.
var ErrPQInvalid = errors.New("rlpx: invalid v5 extension")

func pqInvalid(err *error) {
	if *err != nil && *err != ErrPQRequired {
		*err = fmt.Errorf("%w: %w", ErrPQInvalid, *err)
	}
}

// pqTail returns the (group, share) offer in the EIP-8 tail of a v5 auth or ack.
func pqTail(rest []rlp.RawValue) (group uint64, share []byte, ok bool, err error) {
	if len(rest) == 0 {
		return 0, nil, false, nil
	}
	if err := rlp.DecodeBytes(rest[0], &group); err != nil {
		return 0, nil, false, fmt.Errorf("rlpx: v5 kem-group does not decode: %v", err)
	}
	if len(rest) == 1 {
		return 0, nil, false, nil
	}
	if err := rlp.DecodeBytes(rest[1], &share); err != nil {
		return 0, nil, false, fmt.Errorf("rlpx: v5 kem share does not decode: %v", err)
	}
	return group, share, group <= 0xffff, nil
}

func pqRest(share []byte) []rlp.RawValue {
	g, _ := rlp.EncodeToBytes(uint64(pqGroup))
	s, _ := rlp.EncodeToBytes(share)
	return []rlp.RawValue{g, s}
}

// pqOffer adds a fresh X25519MLKEM768 share to the initiator's auth.
func (h *encHandshake) pqOffer(msg *authMsgV4) error {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return err
	}
	xk, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	h.pqDK, h.pqX = dk, xk
	msg.Version = pqVersion
	msg.Rest = pqRest(append(dk.EncapsulationKey().Bytes(), xk.PublicKey().Bytes()...))
	return nil
}

// pqHandleAuth is the recipient's answer to a verified auth: v5 sets h.pqResp and
// the shared secrets, v4 is accepted (unless strict), error on invalid v5 tail.
func (h *encHandshake) pqHandleAuth(msg *authMsgV4) (err error) {
	defer pqInvalid(&err)
	group, share, ok, err := pqTail(msg.Rest)
	if err != nil {
		return err
	}
	if !ok || msg.Version < pqVersion || group != pqGroup {
		if h.pqMode == PQStrict {
			return ErrPQRequired
		}
		return nil
	}
	if len(share) != pqInitShareLen {
		return fmt.Errorf("rlpx: v5 kem-init-share is %d bytes, want %d", len(share), pqInitShareLen)
	}
	ek, err := mlkem.NewEncapsulationKey768(share[:mlkem.EncapsulationKeySize768])
	if err != nil {
		return fmt.Errorf("rlpx: v5 encapsulation key rejected: %v", err)
	}
	zpq, ct := ek.Encapsulate()
	xk, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	zx, err := pqX25519(xk, share[mlkem.EncapsulationKeySize768:])
	if err != nil {
		return err
	}
	h.pqResp = append(ct, xk.PublicKey().Bytes()...)
	h.pqZ, h.pqZX = zpq, zx
	return nil
}

// pqHandleAck is the initiator's view of the ack.
func (h *encHandshake) pqHandleAck(msg *authRespV4) (err error) {
	defer pqInvalid(&err)
	group, share, ok, err := pqTail(msg.Rest)
	if err != nil {
		return err
	}
	if h.pqDK == nil || !ok || msg.Version < pqVersion {
		if h.pqMode == PQStrict {
			return ErrPQRequired
		}
		return nil
	}
	if group != pqGroup {
		return fmt.Errorf("rlpx: v5 ack kem-group is %#x, want %#x", group, pqGroup)
	}
	if len(share) != pqRespShareLen {
		return fmt.Errorf("rlpx: v5 kem-resp-share is %d bytes, want %d", len(share), pqRespShareLen)
	}
	zpq, err := h.pqDK.Decapsulate(share[:mlkem.CiphertextSize768])
	if err != nil {
		return err
	}
	zx, err := pqX25519(h.pqX, share[mlkem.CiphertextSize768:])
	if err != nil {
		return err
	}
	h.pqZ, h.pqZX = zpq, zx
	return nil
}

// pqX25519 performs an X25519 ECDH and fails on an all-zero output.
func pqX25519(k *ecdh.PrivateKey, pub []byte) ([]byte, error) {
	p, err := ecdh.X25519().NewPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("rlpx: v5 x25519 public key: %v", err)
	}
	z, err := k.ECDH(p)
	if err != nil {
		return nil, fmt.Errorf("rlpx: v5 x25519: %v", err)
	}
	return z, nil
}

// pqKeys is the v5 key schedule (pq-5051-format.md section 9.3):
//
//	okm = HKDF-SHA256(salt=keccak256(nonce_i||nonce_r), ikm=Z_pq||Z_x||Z_c,
//	                  info="rlpx-v5 keys"||keccak256(auth-wire||ack-wire), 96)
//
// Returns aes = okm[32:64], mac = okm[64:96].
func pqKeys(zpq, zx, zc, initNonce, respNonce, auth, ack []byte) (aes, mac []byte, err error) {
	ikm := make([]byte, 0, len(zpq)+len(zx)+len(zc))
	ikm = append(append(append(ikm, zpq...), zx...), zc...)
	defer clear(ikm)
	prk, err := hkdf.Extract(sha256.New, ikm, crypto.Keccak256(initNonce, respNonce))
	if err != nil {
		return nil, nil, err
	}
	defer clear(prk)
	okm, err := hkdf.Expand(sha256.New, prk, pqInfoLabel+string(crypto.Keccak256(auth, ack)), 96)
	if err != nil {
		return nil, nil, err
	}
	return okm[32:64], okm[64:], nil
}
