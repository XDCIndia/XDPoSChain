// Copyright (c) 2026 XDC Network
// Hybrid and pure post-quantum consensus of the WP v0.5/v0.6 networks (chain
// 5150 and QNet 5051): candidate keys from the PQRegistry at 0x...009b and the
// Stage 4 rules. Reference: xOneGo pkg/consensus/pq/registry_reader.go,
// hybrid.go and stages.go (#150).

package engine_v2

import (
	"bytes"
	"fmt"
	"maps"
	"math/big"
	"slices"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/crypto/pqsig"
)

// pqV05Registry is the WP v0.5 PQRegistry. Lab chains 5052-5059 keep the
// role-key registry at 0x...5051.
var pqV05Registry = common.HexToAddress("0x000000000000000000000000000000000000009b")

const (
	pqV05SlotCandidateRecord = 3 // mapping(address => CandidateRecord)
	pqV05MaxStoredKey        = 24 * 1024
)

// pqV05Slot is keccak256(pad32(a) || u256(base)).
func pqV05Slot(a common.Address, base uint64) *big.Int {
	h := crypto.Keccak256(common.LeftPadBytes(a[:], 32), common.BigToHash(new(big.Int).SetUint64(base)).Bytes())
	return new(big.Int).SetBytes(h)
}

func slotPlus(base *big.Int, off int64) common.Hash {
	return common.BigToHash(new(big.Int).Add(base, big.NewInt(off)))
}

type pqV05Key struct {
	scheme     uint16
	activation uint64
	key        []byte
}

// pqV05Entry reads one key entry: header word (scheme in bits 0-15,
// activation epoch in bits 16-79, retired in bit 80), key hash, public key
// bytes. ok is false for a zero scheme, a zero key hash or an unreadable key.
func pqV05Entry(sload func(common.Hash) common.Hash, hdrSlot, hashSlot, pkSlot common.Hash) (k pqV05Key, ok, retired bool) {
	hdr := sload(hdrSlot)
	retired = hdr[21]&1 != 0
	k.scheme = uint16(hdr[30])<<8 | uint16(hdr[31])
	k.activation = new(big.Int).SetBytes(hdr[22:30]).Uint64()
	if k.scheme == 0 || sload(hashSlot) == (common.Hash{}) {
		return k, false, retired
	}
	k.key = pqV05Bytes(sload, pkSlot)
	return k, len(k.key) > 0, retired
}

// pqV05Bytes is the Solidity bytes value at slot; nil when invalid or longer
// than 24 KiB.
func pqV05Bytes(sload func(common.Hash) common.Hash, slot common.Hash) []byte {
	head := sload(slot)
	if head[31]&1 == 0 {
		n := int(head[31] >> 1)
		if n > 31 {
			return nil
		}
		return append([]byte{}, head[:n]...)
	}
	l := new(big.Int).Rsh(head.Big(), 1)
	if !l.IsUint64() || l.Uint64() > pqV05MaxStoredKey {
		return nil
	}
	n := int(l.Uint64())
	data := new(big.Int).SetBytes(crypto.Keccak256(slot[:]))
	out := make([]byte, 0, (n+31)/32*32)
	for i := 0; i*32 < n; i++ {
		w := sload(slotPlus(data, int64(i)))
		out = append(out, w[:]...)
	}
	return out[:n]
}

// pqV05CandidateKey is the key of candidate in registry epoch `epoch`, the
// same for the seal, vote and timeout roles. A retired candidate is revoked.
// No record, or a key that activates after epoch, is unregistered. A key of
// another scheme than alg, or of the wrong length, is active and empty: none
// of its signatures counts and it never falls back to classical.
func pqV05CandidateKey(sload func(common.Hash) common.Hash, candidate common.Address, epoch uint64, alg uint16) (pqKeyState, []byte) {
	base := pqV05Slot(candidate, pqV05SlotCandidateRecord)
	b := common.BigToHash(base)
	active, hasActive, retired := pqV05Entry(sload, b, slotPlus(base, 1), slotPlus(base, 4))
	pending, hasPending, _ := pqV05Entry(sload, slotPlus(base, 2), slotPlus(base, 3), slotPlus(base, 5))
	var k pqV05Key
	switch {
	case retired:
		return pqKeyRevoked, nil
	case hasPending && pending.activation <= epoch:
		k = pending
	case hasActive && active.activation <= epoch:
		k = active
	default:
		return pqKeyUnregistered, nil
	}
	row, ok := pqsig.Lookup(alg)
	if k.scheme != alg || !ok || len(k.key) != row.PublicKeySize {
		return pqKeyActive, []byte{}
	}
	return pqKeyActive, k.key
}

// readPQV05Keys reads the candidate keys of registry epoch index.
func readPQV05Keys(sload func(common.Hash) common.Hash, candidates []common.Address, index uint64, alg uint16) []pqSealKeyEntry {
	var out []pqSealKeyEntry
	for _, c := range candidates {
		switch st, key := pqV05CandidateKey(sload, c, index, alg); st {
		case pqKeyActive:
			out = append(out, pqSealKeyEntry{Addr: c, Key: key})
		case pqKeyRevoked:
			out = append(out, pqSealKeyEntry{Addr: c})
		}
	}
	return out
}

// roleKeyEntries reads the keys of role in registry epoch index from the gap
// block state: the PQRegistry candidate keys on a WP v0.5 chain, the role-key
// registry elsewhere.
func (x *XDPoS_v2) roleKeyEntries(getState func(common.Address, common.Hash) common.Hash, candidates []common.Address, role, index uint64) []pqSealKeyEntry {
	if x.chainConfig.IsPQV05Chain() {
		sload := func(slot common.Hash) common.Hash { return getState(pqV05Registry, slot) }
		return readPQV05Keys(sload, candidates, index, x.hybridSpec().alg)
	}
	sload := func(slot common.Hash) common.Hash { return getState(pqRoleRegistry, slot) }
	return readPQRoleKeysFrom(sload, candidates, role, index, x.hybridSpec().alg)
}

// pqPureGap reports whether the certificates of the epoch fixed at gap are in
// Stage 4, decided by the epoch's switch block gap + Gap.
func (x *XDPoS_v2) pqPureGap(gap uint64) bool {
	s4 := x.chainConfig.PQV05Stage4Block
	return s4 != nil && s4.Cmp(new(big.Int).SetUint64(gap+x.config.Gap)) <= 0
}

// pqPureSeal reports whether the seal of block number is in Stage 4.
func (x *XDPoS_v2) pqPureSeal(number *big.Int) bool {
	return x.chainConfig.PQV05Stage(number) == 4
}

// pqSigner checks one signature in a hybrid epoch. In Stage 4 (pure) a vote
// or timeout counts by its PQ half alone (pqPureSigner); a seal keeps the one
// hybrid encoding, as its bytes are part of the block hash, and no classical
// 65 B signature counts.
func pqSigner(kind string, sig []byte, digest common.Hash, msg []byte, keys map[common.Address][]byte, alg uint16, total int, pure bool) (common.Address, error) {
	if pure && kind != "seal" {
		return pqPureSigner(kind, sig, msg, keys, alg, total)
	}
	if pure && len(sig) == 65 {
		return common.Address{}, fmt.Errorf("classical 65 B %s in Stage 4", kind)
	}
	return hybridSignerAlg(kind, sig, digest, msg, keys, alg, total)
}

// pqPureSigner is the unique keyed address whose key verifies the PQ half of
// sig: the signature alone, or after the first 65 bytes of a hybrid-length
// signature.
func pqPureSigner(kind string, sig, msg []byte, keys map[common.Address][]byte, alg uint16, total int) (common.Address, error) {
	pq := sig
	switch len(sig) {
	case total:
		pq = sig[65:]
	case total - 65:
	default:
		return common.Address{}, fmt.Errorf("invalid Stage 4 %s signature length %d, want %d or %d", kind, len(sig), total-65, total)
	}
	var (
		found common.Address
		ok    bool
	)
	for _, who := range slices.SortedFunc(maps.Keys(keys), func(a, b common.Address) int { return bytes.Compare(a[:], b[:]) }) {
		key := keys[who]
		if len(key) == 0 || pqsig.Verify(alg, key, msg, pq) != pqsig.StatusOK {
			continue
		}
		if ok {
			return who, fmt.Errorf("Stage 4 %s: two keys verify one signature", kind)
		}
		found, ok = who, true
	}
	if !ok {
		return found, fmt.Errorf("Stage 4 %s: no key verifies the signature", kind)
	}
	return found, nil
}

// pqPureShape is the Stage 4 QC check without keys: the byte cap, then the
// distinct signatures of a Stage 4 length.
func pqPureShape(sigs []types.Signature, total, byteCap int) ([]types.Signature, error) {
	n := 0
	for _, s := range sigs {
		n += len(s)
	}
	if byteCap > 0 && n > byteCap {
		return nil, fmt.Errorf("vote certificate has %d signature bytes, want at most %d", n, byteCap)
	}
	var out []types.Signature
	seen := make(map[string]struct{}, len(sigs))
	for _, s := range sigs {
		if len(s) != total && len(s) != total-65 {
			return nil, fmt.Errorf("invalid Stage 4 vote signature length %d, want %d or %d", len(s), total-65, total)
		}
		if _, dup := seen[string(s)]; !dup {
			seen[string(s)] = struct{}{}
			out = append(out, s)
		}
	}
	return out, nil
}
