package core

import (
	"bytes"
	"math/big"
	"slices"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
)

// PQLeaf is one key leaf of the PQKeysRoot tree: a candidate, its scheme and
// the effective public key at an epoch.
type PQLeaf struct {
	Candidate common.Address
	Scheme    uint16
	PKHash    common.Hash
	PK        []byte // the effective public key, whose keccak256 is PKHash
}

// PQEpochKeys reads from st (the state of the last block of an epoch) the key
// leaves effective at epoch, sorted by candidate, the root committed in the
// registry slot 7 for epoch, and the root of the leaves. The two are equal on
// a sound state. ok is false when the leaf set is refused by the 128-leaf tree.
func PQEpochKeys(st vm.StateDB, epoch uint64) (leaves []PQLeaf, keysRoot, computed common.Hash, ok bool) {
	var ls []pqKeyLeaf
	pks := map[common.Address][]byte{}
	for _, a := range pqV05Candidates(st) {
		k, has := pqV05EffectiveKey(st, a, epoch)
		if !has {
			continue
		}
		ls = append(ls, pqKeyLeaf{a, k.schemeID, k.pkHash})
		// the effective key is the active or the pending entry: the one that hashes to pkHash
		base := pqWord(common.BytesToHash(a[:]), pqV05SlotCandidateRecord)
		for _, off := range []uint64{4, 5} {
			if pk := pqV05BytesValue(st, pqPlus(base, off)); len(pk) > 0 && crypto.Keccak256Hash(pk) == k.pkHash {
				pks[a] = pk
				break
			}
		}
	}
	computed = pqKeysRoot(ls)
	keysRoot = st.GetState(PQV05RegistryAddress, pqWord(pqU64Word(epoch), pqV05SlotKeysRoot))
	if computed == (common.Hash{}) {
		return nil, keysRoot, computed, false
	}
	for _, l := range ls {
		leaves = append(leaves, PQLeaf{l.candidate, l.schemeID, l.pkHash, pks[l.candidate]})
	}
	slices.SortFunc(leaves, func(a, b PQLeaf) int { return bytes.Compare(a.Candidate[:], b.Candidate[:]) })
	return leaves, keysRoot, computed, true
}

// pqV05BytesValue reads the Solidity bytes value at slot of the registry; nil
// for an invalid encoding or one over pqV05MaxStoredKey.
func pqV05BytesValue(st vm.StateDB, slot common.Hash) []byte {
	head := st.GetState(PQV05RegistryAddress, slot)
	if head[31]&1 == 0 {
		n := int(head[31] >> 1)
		if n > 31 {
			return nil
		}
		return append([]byte(nil), head[:n]...)
	}
	l := new(big.Int).Rsh(head.Big(), 1)
	if !l.IsUint64() || l.Uint64() > pqV05MaxStoredKey {
		return nil
	}
	n := int(l.Uint64())
	data := crypto.Keccak256Hash(slot[:])
	buf := make([]byte, 0, n+31)
	for i := 0; i*32 < n; i++ {
		w := st.GetState(PQV05RegistryAddress, pqPlus(data, uint64(i)))
		buf = append(buf, w[:]...)
	}
	return buf[:n]
}
