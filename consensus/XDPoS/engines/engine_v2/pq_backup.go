// Copyright (c) 2026 XDC Network
// xOne PQ devnet 5058: SLH-DSA-SHA2-128s backup votes and timeouts (the
// "second family" kill switch). Reference: xOneSH/xOneRS
// crates/xone-consensus/src/v2/hybrid.rs (Family, backup_counts,
// registry_keys) and crates/xone-primitives/src/pq_registry.rs (backup record).
//
// From the epoch whose switch block is at or after pqBackupSwitchBlock, the
// vote and timeout key map holds each candidate's backup commitment
// C = keccak256(u16be(4) || pk) instead of its ML-DSA key. A vote or timeout
// then counts only as r || s || v (65 B), the revealed 32-byte backup key and
// an SLH-DSA-SHA2-128s signature (7,856 B) over M' with PQ id 4: 7,953 B. The
// key must open the commitment. ML-DSA and classical votes count for nothing
// in such an epoch, and a candidate without a backup has no counted vote.
// Seals stay on the chain's pair.
//
// Registry slot of the backup (role-key registry 0x...5051): record k = 2 of
// (validator, role vote = 1), base slot
// keccak256(keccak256(pad32(validator) || u256(1)) || u256(2)). The base word
// is a record header (alg_id << 128 | valid_from_epoch << 64 | valid_to_epoch)
// with alg_id 4; the next slot (base + 1) holds C. The timeout role shares the
// vote role's backup.

package engine_v2

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/big"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/crypto/pqsig"
)

const (
	// pqBackupAlg is the only id a backup may name: SLH-DSA-SHA2-128s.
	pqBackupAlg = pqsig.AlgSLHDSA128s
	// pqBackupRecord is the record index of the backup on the vote role,
	// next to the two key records.
	pqBackupRecord = 2
	// pqBackupItem is one backup-family signature: 65 + 32 + 7,856 B.
	pqBackupItem = 65 + pqsig.SLHDSASHA2128sPublicKeySize + pqsig.SLHDSASHA2128sSignatureSize
	// pqBackupCertCap is 108 backup signatures: 858,924 B.
	pqBackupCertCap = 108 * pqBackupItem
	// pqBackupEntry is a key-map value in a backup-family epoch: u16be(4) || C.
	pqBackupEntry = 2 + 32
)

// pqBackupIndex reports whether registry epoch index is in the backup family:
// its window starts (index * epoch) at or after pqBackupSwitchBlock.
func (x *XDPoS_v2) pqBackupIndex(index uint64) bool {
	if x == nil || x.chainConfig == nil || x.chainConfig.PQBackupSwitchBlock == nil || x.config == nil || x.config.Epoch == 0 {
		return false
	}
	start := new(big.Int).Mul(new(big.Int).SetUint64(index), new(big.Int).SetUint64(x.config.Epoch))
	return start.Cmp(x.chainConfig.PQBackupSwitchBlock) >= 0
}

// pqBackupGap reports whether the epoch whose gap block is gap is a hybrid
// epoch of the backup family.
func (x *XDPoS_v2) pqBackupGap(gap uint64) bool {
	index, hybrid := x.pqGapEpoch(gap)
	return hybrid && x.pqBackupIndex(index)
}

// pqRoleSpec is the vote or timeout signature family of one epoch.
type pqRoleSpec struct {
	alg     uint16 // PQ id inside M'
	total   int    // bytes of one signature
	certCap int    // signature bytes of one certificate
	backup  bool
}

// roleSpec is the family of the vote and timeout signatures of the epoch of
// gap: the backup family from pqBackupSwitchBlock, the chain's pair before.
func (x *XDPoS_v2) roleSpec(gap uint64) pqRoleSpec {
	if x.pqBackupGap(gap) {
		return pqRoleSpec{alg: pqBackupAlg, total: pqBackupItem, certCap: pqBackupCertCap, backup: true}
	}
	spec := x.hybridSpec()
	return pqRoleSpec{alg: spec.alg, total: spec.total, certCap: 108 * spec.total}
}

// pqBackupCommitment is C = keccak256(u16be(4) || pk).
func pqBackupCommitment(pk []byte) common.Hash {
	var id [2]byte
	binary.BigEndian.PutUint16(id[:], pqBackupAlg)
	return crypto.Keccak256Hash(id[:], pk)
}

// pqReadBackup reads the backup commitment of validator valid in registry
// epoch index. False when there is none, when it is out of its window, or
// when it names another id than 4.
func pqReadBackup(sload func(common.Hash) common.Hash, validator common.Address, index uint64) (common.Hash, bool) {
	base := pqRecordSlot(validator, pqRoleVote, pqBackupRecord)
	head := sload(base)
	if head == (common.Hash{}) {
		return common.Hash{}, false
	}
	alg := binary.BigEndian.Uint16(head[14:16])
	hi := new(big.Int).SetBytes(head[:16])
	from := binary.BigEndian.Uint64(head[16:24])
	to := binary.BigEndian.Uint64(head[24:32])
	// the id field is bits 128..143; any higher bit set is another id
	if alg != pqBackupAlg || hi.Rsh(hi, 16).Sign() != 0 || from > index || (to != 0 && index >= to) {
		return common.Hash{}, false
	}
	next := new(big.Int).Add(new(big.Int).SetBytes(base[:]), big.NewInt(1))
	return sload(common.BigToHash(next)), true
}

// readPQBackupKeys is the vote and timeout key map of a backup-family epoch:
// every candidate, with u16be(4) || C for one with a backup and an empty key
// (nothing counts) for one without.
func readPQBackupKeys(statedb *state.StateDB, candidates []common.Address, index uint64) []pqSealKeyEntry {
	sload := func(slot common.Hash) common.Hash { return statedb.GetState(pqRoleRegistry, slot) }
	return pqBackupEntries(sload, candidates, index)
}

func pqBackupEntries(sload func(common.Hash) common.Hash, candidates []common.Address, index uint64) []pqSealKeyEntry {
	out := make([]pqSealKeyEntry, 0, len(candidates))
	for _, c := range candidates {
		e := pqSealKeyEntry{Addr: c}
		if com, ok := pqReadBackup(sload, c, index); ok {
			e.Key = make([]byte, 0, pqBackupEntry)
			e.Key = binary.BigEndian.AppendUint16(e.Key, pqBackupAlg)
			e.Key = append(e.Key, com[:]...)
		}
		out = append(out, e)
	}
	return out
}

// pqBackupKeysKey is where the backup key map read at gapHash is stored.
func pqBackupKeysKey(role uint64, gapHash common.Hash) []byte {
	return append([]byte("XDPoS-pq-"+pqRoleNames[role]+"-backup-"), gapHash[:]...)
}

// pqRecoverLowS recovers the signer of a 65-byte secp256k1 signature over
// digest, refusing a high S.
func pqRecoverLowS(kind string, digest common.Hash, sig []byte) (common.Address, error) {
	if len(sig) != 65 || !hasLowS(sig) {
		return common.Address{}, fmt.Errorf("%s ECDSA half has a high S value or a bad length", kind)
	}
	pub, err := crypto.SigToPub(digest[:], sig)
	if err != nil {
		return common.Address{}, err
	}
	return crypto.PubkeyToAddress(*pub), nil
}

// backupSigner checks one vote or timeout signature (kind) of a
// backup-family epoch. 65 B: classical over legacy, refused from anyone in
// the key map. 7,953 B: the ECDSA half over keccak256(msg), then the
// revealed key must open the signer's commitment and SLH-DSA-SHA2-128s must
// verify over msg (M' with PQ id 4). With keys nil only the ECDSA half is
// checked. Every other length is refused. Fails closed.
func backupSigner(kind string, sig []byte, legacy common.Hash, msg []byte, keys map[common.Address][]byte) (common.Address, error) {
	switch len(sig) {
	case 65:
		who, err := pqRecoverLowS(kind, legacy, sig)
		if err != nil || keys == nil {
			return who, err
		}
		if _, ok := keys[who]; ok {
			return who, fmt.Errorf("classical 65 B %s from %s in a backup-family epoch: want a %d B SLH-DSA backup signature", kind, who, pqBackupItem)
		}
		return who, nil
	case pqBackupItem:
		who, err := pqRecoverLowS(kind, crypto.Keccak256Hash(msg), sig[:65])
		if err != nil || keys == nil {
			return who, err
		}
		entry, ok := keys[who]
		if !ok || len(entry) != pqBackupEntry || binary.BigEndian.Uint16(entry[:2]) != pqBackupAlg {
			return who, fmt.Errorf("backup %s from %s, which has no registered backup commitment", kind, who)
		}
		pk := sig[65 : 65+pqsig.SLHDSASHA2128sPublicKeySize]
		if c := pqBackupCommitment(pk); !bytes.Equal(c[:], entry[2:]) {
			return who, fmt.Errorf("backup %s from %s: revealed key does not open the commitment", kind, who)
		}
		if pqsig.Verify(pqBackupAlg, pk, msg, sig[65+pqsig.SLHDSASHA2128sPublicKeySize:]) != pqsig.StatusOK {
			return who, fmt.Errorf("backup %s from %s: SLH-DSA-SHA2-128s half does not verify", kind, who)
		}
		return who, nil
	}
	return common.Address{}, fmt.Errorf("invalid %s signature length %d in a backup-family epoch, want %d", kind, len(sig), pqBackupItem)
}

// errPQBackupSigning: this client verifies backup-family votes and timeouts
// but does not sign them yet (no SLH-DSA backup key loading). It refuses to
// sign rather than send a vote that no peer counts.
var errPQBackupSigning = fmt.Errorf("SLH-DSA backup vote and timeout signing is not implemented in this client")
