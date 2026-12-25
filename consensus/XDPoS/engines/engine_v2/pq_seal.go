// Copyright (c) 2026 XDC Network
// XDC QNet 5051 hybrid block seal and role-key registry (#2270).
// Byte format: docs/xdc/pq-5051-format.md sections 2 and 4.

package engine_v2

import (
	"encoding/binary"
	"fmt"
	"math/big"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/crypto/pqsig"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/rlp"
)

// hybridSealSize is a hybrid seal: 65 B secp256k1 r || s || v, then 3,309 B ML-DSA-65.
const hybridSealSize = 65 + pqsig.MLDSA65SignatureSize

// pqRoleRegistry is the role-key registry predeploy of chain 5051.
var pqRoleRegistry = common.HexToAddress("0x0000000000000000000000000000000000005051")

// Registry roles (pq-5051-format.md section 4.1).
const (
	pqRoleSeal    = 0
	pqRoleVote    = 1
	pqRoleTimeout = 2
)

const pqAlgMLDSA65 = 2

// pqKeyState is the key of one (validator, role) in one epoch.
type pqKeyState int

const (
	pqKeyUnregistered pqKeyState = iota // no record valid now or before: signs classical
	pqKeyActive
	pqKeyRevoked // a record ended: no signature of the role counts
)

// pqRecordSlot is the base slot of record k of (validator, role):
// keccak256(keccak256(pad32(validator) || u256(role)) || u256(k)).
func pqRecordSlot(validator common.Address, role, k uint64) common.Hash {
	inner := crypto.Keccak256(common.LeftPadBytes(validator[:], 32), common.BigToHash(new(big.Int).SetUint64(role)).Bytes())
	return crypto.Keccak256Hash(inner, common.BigToHash(new(big.Int).SetUint64(k)).Bytes())
}

// pqActiveKey reads the key of (validator, role) in registry epoch `epoch`
// through sload. Returns the record's algorithm id and public key when active.
func pqActiveKey(sload func(common.Hash) common.Hash, validator common.Address, role, epoch uint64) (pqKeyState, uint16, []byte) {
	var (
		bestFrom uint64
		bestAlg  uint16
		bestKey  []byte
		bestOK   bool
		revoked  bool
	)
	for k := uint64(0); k < 2; k++ {
		base := pqRecordSlot(validator, role, k)
		head := sload(base)
		if head == (common.Hash{}) {
			continue
		}
		alg := binary.BigEndian.Uint16(head[14:16])
		from := binary.BigEndian.Uint64(head[16:24])
		to := binary.BigEndian.Uint64(head[24:32])
		if !(from <= epoch && (to == 0 || epoch < to)) {
			if to != 0 && to <= epoch {
				revoked = true
			}
			continue
		}
		if bestOK && bestFrom > from {
			continue
		}
		var key []byte
		if row, ok := pqsig.Lookup(alg); ok && row.Family == pqsig.FamilyMLDSA {
			b := new(big.Int).SetBytes(base[:])
			for i := 0; i < row.KeyWords(); i++ {
				w := sload(common.BigToHash(new(big.Int).Add(b, big.NewInt(int64(1+i)))))
				key = append(key, w[:]...)
			}
			key = key[:row.PublicKeySize]
		}
		bestFrom, bestAlg, bestKey, bestOK = from, alg, key, true
	}
	switch {
	case bestOK:
		return pqKeyActive, bestAlg, bestKey
	case revoked:
		return pqKeyRevoked, 0, nil
	}
	return pqKeyUnregistered, 0, nil
}

// pqHybrid is the PQ half of the chain's consensus pair.
type pqHybrid struct {
	alg   uint16
	total int // 65 + signature size
}

func (x *XDPoS_v2) hybridSpec() pqHybrid {
	alg := uint16(pqsig.AlgMLDSA65)
	if x != nil && x.chainConfig != nil {
		alg = x.chainConfig.ConsensusAlg()
	}
	row, ok := pqsig.Lookup(alg)
	if !ok || row.SignatureSize == 0 {
		// Fail closed: no item has length 0, so every hybrid item is refused.
		// The config check refuses such a chain before it gets here.
		return pqHybrid{alg: alg, total: 0}
	}
	return pqHybrid{alg: alg, total: 65 + row.SignatureSize}
}

// certByteCap is 108 items of the largest signature this chain can count.
// A chain that schedules the backup switch uses the backup item when it is larger.
func (x *XDPoS_v2) certByteCap() int {
	item := x.hybridSpec().total
	if x != nil && x.chainConfig != nil && x.chainConfig.PQBackupSwitchBlock != nil {
		row, ok := pqsig.Lookup(pqsig.AlgSLHDSA128s)
		if ok {
			backup := 65 + row.PublicKeySize + row.SignatureSize
			if backup > item {
				item = backup
			}
		}
	}
	return 108 * item
}

// hybridMessage is M' for payload under tag. pqID is the scheme that signs M'.
func hybridMessage(tag string, pqID uint16, chainID uint64, genesis common.Hash, payload []byte) []byte {
	m := []byte("xone-hybrid-v1")
	var id [2]byte
	binary.BigEndian.PutUint16(id[:], pqID)
	m = append(m, 0x00, 0x01)
	m = append(m, id[:]...)
	m = append(m, byte(len(tag)))
	m = append(m, tag...)
	m = append(m, byte(len(tag)))
	m = append(m, tag...)
	m = binary.BigEndian.AppendUint64(m, chainID)
	m = append(m, genesis[:]...)
	return append(m, payload...)
}

// genesisHash returns the block-0 hash, cached after the first read.
func (x *XDPoS_v2) genesisHash() common.Hash {
	if h := x.genesis.Load(); h != nil {
		return *h
	}
	h := rawdb.ReadCanonicalHash(x.db, 0)
	if h != (common.Hash{}) {
		x.genesis.Store(&h)
	}
	return h
}

// sealMessage is M' of the proposer seal of header.
func (x *XDPoS_v2) sealMessage(header *types.Header) []byte {
	return hybridMessage("xone/seal-v2", x.hybridSpec().alg, x.chainConfig.ChainID.Uint64(), x.genesisHash(), x.sealHash(header).Bytes())
}

// sealSignature returns the digest and 65-byte ECDSA part of header.Validator.
// Classical 65 B seal: (x.sealHash(header), Validator, nil).
// Hybrid 3,374 B seal: (keccak256(sealMessage(header)), Validator[:65], nil).
func (x *XDPoS_v2) sealSignature(header *types.Header) (common.Hash, []byte, error) {
	if err := x.checkSealLength(header); err != nil {
		return common.Hash{}, nil, err
	}
	if spec := x.hybridSpec(); len(header.Validator) == spec.total {
		return crypto.Keccak256Hash(x.sealMessage(header)), header.Validator[:65], nil
	}
	return x.sealHash(header), header.Validator, nil
}

// checkSealLength refuses a seal of the wrong size before any hashing.
func (x *XDPoS_v2) checkSealLength(header *types.Header) error {
	switch n := len(header.Validator); {
	case n == 0:
		return fmt.Errorf("empty validator signature in header %d", header.Number)
	case n == 65:
		return nil
	case !x.chainConfig.IsPQConsensus(header.Number):
		return fmt.Errorf("invalid validator signature length %d, want 65", n)
	case n != x.hybridSpec().total:
		return fmt.Errorf("invalid validator signature length %d, want 65 or %d", n, x.hybridSpec().total)
	}
	return nil
}

// hybridSigner checks one seal, vote or timeout signature (kind) in a hybrid
// epoch. 65 B: classical, refused if the signer has a registered key; 3,374 B:
// hybrid, both ECDSA and ML-DSA halves must verify. With keys nil only the ECDSA
// half is checked.
func hybridSigner(kind string, seal []byte, sealHash common.Hash, msg []byte, keys map[common.Address][]byte) (common.Address, error) {
	return hybridSignerAlg(kind, seal, sealHash, msg, keys, pqsig.AlgMLDSA65, hybridSealSize)
}

func hybridSignerAlg(kind string, seal []byte, sealHash common.Hash, msg []byte, keys map[common.Address][]byte, alg uint16, total int) (common.Address, error) {
	if alg == pqBackupAlg && total == pqBackupItem {
		return backupSigner(kind, seal, sealHash, msg, keys)
	}
	recoverSigner := func(digest common.Hash, sig []byte) (common.Address, error) {
		if !hasLowS(sig) {
			return common.Address{}, fmt.Errorf("%s ECDSA half has a high S value", kind)
		}
		pub, err := crypto.SigToPub(digest[:], sig)
		if err != nil {
			return common.Address{}, err
		}
		return crypto.PubkeyToAddress(*pub), nil
	}
	switch {
	case len(seal) == 65:
		who, err := recoverSigner(sealHash, seal)
		if err != nil || keys == nil {
			return who, err
		}
		if _, ok := keys[who]; ok {
			return who, fmt.Errorf("classical 65 B %s from %s, which has a registered %s key: want a %d B hybrid", kind, who, kind, total)
		}
		return who, nil
	case len(seal) == total:
		who, err := recoverSigner(crypto.Keccak256Hash(msg), seal[:65])
		if err != nil || keys == nil {
			return who, err
		}
		key, ok := keys[who]
		if !ok {
			return who, fmt.Errorf("hybrid %s from %s, which has no registered %s key", kind, who, kind)
		}
		if pqsig.Verify(alg, key, msg, seal[65:]) != pqsig.StatusOK {
			row, _ := pqsig.Lookup(alg)
			return who, fmt.Errorf("hybrid %s from %s: %s half does not verify", kind, who, row.Name)
		}
		return who, nil
	}
	return common.Address{}, fmt.Errorf("invalid %s signature length %d, want 65 or %d", kind, len(seal), total)
}

// pqSealEpoch returns the gap block and registry epoch index of the epoch
// whose switch block is switchNum, and whether that epoch is hybrid.
func (x *XDPoS_v2) pqSealEpoch(switchNum uint64) (gap, index uint64, hybrid bool) {
	start := switchNum - switchNum%x.config.Epoch
	pqc := x.chainConfig.PQConsensusBlock
	if pqc == nil || start < x.config.Gap {
		return 0, 0, false
	}
	return start - x.config.Gap, start / x.config.Epoch, start >= pqc.Uint64()
}

// pqRoleNames are the names of the registry roles.
var pqRoleNames = [...]string{pqRoleSeal: "seal", pqRoleVote: "vote", pqRoleTimeout: "timeout"}

// pqRoleKeysKey is where the keys of role read at the gap block gapHash are stored.
func pqRoleKeysKey(role uint64, gapHash common.Hash) []byte {
	return append([]byte("XDPoS-pq-"+pqRoleNames[role]+"-keys-"), gapHash[:]...)
}

type pqSealKeyEntry struct {
	Addr common.Address
	Key  []byte // empty: revoked or unknown algorithm
}

// readPQRoleKeys reads the keys of role of candidates in registry epoch index
// from the role-key registry in statedb.
func readPQRoleKeys(statedb *state.StateDB, candidates []common.Address, role, index uint64, expectedAlg uint16) []pqSealKeyEntry {
	sload := func(slot common.Hash) common.Hash { return statedb.GetState(pqRoleRegistry, slot) }
	return readPQRoleKeysFrom(sload, candidates, role, index, expectedAlg)
}

// readPQRoleKeysFrom reads the keys of role of candidates in registry epoch
// index from the role-key registry through sload.
func readPQRoleKeysFrom(sload func(common.Hash) common.Hash, candidates []common.Address, role, index uint64, expectedAlg uint16) []pqSealKeyEntry {
	var out []pqSealKeyEntry
	for _, c := range candidates {
		st, alg, key := pqActiveKey(sload, c, role, index)
		switch {
		case st == pqKeyUnregistered:
			continue
		case st == pqKeyActive && alg == expectedAlg && len(key) > 0:
			out = append(out, pqSealKeyEntry{c, key})
		default:
			out = append(out, pqSealKeyEntry{Addr: c})
		}
	}
	return out
}

// StorePQSealKeys stores, at a gap block of a hybrid epoch, the Seal, Vote and
// Timeout keys of every candidate read from the gap block's post-state.
// Called from Finalize, so the keys exist once the gap block is imported.
func (x *XDPoS_v2) StorePQSealKeys(header *types.Header, statedb *state.StateDB) {
	if x.chainConfig.PQConsensusBlock == nil {
		return
	}
	_, index, hybrid := x.pqSealEpoch(header.Number.Uint64() + x.config.Gap)
	if !hybrid {
		return
	}
	candidates := statedb.GetCandidates()
	for _, role := range []uint64{pqRoleSeal, pqRoleVote, pqRoleTimeout} {
		entries, dbKey := x.roleKeyEntries(statedb.GetState, candidates, role, index), pqRoleKeysKey(role, header.Hash())
		if role != pqRoleSeal && x.pqBackupIndex(index) {
			entries, dbKey = readPQBackupKeys(statedb, candidates, index), pqBackupKeysKey(role, header.Hash())
		}
		enc, err := rlp.EncodeToBytes(entries)
		if err == nil {
			err = x.db.Put(dbKey, enc)
		}
		if err != nil {
			log.Error("[StorePQSealKeys] cannot store PQ role keys", "gap", header.Number, "role", pqRoleNames[role], "err", err)
		}
	}
}

// pqRoleKeys loads the keys of role stored for gapHeader, or reads from state.
func (x *XDPoS_v2) pqRoleKeys(chain consensus.ChainReader, gapHeader *types.Header, role, index uint64) (map[common.Address][]byte, error) {
	var entries []pqSealKeyEntry
	backup := role != pqRoleSeal && x.pqBackupIndex(index)
	dbKey := pqRoleKeysKey(role, gapHeader.Hash())
	if backup {
		dbKey = pqBackupKeysKey(role, gapHeader.Hash())
	}
	if enc, err := x.db.Get(dbKey); err == nil {
		if err := rlp.DecodeBytes(enc, &entries); err != nil {
			return nil, fmt.Errorf("stored PQ %s keys of gap block %d: %v", pqRoleNames[role], gapHeader.Number, err)
		}
	} else {
		sr, ok := chain.(interface {
			StateAt(common.Hash) (*state.StateDB, error)
		})
		if !ok {
			return nil, fmt.Errorf("PQ %s keys of gap block %d not stored and no state reader", pqRoleNames[role], gapHeader.Number)
		}
		statedb, err := sr.StateAt(gapHeader.Root)
		if err != nil {
			return nil, fmt.Errorf("PQ %s keys of gap block %d not stored and its state is missing: %v", pqRoleNames[role], gapHeader.Number, err)
		}
		if backup {
			entries = readPQBackupKeys(statedb, statedb.GetCandidates(), index)
		} else {
			entries = x.roleKeyEntries(statedb.GetState, statedb.GetCandidates(), role, index)
		}
	}
	keys := make(map[common.Address][]byte, len(entries))
	for _, e := range entries {
		keys[e.Addr] = e.Key
	}
	return keys, nil
}

// VerifyPQSeal checks the seal of header against the registry in import order.
// On a chain without pqConsensusBlock it does nothing.
// In a hybrid epoch it fails closed: missing keys reject the block.
// It then checks the ML-DSA halves of the header's QC (verifyPQQC).
func (x *XDPoS_v2) VerifyPQSeal(chain consensus.ChainReader, header *types.Header) error {
	if !x.chainConfig.IsPQConsensus(header.Number) {
		return nil
	}
	// A v0.6 header is checked in the form it was sealed in, with the sidecar's seal and
	// QC signatures; a pruned historical one is not checked.
	header, err := x.v06SealForm(header)
	if err != nil || header == nil {
		return err
	}
	switchNum := header.Number.Uint64()
	isSwitch, _, err := x.IsEpochSwitch(header)
	if err != nil {
		return err
	}
	if !isSwitch {
		info, err := x.getEpochSwitchInfo(chain, nil, header.ParentHash)
		if err != nil {
			return fmt.Errorf("PQ seal check of block %d: epoch switch: %v", header.Number, err)
		}
		switchNum = info.EpochSwitchBlockInfo.Number.Uint64()
	}
	gap, index, hybrid := x.pqSealEpoch(switchNum)
	if !hybrid {
		if len(header.Validator) != 65 {
			return fmt.Errorf("block %d in a classical epoch (switch %d): seal is %d B, want 65", header.Number, switchNum, len(header.Validator))
		}
		return nil
	}
	gapHeader := chain.GetHeaderByNumber(gap)
	if gapHeader == nil {
		return fmt.Errorf("PQ seal check of block %d: gap block %d not found", header.Number, gap)
	}
	keys, err := x.pqRoleKeys(chain, gapHeader, pqRoleSeal, index)
	if err != nil {
		return fmt.Errorf("PQ seal check of block %d: %v", header.Number, err)
	}
	spec := x.hybridSpec()
	who, err := pqSigner("seal", header.Validator, x.sealHash(header), x.sealMessage(header), keys, spec.alg, spec.total, x.pqPureSeal(header.Number))
	if err != nil {
		return fmt.Errorf("block %d: %v", header.Number, err)
	}
	if who != header.Coinbase {
		return fmt.Errorf("block %d: seal signer %s is not the coinbase %s", header.Number, who, header.Coinbase)
	}
	return x.verifyPQQC(chain, header)
}
