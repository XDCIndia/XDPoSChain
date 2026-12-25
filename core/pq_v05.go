package core

import (
	"bytes"
	_ "embed" // the PQ registry runtimes
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// Block-execution rules of the WP v0.5/v0.6 post-quantum migration stages on
// the standalone PQ registry at 0x…009b. Each is a no-op on a chain that
// schedules no v0.5 row. Rule source: xOneGo pkg/core/execution/pqstages at
// d655c3f9 (#150) and its stage hooks.

// PQV05RegistryAddress is the standalone PQ registry, 0x…009b.
var PQV05RegistryAddress = common.HexToAddress("0x000000000000000000000000000000000000009b")

// pqHistoricalQNet5051Genesis is the pre-reset QNet 5051 genesis. Only that
// chain installed the 19,102-byte v2 runtime at pqRegistryV2UpgradeBlock;
// every other chain installs the 22,267-byte WP v0.6 runtime.
var pqHistoricalQNet5051Genesis = common.HexToHash("0x71de95836cf737a797ee11a96001a81140b74b4956ea12ce563c10505117fe8a")

var (
	//go:embed pqregistry/PQRegistry.v1.bin-runtime
	pqRegistryV1Hex string
	//go:embed pqregistry/PQRegistry.v2legacy.bin-runtime
	pqRegistryV2LegacyHex string
	//go:embed pqregistry/PQRegistry.v06.bin-runtime
	pqRegistryV06Hex string
	// xOneRS crates/xone-consensus/contracts/PQRegistry.leansig.bin-runtime at
	// a9bffa00: 22,282 bytes, keccak 0x3697d711…c718013f.
	//go:embed pqregistry/PQRegistry.leansig.bin-runtime
	pqRegistryLeanSigHex string
)

// pqRegistryCode is the v1 runtime, or for v2 the WP v0.6 runtime (the legacy
// v2 runtime on the pre-reset QNet 5051 genesis).
func pqRegistryCode(v2 bool, genesis common.Hash) []byte {
	s := pqRegistryV1Hex
	if v2 {
		s = pqRegistryV06Hex
		if genesis == pqHistoricalQNet5051Genesis {
			s = pqRegistryV2LegacyHex
		}
	}
	return mustRegistryHex(s)
}

func mustRegistryHex(s string) []byte {
	code, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		panic(fmt.Sprintf("pq registry runtime: %v", err))
	}
	return code
}

// PQRegistryUpgradeCode is the runtime the upgrade rows install at number:
// the WP v0.6 runtime (the legacy v2 on the pre-reset QNet 5051 genesis) at
// pqRegistryV2UpgradeBlock, which wins when both rows are the same block, else
// v1 at pqRegistryUpgradeBlock, else nil. Block 0 never upgrades.
func PQRegistryUpgradeCode(config *params.ChainConfig, number *big.Int, genesis func() common.Hash) []byte {
	if number == nil || number.Sign() == 0 {
		return nil
	}
	at := func(b *big.Int) bool { return b != nil && b.Cmp(number) == 0 }
	switch {
	case at(config.PQRegistryV2UpgradeBlock):
		var g common.Hash
		if genesis != nil {
			g = genesis()
		}
		return pqRegistryCode(true, g)
	case at(config.PQRegistryUpgradeBlock):
		return pqRegistryCode(false, common.Hash{})
	}
	return nil
}

// ApplyPQRegistryUpgrade installs the registry runtime of the block's upgrade
// row at 0x…009b (PQRegistryUpgradeCode), keeping its storage, balance and
// nonce, then the pqPostFreezeOnboardingBlock and pqDevnetTreasuryFundBlock rows. It runs before the first
// transaction.
func ApplyPQRegistryUpgrade(evm *vm.EVM) {
	// Finalise as the end of the block will: under EIP-158 an account these
	// rows leave empty (a treasury that paid its whole balance) is deleted.
	// Finalise(false) would clear the journal and hide it from the block's
	// last IntermediateRoot(true).
	deleteEmpty := evm.ChainConfig().IsEIP158(evm.Context.BlockNumber)
	var genesis func() common.Hash
	if get := evm.Context.GetHash; get != nil {
		genesis = func() common.Hash { return get(0) }
	}
	if code := PQRegistryUpgradeCode(evm.ChainConfig(), evm.Context.BlockNumber, genesis); code != nil {
		evm.StateDB.SetCode(PQV05RegistryAddress, code)
		evm.StateDB.Finalise(deleteEmpty)
	}
	// pqLeanSigV06Block replaces the runtime the same way, after the v1 and v2 rows.
	if evm.ChainConfig().IsPQLeanSigV06Block(evm.Context.BlockNumber) {
		evm.StateDB.SetCode(PQV05RegistryAddress, mustRegistryHex(pqRegistryLeanSigHex))
		evm.StateDB.Finalise(deleteEmpty)
	}
	if c := evm.ChainConfig(); c.PQPostFreezeOnboardingBlock != nil && c.PQPostFreezeOnboardingBlock.Cmp(evm.Context.BlockNumber) == 0 {
		ApplyPQPostFreezeOnboarding(c, evm.StateDB, evm.Context.BlockNumber)
		evm.StateDB.Finalise(deleteEmpty)
	}
	if ApplyPQDevnetTreasuryFund(evm.ChainConfig(), evm.StateDB, evm.Context.BlockNumber) {
		evm.StateDB.Finalise(deleteEmpty)
	}
}

// Storage layout of the registry (WP v0.5 slot map) and of 0x88.
const (
	pqV05SlotConfig          = 0 // packed epochLen | gapLen | freezeBlock | deadline1Block
	pqV05SlotCandidateRecord = 3 // mapping(address => CandidateRecord)
	pqV05SlotKeysRoot        = 7 // mapping(uint64 => bytes32)
	pqV05SlotLatestCommitted = 8 // latestCommittedEpoch
	pqV05SlotCandidates      = 8 // candidate array of 0x88

	pqV05DefaultEpochLen = 900
	pqV05DefaultGapLen   = 450
	pqV05MaxStoredKey    = 24 * 1024
	pqV05KeysRootLeaves  = 128 // depth 7, above the 108-masternode cap
)

func pqU64Word(v uint64) common.Hash { return common.BigToHash(new(big.Int).SetUint64(v)) }

// pqPlus is base + off, wrapping as EVM storage arithmetic does.
func pqPlus(base common.Hash, off uint64) common.Hash {
	s := new(big.Int).Add(base.Big(), new(big.Int).SetUint64(off))
	return common.BigToHash(s.And(s, new(big.Int).Sub(new(big.Int).Lsh(common.Big1, 256), common.Big1)))
}

// PQV05GapCommit writes registry slots 7 and 8 at the end of a committing gap
// block and returns the number of writes. From Stage 1, on a gap block of the
// registry's own epoch (slot 0), it commits pqKeysRoot[epoch] and
// latestCommittedEpoch = epoch for epoch = number / epochLen + 1, over the
// effective keys of the 0x88 candidates at that epoch. A refused commit (an
// epoch not above slot 8, a key set the root refuses) writes nothing and does
// not fail the block. It runs after the last transaction, before the TRC21
// fee update.
func PQV05GapCommit(config *params.ChainConfig, number *big.Int, st vm.StateDB) int {
	if config.PQMigrationStage(number) < params.PQStage1Registration {
		return 0
	}
	cfg := st.GetState(PQV05RegistryAddress, common.Hash{})
	epochLen := binary.BigEndian.Uint64(cfg[24:32])
	gapLen := binary.BigEndian.Uint64(cfg[16:24])
	if epochLen == 0 {
		epochLen = pqV05DefaultEpochLen
	}
	if gapLen == 0 {
		gapLen = pqV05DefaultGapLen
	}
	n := number.Uint64()
	if n == 0 || gapLen >= epochLen || n%epochLen != epochLen-gapLen {
		return 0
	}
	epoch := n/epochLen + 1
	var leaves []pqKeyLeaf
	for _, a := range pqV05Candidates(st) {
		if k, ok := pqV05EffectiveKey(st, a, epoch); ok {
			leaves = append(leaves, pqKeyLeaf{candidate: a, schemeID: k.schemeID, pkHash: k.pkHash})
		}
	}
	root := pqKeysRoot(leaves)
	latest := st.GetState(PQV05RegistryAddress, pqU64Word(pqV05SlotLatestCommitted))
	if root == (common.Hash{}) || epoch <= binary.BigEndian.Uint64(latest[24:32]) {
		return 0
	}
	st.SetState(PQV05RegistryAddress, pqWord(pqU64Word(epoch), pqV05SlotKeysRoot), root)
	st.SetState(PQV05RegistryAddress, pqU64Word(pqV05SlotLatestCommitted), pqU64Word(epoch))
	st.Finalise(false)
	return 2
}

type pqKeyLeaf struct {
	candidate common.Address
	schemeID  uint16
	pkHash    common.Hash
}

// pqKeysRoot is the PQKeysRoot of a key set: leaves keccak256(0x00 ||
// candidate || schemeId || keccak256(pk)) sorted by candidate, padded with
// keccak256(0x00 || bytes32(0)) to 128, nodes keccak256(0x01 || left ||
// right). It is the zero hash, never committed, for more than 128 leaves, a
// duplicate candidate or a zero scheme id.
func pqKeysRoot(leaves []pqKeyLeaf) common.Hash {
	if len(leaves) > pqV05KeysRootLeaves {
		return common.Hash{}
	}
	s := slices.Clone(leaves)
	slices.SortFunc(s, func(a, b pqKeyLeaf) int { return bytes.Compare(a.candidate[:], b.candidate[:]) })
	level := make([]common.Hash, pqV05KeysRootLeaves)
	for i, l := range s {
		if l.schemeID == 0 || (i > 0 && l.candidate == s[i-1].candidate) {
			return common.Hash{}
		}
		level[i] = crypto.Keccak256Hash([]byte{0}, l.candidate[:], binary.BigEndian.AppendUint16(nil, l.schemeID), l.pkHash[:])
	}
	pad := crypto.Keccak256Hash(make([]byte, 33))
	for i := len(s); i < pqV05KeysRootLeaves; i++ {
		level[i] = pad
	}
	for n := pqV05KeysRootLeaves; n > 1; n /= 2 {
		for i := 0; i < n/2; i++ {
			level[i] = crypto.Keccak256Hash([]byte{1}, level[2*i][:], level[2*i+1][:])
		}
	}
	return level[0]
}

// pqV05Candidates is the candidate array of 0x88 in contract order, zero
// entries left out.
func pqV05Candidates(st vm.StateDB) []common.Address {
	base := pqU64Word(pqV05SlotCandidates)
	nw := st.GetState(common.MasternodeVotingSMCBinary, base).Big()
	n := ^uint64(0)
	if nw.IsUint64() {
		n = nw.Uint64()
	}
	first := crypto.Keccak256Hash(base[:])
	var out []common.Address
	for i := uint64(0); i < n; i++ {
		w := st.GetState(common.MasternodeVotingSMCBinary, pqPlus(first, i))
		if w != (common.Hash{}) {
			out = append(out, common.BytesToAddress(w[12:]))
		}
	}
	return out
}

type pqCandidateKey struct {
	schemeID        uint16
	activationEpoch uint64
	pkHash          common.Hash
}

// pqV05ReadKeyEntry reads one key entry: the header word (scheme id in bits
// 0-15, activation epoch in bits 16-79, retired in bit 80), the key hash and
// the public key bytes.
func pqV05ReadKeyEntry(st vm.StateDB, hdrSlot, hashSlot, pkSlot common.Hash) (k pqCandidateKey, ok, retired bool) {
	hdr := st.GetState(PQV05RegistryAddress, hdrSlot)
	lo, hi := binary.BigEndian.Uint64(hdr[24:32]), binary.BigEndian.Uint64(hdr[16:24])
	retired = hi>>16&1 != 0
	k.schemeID = uint16(lo & 0xffff)
	k.activationEpoch = lo>>16 | hi<<48
	if keyHash := st.GetState(PQV05RegistryAddress, hashSlot); k.schemeID == 0 || keyHash == (common.Hash{}) {
		return k, false, retired
	}
	h, n := pqV05SolidityBytesHash(st, pkSlot)
	if n <= 0 {
		return k, false, retired
	}
	k.pkHash = h
	return k, true, retired
}

// pqV05SolidityBytesHash is keccak256 of the Solidity bytes value at slot and
// its length; n is -1 for an invalid encoding or one over 24 KiB.
func pqV05SolidityBytesHash(st vm.StateDB, slot common.Hash) (common.Hash, int) {
	head := st.GetState(PQV05RegistryAddress, slot)
	if head[31]&1 == 0 {
		n := int(head[31] >> 1)
		if n > 31 {
			return common.Hash{}, -1
		}
		return crypto.Keccak256Hash(head[:n]), n
	}
	l := new(big.Int).Rsh(head.Big(), 1)
	if !l.IsUint64() || l.Uint64() > pqV05MaxStoredKey {
		return common.Hash{}, -1
	}
	n := int(l.Uint64())
	data := crypto.Keccak256Hash(slot[:])
	buf := make([]byte, 0, n+31)
	for i := 0; i*32 < n; i++ {
		w := st.GetState(PQV05RegistryAddress, pqPlus(data, uint64(i)))
		buf = append(buf, w[:]...)
	}
	return crypto.Keccak256Hash(buf[:n]), n
}

// pqV05EffectiveKey is the key of candidate for epoch: none for a retired
// candidate; a pending key whose activation epoch has come takes precedence
// over the active one.
func pqV05EffectiveKey(st vm.StateDB, candidate common.Address, epoch uint64) (pqCandidateKey, bool) {
	base := pqWord(common.BytesToHash(candidate[:]), pqV05SlotCandidateRecord)
	active, activeOK, retired := pqV05ReadKeyEntry(st, base, pqPlus(base, 1), pqPlus(base, 4))
	pending, pendingOK, _ := pqV05ReadKeyEntry(st, pqPlus(base, 2), pqPlus(base, 3), pqPlus(base, 5))
	switch {
	case retired:
		return pqCandidateKey{}, false
	case pendingOK && pending.activationEpoch <= epoch:
		return pending, true
	case activeOK && active.activationEpoch <= epoch:
		return active, true
	}
	return pqCandidateKey{}, false
}

// ErrECDSAFrozen is a classical ECDSA transaction (types 0x00 to 0x04) under
// the WP v0.5 Stage 3/4 freeze.
var ErrECDSAFrozen = errors.New("classical ECDSA transaction frozen in post-quantum Stage 3/4")

// PQECDSAFrozen is the block rule of the v0.5 ECDSA freeze: with Stage 3 or 4
// and pqEcdsaFreezeBlock active, a type 0x00 to 0x04 transaction is invalid,
// except the 0x89 sign transaction of an 0x88 candidate, checked on view (the
// parent state). Frame (0x06) and PQ (0x50) transactions pass.
func PQECDSAFrozen(cfg *params.ChainConfig, number *big.Int, view vm.StateDB, tx *types.Transaction, from common.Address) error {
	return pqECDSAFrozen(cfg.IsPQEcdsaFreezeBlock(number), cfg, number, view, tx, from)
}

// PQPoolECDSAFrozen is the pool rule of the freeze: from Stage 3 alone, so
// the pool stops classical transactions before blocks refuse them.
func PQPoolECDSAFrozen(cfg *params.ChainConfig, number *big.Int, view vm.StateDB, tx *types.Transaction, from common.Address) error {
	return pqECDSAFrozen(cfg.IsPQV05Stage3(number), cfg, number, view, tx, from)
}

func pqECDSAFrozen(freeze bool, cfg *params.ChainConfig, number *big.Int, view vm.StateDB, tx *types.Transaction, from common.Address) error {
	if !freeze || view == nil || tx.Type() > types.SetCodeTxType {
		return nil
	}
	if routeTransaction(cfg, number, tx) == routeSign &&
		view.GetState(common.MasternodeVotingSMCBinary, pqCandidateOwnerSlot(from)) != (common.Hash{}) {
		return nil
	}
	return fmt.Errorf("%w: %w: type 0x%02x from %s", ErrTxTypeNotSupported, ErrECDSAFrozen, tx.Type(), from)
}
