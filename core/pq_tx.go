// Copyright (c) 2026 XDC Network
//
// Block execution of the type 0x50 PQ transaction, devnet slice. LAB ONLY: the
// PQ plan has no custom XDC transaction type on the migration path. Refused on
// XDC mainnet (50) and Apothem (51), and on every block before pqTxBlock.
//
// Reference: xOneSH/xOneRS crates/xone-primitives/src/pq_tx.rs (codec, registry
// layout, transition, verify) and crates/xone-executor/src/pq_devnet.rs
// (validate, gas). Every signature check fails closed.

package core

import (
	"errors"
	"fmt"
	"math/big"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/tracing"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/crypto/pqsig"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// PQRegistryAddress holds the account PQ key registry in plain storage.
var PQRegistryAddress = common.HexToAddress("0x0000000000000000000000000000000000005050")

// ErrPQTx is the parent of every type 0x50 refusal. A block that holds a
// refused type 0x50 is invalid.
var ErrPQTx = errors.New("type 0x50")

func pqErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrPQTx, fmt.Sprintf(format, args...))
}

// pqWord is keccak256(a || u256(b)), the mapping slot rule of the registry.
func pqWord(a common.Hash, b uint64) common.Hash {
	return crypto.Keccak256Hash(a[:], common.BigToHash(new(big.Int).SetUint64(b)).Bytes())
}

// PQEntrySlot is the slot of account's entry word: (pq_alg << 8) | mode, zero
// while the account is classical.
func PQEntrySlot(account common.Address) common.Hash {
	return pqWord(common.BytesToHash(account[:]), 0)
}

// PQKeySlot is the slot of the i-th 32-byte word of account's key.
func PQKeySlot(account common.Address, i int) common.Hash {
	base := new(big.Int).SetBytes(pqWord(common.BytesToHash(account[:]), 1).Bytes())
	base.Add(base, big.NewInt(int64(i)))
	return common.BigToHash(new(big.Int).And(base, new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))))
}

// PQOwnerSlot is the slot of the address a key is registered to.
func PQOwnerSlot(key []byte) common.Hash {
	return pqWord(crypto.Keccak256Hash(key), 2)
}

// PQRegistryEntry is a registered (hybrid) account.
type PQRegistryEntry struct {
	PQAlg uint16
	Key   []byte
}

// PQSlotWrite is one registry storage write.
type PQSlotWrite struct {
	Slot  common.Hash
	Value common.Hash
}

// ReadPQEntry reads account's entry through sload. Nil while classical, and
// nil for an entry word whose id does not fit 16 bits or has no scheme row
// (as the reference read_entry).
func ReadPQEntry(account common.Address, sload func(common.Hash) common.Hash) *PQRegistryEntry {
	w := new(big.Int).SetBytes(sload(PQEntrySlot(account)).Bytes())
	if w.Sign() == 0 {
		return nil
	}
	id := new(big.Int).Rsh(w, 8)
	if !id.IsUint64() || id.Uint64() > 0xffff {
		return nil
	}
	row, ok := pqsig.Lookup(uint16(id.Uint64()))
	if !ok {
		return nil
	}
	key := make([]byte, 0, row.KeyWords()*32)
	for i := 0; i < row.KeyWords(); i++ {
		v := sload(PQKeySlot(account, i))
		key = append(key, v[:]...)
	}
	return &PQRegistryEntry{PQAlg: row.ID, Key: key[:row.PublicKeySize]}
}

// PQRegistryWrites are the writes that register key of alg for account: the
// entry word, the owner slot, then the key words (last one zero-padded).
func PQRegistryWrites(account common.Address, alg uint16, key []byte) []PQSlotWrite {
	entry := new(big.Int).Lsh(new(big.Int).SetUint64(uint64(alg)), 8)
	entry.Or(entry, big.NewInt(int64(types.PQModeHybrid)))
	w := []PQSlotWrite{
		{PQEntrySlot(account), common.BigToHash(entry)},
		{PQOwnerSlot(key), common.BytesToHash(account[:])},
	}
	for i := 0; i*32 < len(key); i++ {
		var b common.Hash
		end := min((i+1)*32, len(key))
		copy(b[:], key[i*32:end])
		w = append(w, PQSlotWrite{PQKeySlot(account, i), b})
	}
	return w
}

// pqTransition is the mode transition of tx from sender: mode 0 needs a
// classical account and a free key and returns the writes; mode 1 needs a
// hybrid account with the same pq_alg and writes nothing.
func pqTransition(tx *types.PQTx, sender common.Address, current *PQRegistryEntry, keyOwner common.Address) ([]PQSlotWrite, error) {
	switch {
	case tx.Mode == types.PQModeRegister && current == nil && keyOwner == (common.Address{}):
		return PQRegistryWrites(sender, tx.PQAlg, tx.PQPublicKey), nil
	case tx.Mode == types.PQModeRegister && current == nil:
		return nil, pqErr("pq key is registered to another address")
	case tx.Mode == types.PQModeRegister:
		return nil, pqErr("account is already registered")
	case tx.Mode == types.PQModeHybrid && current != nil && current.PQAlg == tx.PQAlg:
		return nil, nil
	case tx.Mode == types.PQModeHybrid && current != nil:
		return nil, pqErr("pq_alg is not the registered one")
	case tx.Mode == types.PQModeHybrid:
		return nil, pqErr("account is not hybrid")
	}
	return nil, pqErr("mode %d is refused", tx.Mode)
}

// pqVerify checks both parts of auth against sender and the PQ key: the
// transaction's own key in mode 0, the registered one in mode 1. It fails
// closed on any malformed input.
func pqVerify(tx *types.PQTx, sender common.Address, current *PQRegistryEntry, active bool) error {
	row, ok := pqsig.Lookup(tx.PQAlg)
	if !ok || !row.Account || row.Stateful {
		return pqErr("pq algorithm %#06x is not an account signature scheme", tx.PQAlg)
	}
	if !active {
		return pqErr("pq algorithm %#06x is not active on this chain", tx.PQAlg)
	}
	var key []byte
	switch {
	case tx.Mode == types.PQModeRegister:
		key = tx.PQPublicKey
	case current != nil:
		key = current.Key
	default:
		return pqErr("account is not hybrid")
	}
	if len(key) != row.PublicKeySize {
		return pqErr("pq public key length")
	}
	if len(tx.Auth) != types.PQClassicalSigSize+row.SignatureSize {
		return pqErr("pq auth length")
	}
	got, err := tx.ClassicalSender()
	if err != nil {
		return pqErr("%v", err)
	}
	if got != sender {
		return pqErr("secp256k1 part recovers %s, not the sender %s", got, sender)
	}
	if pqsig.Verify(tx.PQAlg, key, tx.PQMessage(sender), tx.PQPart()) != pqsig.StatusOK {
		return pqErr("%s part does not verify", row.Name)
	}
	return nil
}

// pqRegistryPrice is the price of one registry word on the block's own
// storage schedule (xOneRS registry_price): 22,100 / 0 / 5,000 / 2,100 from
// Berlin to Osaka, 12,100 / 97,920 / 12,100 / 2,100 from Amsterdam.
type pqRegistryPrice struct {
	set, setState, reset, read uint64
}

func pqRegistryPriceAt(rules params.Rules) pqRegistryPrice {
	if rules.IsAmsterdam {
		set := params.ColdStorageAccessAmsterdam + params.StorageWriteAmsterdam
		return pqRegistryPrice{
			set:      set,
			setState: 64 * params.CostPerStateByte,
			reset:    set,
			read:     params.ColdSloadCostEIP2929,
		}
	}
	return pqRegistryPrice{
		set:   params.ColdSloadCostEIP2929 + params.SstoreSetGasEIP2200,
		reset: params.ColdSloadCostEIP2929 + (params.SstoreResetGasEIP2200 - params.ColdSloadCostEIP2929),
		read:  params.ColdSloadCostEIP2929,
	}
}

// PQVerifyGas is base + 6 * ceil(msgLen / 32), with the measured fixed base of
// ML-DSA-87 and ML-DSA-44 from pqFixedVerifyBlock (xOneRS verify_gas_at). It
// is 0 for an id without a verify price.
func PQVerifyGas(alg uint16, msgLen int, fixed bool) uint64 {
	row, ok := pqsig.Lookup(alg)
	if !ok || row.VerifyBaseGas == 0 {
		return 0
	}
	base := row.VerifyBaseGas
	if fixed && row.FixedVerifyGas != 0 {
		base = row.FixedVerifyGas
	}
	return base + 6*uint64((msgLen+31)/32)
}

// PQGas is the intrinsic gas of a type 0x50 on top of the type 2 intrinsic
// gas. Regular is also added to the EIP-7623 floor; State is EIP-8037 state
// gas (0 before Amsterdam).
type PQGas struct {
	Regular uint64
	State   uint64
}

// pqGasSplit is xOneRS pq_gas_split: auth and key bytes at the non-zero
// calldata rate, the PQ verify over M', and every registry word written
// (mode 0) or read (mode 1).
func pqGasSplit(tx *types.PQTx, rules params.Rules, fixedVerify bool, writes []PQSlotWrite, sload func(common.Hash) common.Hash) PQGas {
	nonZero := params.TxDataNonZeroGasFrontier
	if rules.IsPrague {
		nonZero = params.TxDataNonZeroGasEIP2028
	}
	bytes := uint64(len(tx.Auth) + len(tx.PQPublicKey))
	verify := PQVerifyGas(tx.PQAlg, len(tx.HybridPreimage())+common.AddressLength, fixedVerify)
	price := pqRegistryPriceAt(rules)
	var registry, state uint64
	if tx.Mode == types.PQModeRegister {
		var set uint64
		for _, w := range writes {
			if sload(w.Slot) == (common.Hash{}) {
				set++
			}
		}
		reset := uint64(len(writes)) - set
		registry = set*price.set + reset*price.reset
		state = set * price.setState
	} else {
		row, _ := pqsig.Lookup(tx.PQAlg)
		registry = uint64(1+row.KeyWords()) * price.read
	}
	return PQGas{Regular: bytes*nonZero + verify + registry, State: state}
}

// pqActiveAt reports whether type 0x50 may run at the block: never on chains
// 50 and 51, never before pqTxBlock.
func pqActiveAt(cfg *params.ChainConfig, number *big.Int) bool {
	return cfg != nil && number != nil && !types.PQTxRefusedChain(cfg.ChainID) && cfg.IsPQTx(number)
}

// pqInBlock is everything block execution applies for a type 0x50 besides
// the EVM call: the registry writes and the extra intrinsic gas.
type pqInBlock struct {
	writes []PQSlotWrite
	gas    PQGas
}

// pqValidate runs the state checks and both signatures of tx from sender
// against the state immediately before it (xOneRS validate_at): the 7702
// delegation refusal of a registration, the chain policy, the key owner, the
// mode transition, then the hybrid signature. Any error makes the block
// invalid.
func pqValidate(evm *vm.EVM, tx *types.PQTx, sender common.Address) (*pqInBlock, error) {
	cfg := evm.ChainConfig()
	number := evm.Context.BlockNumber
	if !pqActiveAt(cfg, number) {
		return nil, fmt.Errorf("%w: type 0x50 is not active at block %v", ErrTxTypeNotSupported, number)
	}
	if cfg.ChainID == nil || !cfg.ChainID.IsUint64() || tx.ChainID != cfg.ChainID.Uint64() {
		return nil, pqErr("chain id %d, want %v", tx.ChainID, cfg.ChainID)
	}
	statedb := evm.StateDB
	sload := func(slot common.Hash) common.Hash { return statedb.GetState(PQRegistryAddress, slot) }
	if tx.Mode == types.PQModeRegister {
		if _, delegated := types.ParseDelegation(statedb.GetCode(sender)); delegated {
			return nil, pqErr("sender is an EIP-7702 delegation")
		}
	}
	if !cfg.AccountSchemeAllowed(tx.PQAlg) {
		return nil, pqErr("the scheme is not in the account list of the chain PQ policy")
	}
	current := ReadPQEntry(sender, sload)
	var owner common.Address
	if tx.Mode == types.PQModeRegister {
		owner = common.BytesToAddress(sload(PQOwnerSlot(tx.PQPublicKey)).Bytes())
	}
	writes, err := pqTransition(tx, sender, current, owner)
	if err != nil {
		return nil, err
	}
	if err := pqVerify(tx, sender, current, true); err != nil {
		return nil, err
	}
	fixed := cfg.PQFixedVerifyBlock != nil && cfg.IsPQFixedVerify(number)
	rules := cfg.Rules(number)
	return &pqInBlock{writes: writes, gas: pqGasSplit(tx, rules, fixed, writes, sload)}, nil
}

// pqApplyWrites applies a registration whatever the call did. The registry
// account gets nonce 1 at its first write, so EIP-161 never deletes it.
func pqApplyWrites(statedb vm.StateDB, writes []PQSlotWrite) {
	if len(writes) == 0 {
		return
	}
	if statedb.GetNonce(PQRegistryAddress) == 0 {
		statedb.SetNonce(PQRegistryAddress, 1, tracing.NonceChangeUnspecified)
	}
	for _, w := range writes {
		statedb.SetState(PQRegistryAddress, w.Slot, w.Value)
	}
}

// pqCandidateOwnerSlot is validatorsState[a].owner at 0x88:
// keccak256(pad32(a) || pad32(1)).
func pqCandidateOwnerSlot(a common.Address) common.Hash {
	return pqWord(common.BytesToHash(a[:]), 1)
}

// PQRefusesClassical is xOneRS hybrid::refuses_classical: from pqTxBlock, a
// type 0x00 to 0x04 transaction from an account with a non-zero registry
// entry in view (the parent state of the block) is invalid, except a 0x89
// sign transaction from a candidate of the 0x88 contract, which has no PQ
// signing path yet. It also runs the WP v0.5 Stage 3/4 block freeze
// (PQV05RefusesECDSA).
func PQRefusesClassical(cfg *params.ChainConfig, number *big.Int, view vm.StateDB, tx *types.Transaction, from common.Address) error {
	if cfg != nil && number != nil {
		if err := PQV05RefusesECDSA(cfg, number, view, tx, from, cfg.IsECDSAFreezeBlock(number)); err != nil {
			return err
		}
	}
	if view == nil || tx.Type() > types.SetCodeTxType || !pqActiveAt(cfg, number) {
		return nil
	}
	if view.GetState(PQRegistryAddress, PQEntrySlot(from)) == (common.Hash{}) {
		return nil
	}
	if routeTransaction(cfg, number, tx) == routeSign &&
		view.GetState(common.MasternodeVotingSMCBinary, pqCandidateOwnerSlot(from)) != (common.Hash{}) {
		return nil
	}
	return fmt.Errorf("%w: type %d from %s, a registered PQ account: send type 0x50", ErrTxTypeNotSupported, tx.Type(), from)
}
