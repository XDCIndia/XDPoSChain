// Copyright (c) 2026 XDC Network

// EIP-7851 SETSELFDELEGATE (0xA7) and the 0xef0101 indicator under Bogota on
// the xOne PQ lab devnets (chain ids 5051 to 5059) only, as xOneRS runs them
// (crates/xone-evm/src/self_delegate.rs) and as XDCIndia/go-ethereum #2345:
//
//   - SETSELFDELEGATE pops delegate (its low 20 bytes). It halts in a static
//     frame, when the running account's own code is not a 23-byte 0xef0100 or
//     0xef0101 indicator, and on the zero delegate. It costs 100, plus 9,000
//     when 0xef0101 || delegate differs from the account's indicator, writes
//     0xef0101 || delegate as the account's code and ends the frame as
//     RETURN(0, 0).
//   - An 0xef0101 indicator delegates as an EIP-7702 0xef0100 one does, at the
//     same price, for the CALL opcodes and for a transaction's first frame.
//   - An 0xef0101 account has retired its ECDSA key: it is not an EIP-3607
//     sender and its key does not re-delegate (types.ParseDelegation keeps
//     refusing it there).
//
// Bogota is the chain config's bogotaTime on top of Amsterdam. Every other
// chain (XDC mainnet, Apothem included) keeps 0xA7 undefined.

package vm

import (
	"math/big"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// SETSELFDELEGATE is the EIP-7851 opcode (xOne PQ lab devnets under Bogota).
const SETSELFDELEGATE OpCode = 0xa7

const (
	// setSelfDelegateAccessGas is the static price (WARM_STORAGE_READ_COST).
	setSelfDelegateAccessGas = params.WarmStorageReadCostEIP2929
	// setSelfDelegateWriteGas is what a write of a new indicator adds.
	setSelfDelegateWriteGas uint64 = 9_000
)

var xoneBogotaInstructionSet = newXOneBogotaInstructionSet()

func newXOneBogotaInstructionSet() JumpTable {
	jt := newAmsterdamInstructionSet()
	jt[SETSELFDELEGATE] = &operation{
		execute:     opSetSelfDelegate,
		constantGas: setSelfDelegateAccessGas,
		dynamicGas:  gasSetSelfDelegate,
		minStack:    minStack(1, 0),
		maxStack:    maxStack(1, 0),
	}
	enableXOne8038(&jt)     // EIP-8038 account access, see eip8038_xone.go
	enableXOneFrameOps(&jt) // EIP-8141 frame opcodes, see frame_xone.go
	return validate(jt)
}

// xoneLabChain reports whether id is one of the xOne PQ lab devnets.
func xoneLabChain(id *big.Int) bool {
	if id == nil || !id.IsUint64() {
		return false
	}
	return id.Uint64() >= 5051 && id.Uint64() <= 5059
}

// XOneBogota reports whether a block at number/time runs the xOne Bogota
// rules: Amsterdam, bogotaTime reached, on an xOne PQ lab devnet or a WP v0.5
// post-quantum chain (5150, 5051).
func XOneBogota(config *params.ChainConfig, number *big.Int, time uint64) bool {
	if config == nil || config.BogotaTime == nil || !(xoneLabChain(config.ChainID) || config.IsPQV05Chain()) || number == nil {
		return false
	}
	return config.IsAmsterdam(number) && time >= *config.BogotaTime
}

// XOneSelfDelegate reports whether EIP-7851 runs in this EVM.
func (evm *EVM) XOneSelfDelegate() bool {
	return evm.xoneBogota
}

// ParseCallDelegation is the delegate a call into an account holding code
// runs: an EIP-7702 0xef0100 indicator, and under EIP-7851 an 0xef0101 one.
func (evm *EVM) ParseCallDelegation(code []byte) (common.Address, bool) {
	if target, ok := types.ParseDelegation(code); ok {
		return target, true
	}
	if evm.xoneBogota {
		return types.ParseRetiredDelegation(code)
	}
	return common.Address{}, false
}

// selfDelegateIndicator checks SETSELFDELEGATE's preconditions and returns
// the running account, the indicator it writes and whether it is new.
func selfDelegateIndicator(evm *EVM, contract *Contract, stack *Stack) (common.Address, []byte, bool, error) {
	me := contract.Address()
	delegate := common.Address(stack.peek().Bytes20())
	raw := evm.StateDB.GetCode(me)
	_, delegated := types.ParseDelegation(raw)
	_, retired := types.ParseRetiredDelegation(raw)
	if (!delegated && !retired) || delegate == (common.Address{}) {
		return me, nil, false, &ErrInvalidOpCode{opcode: SETSELFDELEGATE}
	}
	indicator := types.AddressToRetiredDelegation(delegate)
	return me, indicator, string(raw) != string(indicator), nil
}

func gasSetSelfDelegate(evm *EVM, contract *Contract, stack *Stack, mem *Memory, memorySize uint64) (uint64, error) {
	if evm.readOnly {
		return 0, ErrWriteProtection
	}
	_, _, write, err := selfDelegateIndicator(evm, contract, stack)
	if err != nil {
		return 0, err
	}
	if write {
		return setSelfDelegateWriteGas, nil
	}
	return 0, nil
}

func opSetSelfDelegate(pc *uint64, evm *EVM, scope *ScopeContext) ([]byte, error) {
	if evm.readOnly {
		return nil, ErrWriteProtection
	}
	me, indicator, write, err := selfDelegateIndicator(evm, scope.Contract, scope.Stack)
	if err != nil {
		return nil, err
	}
	scope.Stack.pop()
	if write {
		evm.StateDB.SetCode(me, indicator)
	}
	return nil, errStopToken
}
