// Copyright (c) 2026 XDC Network

// EIP-8038 account-access pricing under Bogota on the xOne PQ lab devnets
// (chain ids 5051 to 5059) only, as xOneRS and XDCIndia/go-ethereum price
// Amsterdam: a cold account costs 3,000 (COLD_ACCOUNT_ACCESS) instead of the
// EIP-2929 2,600, EXTCODESIZE and EXTCODECOPY add a warm read (100) for the
// code, a CALL or CALLCODE that moves value costs 11,300 (CALL_VALUE), the
// delegate of a delegated callee costs 3,000 cold or 100 warm, a value CALL
// into an empty account pays the new account as state gas (EIP-8037), and a
// CREATE or CREATE2 costs 12,000 (CREATE_ACCESS) plus the new account as state
// gas.
//
// The xOne Bogota instruction set (eip7851_xone.go) is the only table that
// uses these functions, and an EVM selects it only on those chains once
// bogotaTime is reached, so every other chain and fork (XDC mainnet and
// Apothem included) keeps its pricing byte for byte.

package vm

import (
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/math"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// enableXOne8038 sets the EIP-8038 account-access pricing in a lab Bogota table.
func enableXOne8038(jt *JumpTable) {
	for _, g := range []struct {
		op OpCode
		fn gasFunc
	}{
		{CALL, xoneCallVariant(true, true)},
		{CALLCODE, xoneCallVariant(false, true)},
		{DELEGATECALL, xoneCallVariant(false, false)},
		{STATICCALL, xoneCallVariant(false, false)},
		{BALANCE, xoneAccountCheck},
		{EXTCODEHASH, xoneAccountCheck},
		{EXTCODESIZE, xoneExtCodeSize},
		{EXTCODECOPY, xoneExtCodeCopy},
	} {
		op := *jt[g.op]
		op.dynamicGas = g.fn
		jt[g.op] = &op
	}
	// CREATE and CREATE2 cost CREATE_ACCESS (12,000); the new account is
	// state gas, charged in opCreate and opCreate2 (chargeCreateState).
	for _, c := range []OpCode{CREATE, CREATE2} {
		op := *jt[c]
		op.constantGas = params.CreateAccessAmsterdam
		jt[c] = &op
	}
}

const xoneColdAccountExtra = params.ColdAccountAccessAmsterdam - params.WarmStorageReadCostEIP2929

func xoneAccountCheck(evm *EVM, contract *Contract, stack *Stack, mem *Memory, memorySize uint64) (uint64, error) {
	addr := common.Address(stack.peek().Bytes20())
	if !evm.StateDB.AddressInAccessList(addr) {
		evm.StateDB.AddAddressToAccessList(addr)
		return xoneColdAccountExtra, nil
	}
	return 0, nil
}

func xoneExtCodeSize(evm *EVM, contract *Contract, stack *Stack, mem *Memory, memorySize uint64) (uint64, error) {
	cost, err := xoneAccountCheck(evm, contract, stack, mem, memorySize)
	if err != nil {
		return 0, err
	}
	return cost + params.WarmStorageReadCostEIP2929, nil
}

func xoneExtCodeCopy(evm *EVM, contract *Contract, stack *Stack, mem *Memory, memorySize uint64) (uint64, error) {
	gas, err := gasExtCodeCopy(evm, contract, stack, mem, memorySize)
	if err != nil {
		return 0, err
	}
	addr := common.Address(stack.peek().Bytes20())
	var overflow bool
	if !evm.StateDB.AddressInAccessList(addr) {
		evm.StateDB.AddAddressToAccessList(addr)
		if gas, overflow = math.SafeAdd(gas, xoneColdAccountExtra); overflow {
			return 0, ErrGasUintOverflow
		}
	}
	if gas, overflow = math.SafeAdd(gas, params.WarmStorageReadCostEIP2929); overflow {
		return 0, ErrGasUintOverflow
	}
	return gas, nil
}

// xoneCallIntrinsic is the memory and value part of a call variant.
func xoneCallIntrinsic(valueCost bool) func(evm *EVM, stack *Stack, mem *Memory, memorySize uint64) (uint64, error) {
	return func(evm *EVM, stack *Stack, mem *Memory, memorySize uint64) (uint64, error) {
		gas, err := memoryGasCost(mem, memorySize)
		if err != nil {
			return 0, err
		}
		if valueCost && !stack.Back(2).IsZero() {
			var overflow bool
			if gas, overflow = math.SafeAdd(gas, params.CallValueTransferAmsterdam); overflow {
				return 0, ErrGasUintOverflow
			}
		}
		return gas, nil
	}
}

// xoneCallVariant is geth's Amsterdam call pricing (makeCallVariantGasCall
// EIP7702/EIP8037 with COLD_ACCOUNT_ACCESS 3000) on a single gas counter.
func xoneCallVariant(isCall, valueCost bool) gasFunc {
	intrinsicFn := xoneCallIntrinsic(valueCost)
	return func(evm *EVM, contract *Contract, stack *Stack, mem *Memory, memorySize uint64) (uint64, error) {
		addr := common.Address(stack.Back(1).Bytes20())
		var newAccount uint64
		if isCall {
			transfersValue := !stack.Back(2).IsZero()
			if evm.readOnly && transfersValue {
				return 0, ErrWriteProtection
			}
			if transfersValue && evm.StateDB.Empty(addr) {
				// A frame meters state gas from its own reservoir, which this
				// client does not split for a new account: refuse the block.
				if evm.Frame != nil {
					return 0, evm.Frame.unsupported("value call into an empty account")
				}
				// EIP-8037: the new account is state gas, added to the one gas
				// counter and to StateGasAccumulator as gasSStoreAmsterdam does.
				newAccount = params.AccountCreationSize * params.CostPerStateByte
			}
		}
		var coldCost, delegateCost uint64
		if !evm.StateDB.AddressInAccessList(addr) {
			evm.StateDB.AddAddressToAccessList(addr)
			coldCost = xoneColdAccountExtra
			if !chargeExec(&contract.Gas, coldCost) {
				return 0, ErrOutOfGas
			}
		}
		intrinsic, err := intrinsicFn(evm, stack, mem, memorySize)
		if err != nil {
			return 0, err
		}
		if !chargeExec(&contract.Gas, intrinsic) {
			return 0, ErrOutOfGas
		}
		if target, ok := evm.ParseCallDelegation(evm.StateDB.GetCode(addr)); ok {
			if evm.StateDB.AddressInAccessList(target) {
				delegateCost = params.WarmAccountAccessAmsterdam
			} else {
				evm.StateDB.AddAddressToAccessList(target)
				delegateCost = params.ColdAccountAccessAmsterdam
			}
			if !chargeExec(&contract.Gas, delegateCost) {
				return 0, ErrOutOfGas
			}
		}
		if !chargeExec(&contract.Gas, newAccount) {
			return 0, ErrOutOfGas
		}
		evm.callGasTemp, err = callGas(evm.chainRules.IsEIP150, contract.Gas, 0, stack.Back(0))
		if err != nil {
			return 0, err
		}
		evm.StateGasAccumulator += newAccount
		charged := coldCost + delegateCost + intrinsic + newAccount
		contract.Gas += charged
		total, overflow := math.SafeAdd(charged, evm.callGasTemp)
		if overflow {
			return 0, ErrGasUintOverflow
		}
		return total, nil
	}
}
