// Copyright (c) 2026 XDC Network

// EIP-8151 restricted ECRECOVER from restrictedEcrecoverBlock on the WP v0.5
// networks, and under Bogota there, as xOneRS crates/xone-evm/src/precompiles.rs
// (eip8151_restrict, eip8151_cold) and xOneGo pkg/evm/restricted_ecrecover.go:
// a recovery (32 bytes out) also pays the access of the recovered account,
// cold 2,600 (3,000 under Bogota, EIP-8038) or warm 100, plus 100 to read its
// code, and warms it. The output is empty when the account holds code other
// than an EIP-7702 0xef0100 indicator (an EIP-7851 0xef0101 account included),
// unless, under Bogota only, the account vouched for the signature in its
// transient storage. Every other chain keeps the stateless ECRECOVER.

package vm

import (
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/tracing"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
)

const (
	ecrecoverWarmGas       = 100
	ecrecoverColdBogotaGas = 3_000
	ecrecoverColdGas       = 2_600
)

// ecrecoverVouchTag is keccak256("EIP-8151 vouch").
var ecrecoverVouchTag = crypto.Keccak256([]byte("EIP-8151 vouch"))

// restrictedEcrecover reports whether ECRECOVER runs the EIP-8151 check.
func (evm *EVM) restrictedEcrecover() bool {
	r := evm.chainRules
	return r.IsRestrictedEcrecover || (evm.xoneBogota && r.IsPQV05Chain)
}

// restrictEcrecover runs after a successful ECRECOVER run with gas left.
func (evm *EVM) restrictEcrecover(input, out []byte, gas uint64, logger *tracing.Hooks) ([]byte, uint64, error) {
	if len(out) != 32 {
		return out, gas, nil
	}
	if gas < 2*ecrecoverWarmGas {
		return nil, 0, ErrOutOfGas
	}
	a := common.BytesToAddress(out[12:])
	cold := !evm.StateDB.AddressInAccessList(a)
	cost := uint64(ecrecoverWarmGas)
	switch {
	case cold && evm.xoneBogota:
		cost = ecrecoverColdBogotaGas
	case cold:
		cost = ecrecoverColdGas
	}
	cost += ecrecoverWarmGas
	if gas < cost {
		return nil, 0, ErrOutOfGas
	}
	if logger != nil && logger.OnGasChange != nil {
		logger.OnGasChange(gas, gas-cost, tracing.GasChangeCallPrecompiledContract)
	}
	gas -= cost
	if cold {
		evm.StateDB.AddAddressToAccessList(a)
	}
	code := evm.StateDB.GetCode(a)
	if len(code) == 0 {
		return out, gas, nil
	}
	if _, ok := types.ParseDelegation(code); ok {
		return out, gas, nil
	}
	if !evm.xoneBogota {
		return nil, gas, nil
	}
	padded := make([]byte, 128)
	copy(padded, input)
	key := crypto.Keccak256Hash(ecrecoverVouchTag, padded)
	if evm.StateDB.GetTransientState(a, key) != (common.Hash{}) {
		return out, gas, nil
	}
	return nil, gas, nil
}
