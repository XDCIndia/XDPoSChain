// Copyright (c) 2026 XDC Network

package vm

import (
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/tracing"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/holiman/uint256"
)

// TestEIP8037CreateOpcodeStateGas checks that under the xOne Bogota rules a
// CREATE or CREATE2 opcode costs CREATE_ACCESS (12,000) and pays the new
// account (120 x 1530) as state gas, that a reverted creation gets the account
// back, and that a chain outside them with the same forks keeps 32,000 and no
// account charge. Block 6698 of QNet 5051 (a factory call) was refused for the
// missing account: remote 3563370, local 3379770.
func TestEIP8037CreateOpcodeStateGas(t *testing.T) {
	ret1 := []byte{0x60, 1, 0x60, 0, byte(RETURN)}   // init code: return one zero byte
	revert := []byte{0x60, 0, 0x60, 0, byte(REVERT)} // init code: revert
	// PUSH5 initcode, PUSH1 0, MSTORE, [PUSH1 0 salt], PUSH1 5, PUSH1 27, PUSH1 0, CREATE(2), STOP
	factory := func(init []byte, op OpCode) []byte {
		code := append([]byte{byte(PUSH5)}, init...)
		code = append(code, 0x60, 0, byte(MSTORE))
		if op == CREATE2 {
			code = append(code, 0x60, 0)
		}
		return append(code, 0x60, 5, 0x60, 27, 0x60, 0, byte(op), byte(STOP))
	}
	const (
		outer    = 3 + 3 + 6 + 9 + 12000 + 2 // pushes, MSTORE, CREATE_ACCESS, init code words
		account  = 120 * 1530
		deposit  = 6 + 1530  // one code byte
		child    = 3 + 3 + 3 // PUSH1, PUSH1, RETURN memory
		reverted = 3 + 3     // PUSH1, PUSH1
		create2  = 3 + 6     // salt push and init code hash
	)
	const legacy = 32000 - 12000 // CREATE and CREATE2 base cost outside the xOne Bogota rules
	for _, tt := range []struct {
		chainID     int64
		name        string
		code        []byte
		used, state uint64
	}{
		{5051, "create", factory(ret1, CREATE), outer + account + child + deposit, account + 1530},
		{5051, "create2", factory(ret1, CREATE2), outer + create2 + account + child + deposit, account + 1530},
		{5051, "reverted create", factory(revert, CREATE), outer + reverted, 0},
		{5051, "reverted create2", factory(revert, CREATE2), outer + create2 + reverted, 0},
		{1337, "create", factory(ret1, CREATE), outer + legacy + child + deposit, 1530},
		{1337, "reverted create2", factory(revert, CREATE2), outer + legacy + create2 + reverted, 0},
	} {
		chainID := tt.chainID
		address := common.BytesToAddress([]byte("factory"))
		statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
		statedb.CreateAccount(address)
		statedb.SetCode(address, tt.code)
		statedb.AddBalance(address, big.NewInt(1e18), tracing.BalanceChangeUnspecified)
		statedb.Finalise(true)
		vmctx := BlockContext{
			CanTransfer: func(StateDB, common.Address, *uint256.Int) bool { return true },
			Transfer:    func(StateDB, common.Address, common.Address, *uint256.Int) {},
			BlockNumber: big.NewInt(1),
			Time:        1,
		}
		evm := NewEVM(vmctx, statedb, nil, xone8038Config(chainID), Config{})
		statedb.AddAddressToAccessList(address)
		const gas = 1_000_000
		_, left, err := evm.Call(common.Address{}, address, nil, gas, new(uint256.Int))
		if err != nil {
			t.Fatalf("chain %d %s: call failed: %v", chainID, tt.name, err)
		}
		if used := gas - left; used != tt.used || evm.StateGasAccumulator != tt.state {
			t.Errorf("chain %d %s: used %d state %d, want %d state %d", chainID, tt.name, used, evm.StateGasAccumulator, tt.used, tt.state)
		}
	}
}
