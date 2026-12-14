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
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/holiman/uint256"
)

func xone8038Config(chainID int64) *params.ChainConfig {
	cfg := *params.AllEthashProtocolChanges
	cfg.ChainID = big.NewInt(chainID)
	cfg.AmsterdamBlock = big.NewInt(0)
	bogota := uint64(0)
	cfg.BogotaTime = &bogota
	return &cfg
}

// xone8038Run calls a contract that runs one CALL (value v, gas 0) or one
// BALANCE against target, and returns the gas used and the state gas recorded.
func xone8038Run(t *testing.T, chainID int64, code []byte, fundTarget bool) (uint64, uint64, bool) {
	t.Helper()
	address := common.BytesToAddress([]byte("contract"))
	target := common.HexToAddress("0x00000000000000000000000000000000000000aa")
	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	statedb.CreateAccount(address)
	statedb.SetCode(address, code)
	statedb.AddBalance(address, big.NewInt(1e18), tracing.BalanceChangeUnspecified)
	if fundTarget {
		statedb.CreateAccount(target)
		statedb.AddBalance(target, big.NewInt(1), tracing.BalanceChangeUnspecified)
	}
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
		t.Fatalf("chain %d: call failed: %v", chainID, err)
	}
	return gas - left, evm.StateGasAccumulator, evm.xoneBogota
}

// PUSH1 0 x4 (ret/args), PUSH1 value, PUSH20 target, PUSH1 0 (gas), CALL, STOP
func xone8038CallCode(value byte) []byte {
	code := []byte{0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, value, 0x73}
	code = append(code, common.HexToAddress("0x00000000000000000000000000000000000000aa").Bytes()...)
	return append(code, 0x60, 0, byte(CALL), byte(STOP))
}

// TestXOne8038Pricing checks that ordinary calls on an xOne PQ lab devnet under
// Bogota pay geth's Amsterdam (EIP-8038) account access, and that a chain
// outside 5051-5059 with the same forks keeps the EIP-2929 prices.
func TestXOne8038Pricing(t *testing.T) {
	const pushes = 7 * 3
	balance := append([]byte{0x73}, common.HexToAddress("0x00000000000000000000000000000000000000aa").Bytes()...)
	balance = append(balance, byte(BALANCE), byte(STOP))
	newAccount := params.AccountCreationSize * params.CostPerStateByte
	for _, tt := range []struct {
		name       string
		code       []byte
		fund       bool
		lab, other uint64
		labState   uint64
	}{
		{"cold call", xone8038CallCode(0), false, pushes + 3000, pushes + 2600, 0},
		{"cold value call", xone8038CallCode(1), true, pushes + 3000 + 11300 - params.CallStipend, pushes + 2600 + 9000 - params.CallStipend, 0},
		{"value call into an empty account", xone8038CallCode(1), false, pushes + 3000 + 11300 + newAccount - params.CallStipend, 0, newAccount},
		{"cold balance", balance, false, 3 + 3000, 3 + 2600, 0},
	} {
		used, st, on := xone8038Run(t, 5054, tt.code, tt.fund)
		if !on {
			t.Fatalf("%s: chain 5054 did not select the Bogota rules", tt.name)
		}
		if used != tt.lab || st != tt.labState {
			t.Errorf("%s: chain 5054 used %d state %d, want %d state %d", tt.name, used, st, tt.lab, tt.labState)
		}
		if tt.other == 0 {
			continue
		}
		used, _, on = xone8038Run(t, 51, tt.code, tt.fund)
		if on {
			t.Fatalf("%s: chain 51 selected the Bogota rules", tt.name)
		}
		if used != tt.other {
			t.Errorf("%s: chain 51 used %d, want %d", tt.name, used, tt.other)
		}
	}
}
