// Copyright 2026 The XDPoSChain Authors
// This file is part of the XDPoSChain library.

package core

import (
	"bytes"
	_ "embed"
	"math/big"
	"strings"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/hexutil"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// qnet5051Block53564Calldata is the 5,444-byte input (211 zero and 5,233 non-zero
// bytes, selector 0x260888b4) of transaction
// 0xa738022fbb5397535f78e77852d89f1225c5efbdada196c0f79e8585cd0acd85, the only
// transaction of QNet 5051 block 53,564.
//
//go:embed testdata/qnet5051_block53564_calldata.hex
var qnet5051Block53564Calldata string

// TestFloorDataGasAmsterdamQNet5051Block53564 pins the calldata floor of the
// block 53,564 transaction. The network charges 363,416 gas for it, while the
// pre-Amsterdam floor (21000 + 10 * (4*5233 + 211) = 232,430) came out
// 130,986 gas short and made this node reject the block.
func TestFloorDataGasAmsterdamQNet5051Block53564(t *testing.T) {
	t.Parallel()

	data := common.FromHex(strings.TrimSpace(qnet5051Block53564Calldata))
	if len(data) != 5444 {
		t.Fatalf("calldata length = %d, want 5444", len(data))
	}
	if z := bytes.Count(data, []byte{0}); z != 211 {
		t.Fatalf("zero bytes = %d, want 211", z)
	}
	from := common.HexToAddress("0x3ab53e79a62068c48be91f94d4d0ac2b3cf9aa24")
	to := common.HexToAddress("0x0000000000000000000000000000000000005051")

	pre, err := FloorDataGas(data)
	if err != nil || pre != 232430 {
		t.Fatalf("pre-Amsterdam floor = %d, %v, want 232430", pre, err)
	}
	// EIP-2780 base (12000 + 3000 cold recipient) + 5444 bytes * 4 tokens * 16 gas.
	got, err := FloorDataGasAmsterdam(data, nil, from, &to, new(big.Int), false)
	if err != nil {
		t.Fatal(err)
	}
	if got != 363416 {
		t.Fatalf("Amsterdam floor = %d, want 363416", got)
	}
	if got-pre != 130986 {
		t.Fatalf("floor delta = %d, want 130986", got-pre)
	}

	// EIP-7981: access list entries add 4 tokens per byte at 16 gas on top.
	al := types.AccessList{{Address: to, StorageKeys: []common.Hash{{1}, {2}}}}
	got, err = FloorDataGasAmsterdam(nil, al, from, &to, new(big.Int), false)
	if want := uint64(15000 + (20+2*32)*4*16); err != nil || got != want {
		t.Fatalf("access list floor = %d, %v, want %d", got, err, want)
	}
}

// TestApplyMessageAmsterdamRevertedCalldataFloor replays the block 53,564
// transaction through ApplyMessage on the QNet 5051 fork schedule: a call to
// 0x...5051 with that exact calldata that reverts. The receipt gas used is the
// Amsterdam calldata floor, 363,416.
func TestApplyMessageAmsterdamRevertedCalldataFloor(t *testing.T) {
	t.Parallel()

	var (
		from   = common.HexToAddress("0x3ab53e79a62068c48be91f94d4d0ac2b3cf9aa24")
		to     = common.HexToAddress("0x0000000000000000000000000000000000005051")
		data   = common.FromHex(strings.TrimSpace(qnet5051Block53564Calldata))
		config = params.TestChainConfig.Clone()
	)
	config.PragueBlock = big.NewInt(0)
	config.OsakaBlock = big.NewInt(0)
	config.AmsterdamBlock = big.NewInt(0)

	statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	if err != nil {
		t.Fatal(err)
	}
	// PUSH1 0 PUSH1 0 REVERT: the call reverts straight away.
	statedb.SetCode(to, hexutil.MustDecode("0x60006000fd"))
	statedb.SetBalance(from, new(big.Int).Mul(big.NewInt(1e18), big.NewInt(100)), 0)

	number := big.NewInt(53564)
	header := &types.Header{Number: number, Difficulty: new(big.Int), GasLimit: 60_000_000, BaseFee: new(big.Int), Time: 1_000_000}
	author := common.Address{}
	evm := vm.NewEVM(NewEVMBlockContext(header, nil, &author), statedb, nil, config, vm.Config{NoBaseFee: true})

	msg := &Message{
		From:                  from,
		To:                    &to,
		GasLimit:              7_500_000,
		GasPrice:              new(big.Int),
		GasFeeCap:             new(big.Int),
		GasTipCap:             new(big.Int),
		Value:                 new(big.Int),
		Data:                  data,
		SkipNonceChecks:       true,
		SkipTransactionChecks: true,
	}
	if !config.Rules(number).IsAmsterdam {
		t.Fatal("Amsterdam is not active")
	}
	res, err := ApplyMessage(evm, msg, new(GasPool).AddGas(header.GasLimit), common.Address{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Failed() {
		t.Fatal("transaction did not revert")
	}
	if res.UsedGas != 363416 {
		t.Fatalf("gasUsed = %d, want 363416", res.UsedGas)
	}
}
