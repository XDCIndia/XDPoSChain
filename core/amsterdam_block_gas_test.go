// Copyright 2026 The XDPoSChain Authors
// This file is part of the XDPoSChain library.

package core

import (
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/params"
)

func TestGasDimensionsBlockGasUsed(t *testing.T) {
	t.Parallel()

	var d GasDimensions
	if got := d.BlockGasUsed(777); got != 777 {
		t.Fatalf("no dimension recorded: %d, want the receipt gas 777", got)
	}
	d.Add(100_000, 60_000) // exec 40,000, state 60,000
	d.Add(50_000, 10_000)  // exec 90,000, state 70,000
	if got := d.BlockGasUsed(150_000); got != 80_000 {
		t.Fatalf("block gas used %d, want max(80000, 70000)", got)
	}
	d.Add(10, 20) // state gas above the peak adds no execution gas
	if got := d.BlockGasUsed(0); got != 80_000 {
		t.Fatalf("state gas above peak: %d, want 80000", got)
	}
}

// TestAmsterdamBlockGasUsed5051 checks that the two block processors report the
// same GasUsed for an Amsterdam block with a state-heavy transaction, and that
// it is max(execution, state) (EIP-8037), not the receipt sum. A miner that
// stamps the receipt sum into the header gets its own block refused.
func TestAmsterdamBlockGasUsed5051(t *testing.T) {
	t.Parallel()

	config := params.TestChainConfig.Clone()
	setXinFinForksToFuture(config, big.NewInt(0))
	config.PragueBlock = big.NewInt(0)
	config.OsakaBlock = big.NewInt(0)
	config.AmsterdamBlock = big.NewInt(0)

	key, _ := crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
	sender := crypto.PubkeyToAddress(key.PublicKey)
	gspec := &Genesis{
		Config:   config,
		GasLimit: 60_000_000,
		Alloc:    types.GenesisAlloc{sender: {Balance: new(big.Int).Mul(big.NewInt(1e18), big.NewInt(1e6))}},
	}
	blockchain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, noopConsensusEngine{}, vm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer blockchain.Stop()

	// init code: PUSH1 1 PUSH1 0 SSTORE STOP, which creates an account and a new storage slot.
	signer := types.LatestSigner(config)
	var txs types.Transactions
	for nonce := uint64(0); nonce < 2; nonce++ {
		tx, err := types.SignTx(types.NewContractCreation(nonce, new(big.Int), 2_000_000, big.NewInt(1e11), []byte{0x60, 0x01, 0x60, 0x00, 0x55, 0x00}), signer, key)
		if err != nil {
			t.Fatal(err)
		}
		txs = append(txs, tx)
	}
	block := GenerateBadBlock(t, gspec.ToBlock(), noopConsensusEngine{}, txs, config)
	processor := NewStateProcessor(config, blockchain, noopConsensusEngine{})

	state1, _ := blockchain.State()
	receipts, _, full, err := processor.Process(block, state1, nil, vm.Config{}, map[common.Address]*big.Int{})
	if err != nil {
		t.Fatalf("Process: %v", err)
	}
	state2, _ := blockchain.State()
	_, _, noVal, err := processor.ProcessBlockNoValidator(&CalculatedBlock{block: block}, state2, nil, vm.Config{}, map[common.Address]*big.Int{})
	if err != nil {
		t.Fatalf("ProcessBlockNoValidator: %v", err)
	}
	sum := receipts[len(receipts)-1].CumulativeGasUsed
	if full != noVal {
		t.Fatalf("Process reports %d, ProcessBlockNoValidator %d: they must agree", full, noVal)
	}
	if full >= sum {
		t.Fatalf("block gas used %d is not below the receipt sum %d: the transactions carry no state gas, the test proves nothing", full, sum)
	}
}

// TestAmsterdamSignTxReceiptCumulativeGasIsAdjusted checks that in an Amsterdam
// block containing a state-heavy EVM tx followed by a sign tx (to
// BlockSignersBinary), the sign tx receipt carries the 2D-adjusted
// CumulativeGasUsed (max(exec,state)), not the scalar EVM gas total.
//
// Without the fix in state_processor.go, the sign tx receipt would mirror the
// EVM tx's raw cumulative gas (exec+state), causing a receiptsRoot mismatch
// against GP5 (which uses gp.Used() = max(cumulativeExec, cumulativeState)).
// This is the regression that produced the dfd6a393 vs 5933fa41 divergence on
// block 65,656 of the live 5051 chain.
func TestAmsterdamSignTxReceiptCumulativeGasIsAdjusted(t *testing.T) {
	t.Parallel()

	config := params.TestChainConfig.Clone()
	setXinFinForksToFuture(config, big.NewInt(0))
	config.PragueBlock = big.NewInt(0)
	config.OsakaBlock = big.NewInt(0)
	config.AmsterdamBlock = big.NewInt(0)

	key, _ := crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
	sender := crypto.PubkeyToAddress(key.PublicKey)
	gspec := &Genesis{
		Config:   config,
		GasLimit: 60_000_000,
		Alloc:    types.GenesisAlloc{sender: {Balance: new(big.Int).Mul(big.NewInt(1e18), big.NewInt(1e6))}},
	}
	blockchain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, noopConsensusEngine{}, vm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer blockchain.Stop()

	signer := types.LatestSigner(config)
	// Nonce 0: contract creation with PUSH1 1 PUSH1 0 SSTORE STOP — generates stateGas.
	evmTx, err := types.SignTx(
		types.NewContractCreation(0, new(big.Int), 2_000_000, big.NewInt(1e11), []byte{0x60, 0x01, 0x60, 0x00, 0x55, 0x00}),
		signer, key,
	)
	if err != nil {
		t.Fatal(err)
	}
	// Nonce 1: sign tx to BlockSignersBinary — TIPSigningBlock=0 so this routes
	// through ApplySignTransaction, not the EVM.
	signTx, err := types.SignTx(
		types.NewTransaction(1, common.BlockSignersBinary, new(big.Int), 200_000, big.NewInt(1e11), nil),
		signer, key,
	)
	if err != nil {
		t.Fatal(err)
	}

	block := GenerateBadBlock(t, gspec.ToBlock(), noopConsensusEngine{}, types.Transactions{evmTx, signTx}, config)
	processor := NewStateProcessor(config, blockchain, noopConsensusEngine{})

	state1, _ := blockchain.State()
	receipts, _, blockGasUsed, err := processor.Process(block, state1, nil, vm.Config{}, map[common.Address]*big.Int{})
	if err != nil {
		t.Fatalf("Process: %v", err)
	}
	if len(receipts) != 2 {
		t.Fatalf("expected 2 receipts, got %d", len(receipts))
	}
	evmCumGas := receipts[0].CumulativeGasUsed
	signCumGas := receipts[1].CumulativeGasUsed

	// Confirm the EVM tx carries state gas so the test is meaningful.
	if blockGasUsed >= evmCumGas {
		t.Fatalf("block gas %d is not below EVM cumulative %d: state gas not being tracked, test proves nothing", blockGasUsed, evmCumGas)
	}
	// The sign tx receipt must reflect the 2D-adjusted gas, not the raw EVM total.
	if signCumGas != blockGasUsed {
		t.Fatalf("sign tx receipt CumulativeGasUsed = %d, want 2D-adjusted block gas %d (EVM total was %d)", signCumGas, blockGasUsed, evmCumGas)
	}
}

// TestAmsterdamBlockGasCalldataFloor checks that the execution dimension of a
// calldata-heavy transaction that also writes new state is at least its
// EIP-7976 calldata floor: block gas is max(max(peak - state, floor), state).
// Without the floor the header carries the state part, as the 5444-byte
// PQRegistry registration at block 548 of chain 5150 (header 363416, the
// floor, against a local 293760, its state gas).
func TestAmsterdamBlockGasCalldataFloor(t *testing.T) {
	t.Parallel()

	config := params.TestChainConfig.Clone()
	setXinFinForksToFuture(config, big.NewInt(0))
	config.PragueBlock = big.NewInt(0)
	config.OsakaBlock = big.NewInt(0)
	config.AmsterdamBlock = big.NewInt(0)

	key, _ := crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
	sender := crypto.PubkeyToAddress(key.PublicKey)
	gspec := &Genesis{
		Config:   config,
		GasLimit: 60_000_000,
		Alloc:    types.GenesisAlloc{sender: {Balance: new(big.Int).Mul(big.NewInt(1e18), big.NewInt(1e6))}},
	}
	blockchain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, noopConsensusEngine{}, vm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer blockchain.Stop()

	// init code: three new storage slots (SSTORE 1 at 0, 1 and 2), STOP, then
	// 8000 bytes never executed, so that the floor (537024) stays above the
	// state gas of the slots and the new account (477360).
	head := []byte{0x60, 0x01, 0x60, 0x00, 0x55, 0x60, 0x01, 0x60, 0x01, 0x55, 0x60, 0x01, 0x60, 0x02, 0x55, 0x00}
	code := append(head, make([]byte, 8000)...)
	for i := len(head); i < len(code); i++ {
		code[i] = 0xff
	}
	tx, err := types.SignTx(types.NewContractCreation(0, new(big.Int), 2_000_000, big.NewInt(1e11), code), types.LatestSigner(config), key)
	if err != nil {
		t.Fatal(err)
	}
	floor, err := FloorDataGasAmsterdam(code, nil, sender, nil, new(big.Int), true)
	if err != nil {
		t.Fatal(err)
	}
	block := GenerateBadBlock(t, gspec.ToBlock(), noopConsensusEngine{}, types.Transactions{tx}, config)
	processor := NewStateProcessor(config, blockchain, noopConsensusEngine{})

	state1, _ := blockchain.State()
	receipts, _, full, err := processor.Process(block, state1, nil, vm.Config{}, map[common.Address]*big.Int{})
	if err != nil {
		t.Fatalf("Process: %v", err)
	}
	state2, _ := blockchain.State()
	_, _, noVal, err := processor.ProcessBlockNoValidator(&CalculatedBlock{block: block}, state2, nil, vm.Config{}, map[common.Address]*big.Int{})
	if err != nil {
		t.Fatalf("ProcessBlockNoValidator: %v", err)
	}
	if receipts[0].GasUsed <= floor {
		t.Fatalf("receipt gas %d not above the floor %d: the transaction carries no state gas, the test proves nothing", receipts[0].GasUsed, floor)
	}
	if full != floor || noVal != floor {
		t.Fatalf("block gas used %d (Process) and %d (ProcessBlockNoValidator), want the calldata floor %d", full, noVal, floor)
	}
}

// TestAmsterdamContractCreationStateGas checks the EIP-8037 gas of a creation
// transaction: the new account (120 state bytes) and the code deposit (one
// state byte per code byte plus 6 execution gas per word, without the legacy
// 200 gas per byte). Block 6692 of QNet 5051 deploys 1433 bytes and its header
// carries (120 + 1433) x 1530 = 2376090; a client without these charges
// computes 333545 and refuses the block. A reverted creation gets the account
// charge back.
func TestAmsterdamContractCreationStateGas(t *testing.T) {
	t.Parallel()

	const codeLen = 1433
	// init code: PUSH2 codeLen DUP1 PUSH1 12 PUSH1 0 CODECOPY PUSH1 0 RETURN,
	// then the runtime code (JUMPDEST bytes).
	deploy := []byte{0x61, codeLen >> 8, codeLen & 0xff, 0x80, 0x60, 0x0c, 0x60, 0x00, 0x39, 0x60, 0x00, 0xf3}
	for i := 0; i < codeLen; i++ {
		deploy = append(deploy, 0x5b)
	}
	stateGas := (params.AccountCreationSize + codeLen) * params.CostPerStateByte
	// intrinsic 24000 + calldata (1443 x 16 + 2 x 4) + 46 init code words x 2,
	// init code 291 (pushes 15, CODECOPY 3 + 45 x 3 + memory 138), deposit 6 x 45.
	regular := uint64(24000 + 1443*16 + 2*4 + 46*2 + 291 + 6*45)

	for _, tc := range []struct {
		name      string
		code      []byte
		blockGas  uint64
		receipt   uint64
		deployed  int
		succeeded bool
	}{
		{"deploy 1433 bytes", deploy, stateGas, regular + stateGas, codeLen, true},
		// PUSH1 0 PUSH1 0 REVERT: the account charge is refunded, the receipt
		// is the calldata floor 24000 + 5 x 64.
		{"reverted creation", []byte{0x60, 0x00, 0x60, 0x00, 0xfd}, 24000 + 5*64, 24000 + 5*64, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := params.TestChainConfig.Clone()
			setXinFinForksToFuture(config, big.NewInt(0))
			config.PragueBlock = big.NewInt(0)
			config.OsakaBlock = big.NewInt(0)
			config.AmsterdamBlock = big.NewInt(0)

			key, _ := crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
			sender := crypto.PubkeyToAddress(key.PublicKey)
			gspec := &Genesis{
				Config:   config,
				GasLimit: 60_000_000,
				Alloc:    types.GenesisAlloc{sender: {Balance: new(big.Int).Mul(big.NewInt(1e18), big.NewInt(1e6))}},
			}
			blockchain, err := NewBlockChain(rawdb.NewMemoryDatabase(), nil, gspec, noopConsensusEngine{}, vm.Config{})
			if err != nil {
				t.Fatal(err)
			}
			defer blockchain.Stop()

			tx, err := types.SignTx(types.NewContractCreation(0, new(big.Int), 3_000_000, big.NewInt(1e11), tc.code), types.LatestSigner(config), key)
			if err != nil {
				t.Fatal(err)
			}
			block := GenerateBadBlock(t, gspec.ToBlock(), noopConsensusEngine{}, types.Transactions{tx}, config)
			processor := NewStateProcessor(config, blockchain, noopConsensusEngine{})

			state1, _ := blockchain.State()
			receipts, _, full, err := processor.Process(block, state1, nil, vm.Config{}, map[common.Address]*big.Int{})
			if err != nil {
				t.Fatalf("Process: %v", err)
			}
			state2, _ := blockchain.State()
			_, _, noVal, err := processor.ProcessBlockNoValidator(&CalculatedBlock{block: block}, state2, nil, vm.Config{}, map[common.Address]*big.Int{})
			if err != nil {
				t.Fatalf("ProcessBlockNoValidator: %v", err)
			}
			if full != tc.blockGas || noVal != tc.blockGas {
				t.Fatalf("block gas used %d (Process) and %d (ProcessBlockNoValidator), want %d", full, noVal, tc.blockGas)
			}
			r := receipts[0]
			if r.GasUsed != tc.receipt {
				t.Fatalf("receipt gas used %d, want %d", r.GasUsed, tc.receipt)
			}
			if (r.Status == types.ReceiptStatusSuccessful) != tc.succeeded {
				t.Fatalf("receipt status %d, want success %v", r.Status, tc.succeeded)
			}
			if got := len(state1.GetCode(crypto.CreateAddress(sender, 0))); got != tc.deployed {
				t.Fatalf("deployed code is %d bytes, want %d", got, tc.deployed)
			}
		})
	}
}
