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
