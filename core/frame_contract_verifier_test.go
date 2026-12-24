// Copyright (c) 2026 XDC Network

package core

import (
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/hexutil"
	"github.com/XinFinOrg/XDPoSChain/core/tracing"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
)

type frameVectorAccount struct {
	Balance  *hexutil.Big   `json:"balance"`
	Nonce    hexutil.Uint64 `json:"nonce"`
	Code     hexutil.Bytes  `json:"code"`
	CodeHash common.Hash    `json:"codeHash"`
	Storage  map[common.Hash]common.Hash
}

// TestFrameContractVerifierLive5051 replays live QNet 5051 frame
// transactions on their prestate:
//   - 23,170: the first proof frame checked by a contract verifier (the PQ
//     frame verifier at 0x9c). The proof holds in the pure context, the CREATE2
//     frame deploys the frame account at the sender, the VERIFY frame
//     approves and the SENDER frame pays 1 XDC to a new account.
//   - 23,186: a frame whose CREATE code deposit exceeds the frame's state
//     reservoir fails with its full execution limit.
//
// The receipt gas, the frame receipts, the logs and the touched accounts must
// match the live chain.
func TestFrameContractVerifierLive5051(t *testing.T) {
	for _, block := range []string{"23170", "23186"} {
		t.Run(block, func(t *testing.T) { testFrameLiveVector(t, "testdata/pqv06/frame-5051-"+block+".json") })
	}
}

func testFrameLiveVector(t *testing.T, file string) {
	blob, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Raw   hexutil.Bytes `json:"raw"`
		Block struct {
			Number    *hexutil.Big   `json:"number"`
			Timestamp hexutil.Uint64 `json:"timestamp"`
			GasLimit  hexutil.Uint64 `json:"gasLimit"`
			BaseFee   *hexutil.Big   `json:"baseFee"`
			Miner     common.Address `json:"miner"`
		} `json:"block"`
		Pre, Post map[common.Address]frameVectorAccount
		Receipt   struct {
			GasUsed       hexutil.Uint64 `json:"gasUsed"`
			LogsBloom     hexutil.Bytes  `json:"logsBloom"`
			FrameReceipts []struct {
				Status    hexutil.Uint64 `json:"status"`
				Execution hexutil.Uint64 `json:"executionGasUsed"`
				State     hexutil.Uint64 `json:"stateGasUsed"`
				Logs      int            `json:"logs"`
			} `json:"frameReceipts"`
			Logs []struct {
				Address common.Address `json:"address"`
				Topics  []common.Hash  `json:"topics"`
				Data    hexutil.Bytes  `json:"data"`
			} `json:"logs"`
		} `json:"receipt"`
	}
	if err := json.Unmarshal(blob, &v); err != nil {
		t.Fatal(err)
	}
	var tx types.Transaction
	if err := tx.UnmarshalBinary(v.Raw); err != nil {
		t.Fatal(err)
	}
	config := setupPQV06(t, "5051")
	st := newPQV05State(t)
	for a, acc := range v.Pre {
		st.SetBalance(a, acc.Balance.ToInt(), tracing.BalanceChangeUnspecified)
		st.SetNonce(a, uint64(acc.Nonce), tracing.NonceChangeUnspecified)
		if len(acc.Code) > 0 {
			st.SetCode(a, acc.Code)
		}
		for k, v := range acc.Storage {
			st.SetState(a, k, v)
		}
	}
	st.Finalise(true)
	header := &types.Header{Number: v.Block.Number.ToInt(), Time: uint64(v.Block.Timestamp), GasLimit: uint64(v.Block.GasLimit),
		BaseFee: v.Block.BaseFee.ToInt(), Coinbase: v.Block.Miner, Difficulty: big.NewInt(1)}
	blockCtx := vm.BlockContext{CanTransfer: CanTransfer, Transfer: Transfer, GetHash: func(uint64) common.Hash { return common.Hash{} },
		Coinbase: header.Coinbase, BlockNumber: header.Number, Time: header.Time, GasLimit: header.GasLimit, BaseFee: header.BaseFee,
		Difficulty: header.Difficulty, Random: &common.Hash{}}
	evm := vm.NewEVM(blockCtx, st, nil, config, vm.Config{})
	st.SetTxContext(tx.Hash(), 0)
	var usedGas uint64
	receipt, _, _, err := ApplyFrameTransaction(evm, st, new(GasPool).AddGas(header.GasLimit), common.Hash{}, &tx, common.Address{}, &usedGas)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.GasUsed != uint64(v.Receipt.GasUsed) {
		t.Errorf("receipt gas %d, want %d", receipt.GasUsed, v.Receipt.GasUsed)
	}
	if len(receipt.FrameReceipts) != len(v.Receipt.FrameReceipts) {
		t.Fatalf("%d frame receipts", len(receipt.FrameReceipts))
	}
	for i, w := range v.Receipt.FrameReceipts {
		g := receipt.FrameReceipts[i]
		if g.Status != uint64(w.Status) || g.GasUsed.Execution != uint64(w.Execution) || g.GasUsed.State != uint64(w.State) || len(g.Logs) != w.Logs {
			t.Errorf("frame %d: status %d gas %d/%d logs %d, want %d %d/%d %d", i, g.Status, g.GasUsed.Execution, g.GasUsed.State, len(g.Logs), w.Status, w.Execution, w.State, w.Logs)
		}
	}
	if len(receipt.Logs) != len(v.Receipt.Logs) {
		t.Fatalf("%d logs", len(receipt.Logs))
	}
	for i, w := range v.Receipt.Logs {
		g := receipt.Logs[i]
		if g.Address != w.Address || common.Bytes2Hex(g.Data) != common.Bytes2Hex(w.Data) || len(g.Topics) != len(w.Topics) {
			t.Fatalf("log %d differs", i)
		}
	}
	if common.Bytes2Hex(receipt.Bloom[:]) != common.Bytes2Hex(v.Receipt.LogsBloom) {
		t.Error("logs bloom differs")
	}
	for a, w := range v.Post {
		if b := st.GetBalance(a); b.Cmp(w.Balance.ToInt()) != 0 {
			t.Errorf("%x: balance %v, want %v", a, b, w.Balance.ToInt())
		}
		if n := st.GetNonce(a); n != uint64(w.Nonce) {
			t.Errorf("%x: nonce %d, want %d", a, n, w.Nonce)
		}
		if h := st.GetCodeHash(a); h != w.CodeHash && !(w.CodeHash == (common.Hash{}) && h == types.EmptyCodeHash) {
			t.Errorf("%x: code hash %x, want %x", a, h, w.CodeHash)
		}
	}
}
