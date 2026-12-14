// Copyright (c) 2026 XDC Network

package types_test

import (
	"bytes"
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/hexutil"
	. "github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/trie"
)

type xoneFrameLive struct {
	ChainID      uint64         `json:"chainId"`
	Block        uint64         `json:"block"`
	Hash         common.Hash    `json:"hash"`
	Raw          hexutil.Bytes  `json:"raw"`
	From         common.Address `json:"from"`
	TxsRoot      common.Hash    `json:"transactionsRoot"`
	ReceiptsRoot common.Hash    `json:"receiptsRoot"`
	BlockGasUsed hexutil.Uint64 `json:"blockGasUsed"`
	Receipt      struct {
		CumulativeGasUsed hexutil.Uint64 `json:"cumulativeGasUsed"`
		GasUsed           hexutil.Uint64 `json:"gasUsed"`
		LogsBloom         Bloom          `json:"logsBloom"`
		Frames            []struct {
			Status    hexutil.Uint64 `json:"status"`
			Execution hexutil.Uint64 `json:"executionGasUsed"`
			State     hexutil.Uint64 `json:"stateGasUsed"`
			Logs      []struct {
				Address common.Address `json:"address"`
				Topics  []common.Hash  `json:"topics"`
				Data    hexutil.Bytes  `json:"data"`
			} `json:"logs"`
		} `json:"frameReceipts"`
	} `json:"receipt"`
}

func loadXOneFrameLive(t *testing.T) []xoneFrameLive {
	t.Helper()
	blob, err := os.ReadFile("testdata/xone_frame_live_5054_5055.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Cases []xoneFrameLive `json:"cases"`
	}
	if err := json.Unmarshal(blob, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Cases) != 2 {
		t.Fatalf("%d cases, want 2", len(f.Cases))
	}
	return f.Cases
}

// TestFrameTxLiveEncoding decodes the live first type 0x06 transactions of
// 5054 and 5055: the identifying hash, the re-encoding, the transactions
// root, and the receipts root of the live receipt in the 0x06 encoding.
func TestFrameTxLiveEncoding(t *testing.T) {
	for _, c := range loadXOneFrameLive(t) {
		var tx Transaction
		if err := tx.UnmarshalBinary(c.Raw); err != nil {
			t.Fatalf("%d: decode: %v", c.ChainID, err)
		}
		if tx.Type() != FrameTxType {
			t.Fatalf("%d: type %d", c.ChainID, tx.Type())
		}
		if tx.Hash() != c.Hash {
			t.Fatalf("%d: hash %x, want %x", c.ChainID, tx.Hash(), c.Hash)
		}
		enc, _ := tx.MarshalBinary()
		if !bytes.Equal(enc, c.Raw) {
			t.Fatalf("%d: re-encoding differs", c.ChainID)
		}
		if root := DeriveSha(Transactions{&tx}, trie.NewStackTrie(nil)); root != c.TxsRoot {
			t.Fatalf("%d: transactions root %x, want %x", c.ChainID, root, c.TxsRoot)
		}
		from, err := Sender(LatestSignerForChainID(new(big.Int).SetUint64(c.ChainID)), &tx)
		if err != nil || from != c.From {
			t.Fatalf("%d: sender %x %v, want %x", c.ChainID, from, err, c.From)
		}
		if _, err := Sender(LatestSignerForChainID(big.NewInt(50)), &tx); err == nil {
			t.Fatalf("%d: sender on XDC mainnet", c.ChainID)
		}
		f := tx.FrameInner()
		chk, err := f.Validate()
		if err != nil {
			t.Fatalf("%d: validate: %v", c.ChainID, err)
		}
		t.Logf("%d: intrinsic %+v standard %d max %d grant %d state %d", c.ChainID, chk.Intrinsic, chk.StandardGasLimit, chk.MaxGas, chk.ExecutionGrant, chk.StateReservation)
		payer := c.From
		r := &Receipt{Type: FrameTxType, CumulativeGasUsed: uint64(c.Receipt.CumulativeGasUsed), FramePayer: &payer}
		for _, fr := range c.Receipt.Frames {
			rc := FrameReceipt{Status: uint64(fr.Status), GasUsed: FrameGasUsed{Execution: uint64(fr.Execution), State: uint64(fr.State)}}
			for _, l := range fr.Logs {
				lg := &Log{Address: l.Address, Topics: l.Topics, Data: l.Data}
				rc.Logs = append(rc.Logs, lg)
				r.Logs = append(r.Logs, lg)
			}
			r.FrameReceipts = append(r.FrameReceipts, rc)
		}
		if root := DeriveSha(Receipts{r}, trie.NewStackTrie(nil)); root != c.ReceiptsRoot {
			t.Fatalf("%d: receipts root %x, want %x", c.ChainID, root, c.ReceiptsRoot)
		}
		if CreateBloom(Receipts{r}) != c.Receipt.LogsBloom {
			t.Fatalf("%d: bloom differs", c.ChainID)
		}
	}
}
