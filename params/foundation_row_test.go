package params

import (
	"encoding/json"
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
)

// golden-6987 (xOneRS): the wallet is the new one for a paying header number
// >= tipFoundationWalletBlock; the frame freeze needs Stage 3 or 4 and the row.
func TestFoundationWalletAtAndFrameFreezeRows(t *testing.T) {
	oldW, newW := common.HexToAddress("0x11"), common.HexToAddress("0x22")
	c := loadPQV06Config(t, pqV06Networks[0].file)
	raw, _ := json.Marshal(map[string]any{
		"tipFoundationWalletBlock": 100, "pqFrameEcdsaFreezeBlock": 20,
		"XDPoS": map[string]any{"foundationWalletAddr": oldW, "newFoundationWalletAddr": newW},
	})
	var rows ChainConfig
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	c.TIPFoundationWalletBlock, c.PQFrameEcdsaFreezeBlock = rows.TIPFoundationWalletBlock, rows.PQFrameEcdsaFreezeBlock
	c.XDPoS.FoundationWalletAddr, c.XDPoS.NewFoundationWalletAddr = rows.XDPoS.FoundationWalletAddr, rows.XDPoS.NewFoundationWalletAddr
	c.PQV05Stage3Block = big.NewInt(10)
	if c.XDPoS.NewFoundationWalletAddr == nil || *c.XDPoS.NewFoundationWalletAddr != newW {
		t.Fatal("newFoundationWalletAddr not read")
	}
	for n, want := range map[int64]common.Address{99: oldW, 100: newW, 101: newW} {
		if got := c.FoundationWalletAt(big.NewInt(n)); got != want {
			t.Errorf("wallet at %d: %v, want %v", n, got, want)
		}
	}
	if err := c.validateFoundationWallet(); err != nil {
		t.Error(err)
	}
	for _, bad := range []common.Address{{}, oldW} {
		b := c.Clone()
		bad := bad
		b.XDPoS.NewFoundationWalletAddr = &bad
		if b.validateFoundationWallet() == nil {
			t.Errorf("new wallet %v accepted", bad)
		}
	}
	none := c.Clone()
	none.TIPFoundationWalletBlock = nil
	if none.FoundationWalletAt(big.NewInt(1_000_000)) != oldW {
		t.Error("no row must keep the genesis wallet")
	}
	for n, want := range map[int64]bool{9: false, 10: false, 19: false, 20: true, 120: true} {
		if got := c.IsPQFrameEcdsaFreeze(big.NewInt(n)); got != want {
			t.Errorf("frame freeze at %d: %v, want %v", n, got, want)
		}
	}
	noStage := c.Clone()
	noStage.PQV05Stage1Block, noStage.PQV05Stage2Block, noStage.PQV05Stage3Block, noStage.PQV05Stage4Block = nil, nil, nil, nil
	if noStage.IsPQFrameEcdsaFreeze(big.NewInt(30)) {
		t.Error("the row without Stage 3 freezes nothing")
	}
}
