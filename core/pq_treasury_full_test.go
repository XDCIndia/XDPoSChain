package core

import (
	"encoding/json"
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
)

// Chain 5150 block 135: a pqDevnetTreasuryFunds entry pays the whole treasury
// balance. The treasury is then empty and, under EIP-158, deleted at the end
// of the block (reference: xOneRS), so the root is that of a state holding
// only the payee.
func TestPQDevnetTreasuryFundFullBalanceDeletesTreasury(t *testing.T) {
	T := common.HexToAddress("0x6b5a210e5eba2934e341a52362629865b944f49c")
	A := common.HexToAddress("0xca69057ab974c775899f52d66682b386f2bba7a3")
	amount, _ := new(big.Int).SetString("37460000000000000000000000000", 10)
	cfg, err := pqFundGenesis(t, map[string]any{
		"pqDevnetTreasuryFundBlock": nil, "pqDevnetTreasuryFundFrom": nil, "pqDevnetTreasuryFundTo": nil, "pqDevnetTreasuryFundAmount": nil,
		"pqDevnetTreasuryFunds": []any{map[string]any{"block": json.Number("135"), "from": T.Hex(), "to": A.Hex(), "amount": amount.String()}},
	})
	if err != nil {
		t.Fatal(err)
	}
	st := newPQV05State(t)
	st.AddBalance(T, amount, 0)
	st.IntermediateRoot(true)
	ApplyPQRegistryUpgrade(vm.NewEVM(vm.BlockContext{BlockNumber: big.NewInt(135), GetHash: func(uint64) common.Hash { return common.Hash{} }}, st, nil, cfg, vm.Config{}))
	root := st.IntermediateRoot(cfg.IsEIP158(big.NewInt(135)))

	want := newPQV05State(t)
	want.AddBalance(A, amount, 0)
	if st.Exist(T) || root != want.IntermediateRoot(true) {
		t.Fatalf("treasury exists %v, root %x, want %x", st.Exist(T), root, want.IntermediateRoot(true))
	}
}
