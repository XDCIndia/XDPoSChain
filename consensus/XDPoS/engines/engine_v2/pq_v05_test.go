// Copyright (c) 2026 XDC Network

package engine_v2

import (
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/params"
)

func v05Engine(t *testing.T, chain string) *XDPoS_v2 {
	t.Helper()
	raw, err := os.ReadFile("../../../../core/testdata/pqv05/genesis-" + chain + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var g struct {
		Config *params.ChainConfig `json:"config"`
	}
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatal(err)
	}
	return &XDPoS_v2{chainConfig: g.Config, config: g.Config.XDPoS}
}

func TestV05StageBoundaries(t *testing.T) {
	for chain, s4 := range map[string]uint64{"5150": 810, "5051": 8100} {
		x := v05Engine(t, chain)
		gap := x.config.Gap
		for _, n := range []uint64{s4 - 1, s4, s4 + 1} {
			if got := x.pqPureSeal(new(big.Int).SetUint64(n)); got != (n >= s4) {
				t.Fatalf("%s seal@%d: pure %v", chain, n, got)
			}
			// The certificates of the epoch fixed at gap block g switch at g + Gap.
			if got := x.pqPureGap(n - gap); got != (n >= s4) {
				t.Fatalf("%s gap@%d: pure %v", chain, n-gap, got)
			}
		}
		// Keys come from the PQRegistry at 0x...009b.
		var read []common.Address
		x.roleKeyEntries(func(a common.Address, _ common.Hash) common.Hash { read = append(read, a); return common.Hash{} }, []common.Address{{1}}, pqRoleVote, 1)
		if len(read) == 0 || read[0] != pqV05Registry {
			t.Fatalf("%s: keys read from %v", chain, read)
		}
	}
	// A lab chain keeps the role-key registry and has no Stage 4.
	lab := &XDPoS_v2{chainConfig: &params.ChainConfig{ChainID: big.NewInt(5056), PQConsensusBlock: big.NewInt(900)}, config: &params.XDPoSConfig{Epoch: 900, Gap: 450}}
	var read []common.Address
	lab.roleKeyEntries(func(a common.Address, _ common.Hash) common.Hash { read = append(read, a); return common.Hash{} }, []common.Address{{1}}, pqRoleVote, 1)
	if len(read) == 0 || read[0] != pqRoleRegistry || lab.pqPureGap(1<<40) || lab.pqPureSeal(big.NewInt(1<<40)) {
		t.Fatalf("lab chain: keys from %v", read)
	}
}
