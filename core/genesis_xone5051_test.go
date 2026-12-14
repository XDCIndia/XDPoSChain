package core

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// The operator genesis of chain 5051 must load on the lab path and yield the
// live block 0 hash. Before the xOne lab fork order and backfill rules it was
// refused with "missing fork switch: TRC21IssuerSMC".
func TestSetupGenesisBlockXOneQNet5051(t *testing.T) {
	data, err := os.ReadFile("../consensus/XDPoS/engines/engine_v2/testdata/qnet5051-genesis.json")
	if err != nil {
		t.Fatal(err)
	}
	var genesis Genesis
	if err := json.Unmarshal(data, &genesis); err != nil {
		t.Fatal(err)
	}
	db := rawdb.NewMemoryDatabase()
	cfg, hash, _, err := SetupGenesisBlock(db, &genesis)
	if err != nil {
		t.Fatalf("5051 genesis refused: %v", err)
	}
	if hash != params.QNet5051GenesisHash {
		t.Fatalf("genesis hash %x, want %x", hash, params.QNet5051GenesisHash)
	}
	if cfg.TRC21IssuerSMC.IsZero() || cfg.XDPoS == nil || cfg.XDPoS.MaxMasternodesV2 != 108 {
		t.Fatalf("5051 config not backfilled: trc21 %x xdpos %v", cfg.TRC21IssuerSMC, cfg.XDPoS)
	}
}
