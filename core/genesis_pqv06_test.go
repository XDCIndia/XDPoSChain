package core

import (
	"encoding/json"
	"math/big"
	"os"
	"strconv"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// pqV06Net is one WP v0.5/v0.6 network: its genesis file as the fleet ships it,
// its block 0 hash, and its milestones.
type pqV06Net struct {
	id                                 string
	hash                               common.Hash
	epoch, gap                         uint64
	pq, consensus, restricted, stage4  uint64
	measured, extMeasured, sidecar, fz uint64
}

var pqV06Nets = []pqV06Net{
	{"5150", common.HexToHash("0xbddb7438e232de08906bc99f7cc3812dbe24b7ac7f718c9b4132d46a759ed127"), 90, 45, 540, 630, 720, 810, 1260, 1440, 1620, 2880},
	{"5051", common.HexToHash("0x49c4c4928a2cda5bb846c4e12b36f916812b5d81bc6247a75f8a7f5baebcb294"), 900, 450, 5400, 6300, 7200, 8100, 12600, 14400, 16200, 28800},
}

func loadPQV06Genesis(t *testing.T, id string) *Genesis {
	t.Helper()
	data, err := os.ReadFile("testdata/pqv06/genesis-" + id + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var g Genesis
	if err := json.Unmarshal(data, &g); err != nil {
		t.Fatalf("%s: %v", id, err)
	}
	return &g
}

// setupPQV06 is the config of network id as SetupGenesisBlock hydrates it.
func setupPQV06(t *testing.T, id string) *params.ChainConfig {
	t.Helper()
	cfg, _, _, err := SetupGenesisBlock(rawdb.NewMemoryDatabase(), loadPQV06Genesis(t, id))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// Both genesis files load unchanged, give the live block 0 hash and keep the
// fork numbers of their fork files.
func TestSetupGenesisBlockPQV06(t *testing.T) {
	for _, n := range pqV06Nets {
		t.Run(n.id, func(t *testing.T) {
			db := rawdb.NewMemoryDatabase()
			cfg, hash, _, err := SetupGenesisBlock(db, loadPQV06Genesis(t, n.id))
			if err != nil {
				t.Fatalf("genesis refused: %v", err)
			}
			if hash != n.hash {
				t.Fatalf("genesis hash %x, want %x", hash, n.hash)
			}
			if cfg.XDPoS.Epoch != n.epoch || cfg.XDPoS.Gap != n.gap || cfg.XDPoS.MaxMasternodesV2 != 108 {
				t.Fatalf("xdpos epoch %d gap %d max %d", cfg.XDPoS.Epoch, cfg.XDPoS.Gap, cfg.XDPoS.MaxMasternodesV2)
			}
			if !cfg.IsDynamicGasLimit(big.NewInt(1)) || cfg.IsDynamicGasLimit(big.NewInt(0)) {
				t.Fatal("dynamicGasLimitBlock is not 1")
			}
			// Every block row of the fork file is the config value.
			raw, err := os.ReadFile("testdata/pqv06/forks-" + n.id + ".json")
			if err != nil {
				t.Fatal(err)
			}
			var forks struct {
				Networks map[string]struct {
					Blocks map[string]*string `json:"blocks"`
				} `json:"networks"`
			}
			if err := json.Unmarshal(raw, &forks); err != nil {
				t.Fatal(err)
			}
			cfgJSON, _ := json.Marshal(cfg.CloneForJSON())
			var have map[string]json.RawMessage
			json.Unmarshal(cfgJSON, &have)
			for key, want := range forks.Networks["dev"].Blocks {
				got, ok := have[key]
				if want == nil {
					if ok && string(got) != "null" {
						t.Errorf("%s: have %s, want unset", key, got)
					}
					continue
				}
				if string(got) != *want {
					t.Errorf("%s: have %s, want %s", key, got, *want)
				}
			}
			// The config survives a round trip through the database.
			stored, err := rawdb.ReadChainConfig(db, hash)
			if err != nil || stored == nil || !stored.Equal(cfg) {
				t.Fatalf("stored config differs")
			}
			// A second start on the same database accepts the stored config.
			if _, _, _, err := SetupGenesisBlock(db, loadPQV06Genesis(t, n.id)); err != nil {
				t.Fatalf("restart: %v", err)
			}
		})
	}
}

// Each WP v0.5/v0.6 row switches on at its block: off at N-1, on at N and N+1.
func TestPQV06MilestoneBoundaries(t *testing.T) {
	for _, n := range pqV06Nets {
		t.Run(n.id, func(t *testing.T) {
			cfg := setupPQV06(t, n.id)
			if err := cfg.CheckConfigForkOrder(); err != nil {
				t.Fatal(err)
			}
			rows := []struct {
				name string
				at   uint64
				on   func(*big.Int) bool
			}{
				{"PQBlock", n.pq, cfg.IsPQBlock},
				{"PQFixedVerify", n.pq, cfg.IsPQFixedVerify},
				{"Stage1", n.pq, cfg.IsPQV05Stage1},
				{"PQVerify", n.pq, cfg.IsPQVerify},
				{"PQVerifyExtended", n.pq, cfg.IsPQVerifyExtended},
				{"PQConsensus", n.consensus, cfg.IsPQConsensus},
				{"Stage2", n.consensus, cfg.IsPQV05Stage2},
				{"Equivocation", n.consensus, cfg.PQV05EquivocationPolicy.ActiveAt},
				{"Stage3", n.restricted, cfg.IsPQV05Stage3},
				{"RestrictedEcrecover", n.restricted, cfg.IsRestrictedEcrecover},
				{"Stage4", n.stage4, cfg.IsPQV05Stage4},
				{"PQMeasuredGas", n.measured, cfg.IsPQMeasuredGas},
				{"PQExtendedMeasuredGas", n.extMeasured, cfg.IsPQExtendedMeasuredGas},
				{"PQV06Sidecar", n.sidecar, cfg.IsPQV06Sidecar},
				{"ECDSAFreezeBlock", n.fz, cfg.IsPQEcdsaFreezeBlock},
			}
			for _, r := range rows {
				for _, b := range []uint64{r.at - 1, r.at, r.at + 1} {
					if got, want := r.on(new(big.Int).SetUint64(b)), b >= r.at; got != want {
						t.Errorf("%s at %d: %v, want %v", r.name, b, got, want)
					}
				}
			}
			stages := []struct {
				at   uint64
				want params.PQMigrationStage
			}{
				{n.pq - 1, params.PQStageInactive}, {n.pq, params.PQStage1Registration},
				{n.consensus - 1, params.PQStage1Registration}, {n.consensus, params.PQStage2Hybrid},
				{n.restricted - 1, params.PQStage2Hybrid}, {n.restricted, params.PQStage3ECDSAFreeze},
				{n.stage4 - 1, params.PQStage3ECDSAFreeze}, {n.stage4, params.PQStage4PurePQ}, {n.stage4 + 1, params.PQStage4PurePQ},
			}
			for _, s := range stages {
				if got := cfg.Rules(new(big.Int).SetUint64(s.at)).PQStage; got != s.want {
					t.Errorf("stage at %d: %v, want %v", s.at, got, s.want)
				}
			}
			// The Stage 4 epoch is fixed at the gap block before it.
			if g := n.stage4 - n.gap; !cfg.IsPQPurePQGap(g) || cfg.IsPQPurePQGap(g-1) {
				t.Errorf("IsPQPurePQGap around %d", g)
			}
			if !cfg.PQV05EquivocationPolicy.Exclude() || cfg.PQTxBlock != nil {
				t.Errorf("equivocation %+v pqTx %v", cfg.PQV05EquivocationPolicy, cfg.PQTxBlock)
			}
			if cfg.PQRegistryUpgradeBlock.Uint64() != n.pq || cfg.PQRegistryV2UpgradeBlock.Uint64() != n.pq {
				t.Errorf("registry upgrade rows %v %v", cfg.PQRegistryUpgradeBlock, cfg.PQRegistryV2UpgradeBlock)
			}
		})
	}
}

// The fork order exemptions of a WP v0.5 chain do not leak to other chains: the
// same schedule without the stage rows, or on another chain id, is refused.
func TestPQV06ForkOrderStaysStrict(t *testing.T) {
	cfg := setupPQV06(t, "5150")
	if err := cfg.CheckConfigForkOrder(); err != nil {
		t.Fatal(err)
	}
	noStages := cfg.Clone()
	noStages.PQV05Stage1Block, noStages.PQV05Stage2Block, noStages.PQV05Stage3Block, noStages.PQV05Stage4Block = nil, nil, nil, nil
	noStages.PQEcdsaFreezeBlock = nil
	if err := noStages.CheckConfigForkOrder(); err == nil {
		t.Fatal("5150 schedule without the v0.5 stages loaded")
	}
	for _, id := range []int64{50, 51} {
		c := cfg.Clone()
		c.ChainID = big.NewInt(id)
		if err := c.CheckConfigForkOrder(); err == nil {
			t.Fatalf("schedule loaded on chain %d", id)
		}
	}
	// An exempt fork is still held to the fork it follows.
	c := cfg.Clone()
	c.TIPProportionalRewardBlock = new(big.Int).Sub(c.TIPFixedRewardBlock, common.Big1)
	if err := c.CheckConfigForkOrder(); err == nil {
		t.Fatal("tipProportionalRewardBlock below tipFixedRewardBlock loaded")
	}
}

// An unknown post-quantum row is refused instead of dropped.
func TestPQV06UnknownRowRefused(t *testing.T) {
	for _, key := range []string{"pqV05Stage5Block", "xonePqSomething", "PQFrameEcdsaFreezeBlock"} {
		var cfg params.ChainConfig
		if err := json.Unmarshal([]byte(`{"chainId":5150,"`+key+`":`+strconv.Itoa(1)+`}`), &cfg); err == nil {
			t.Errorf("%s accepted", key)
		}
	}
	var p params.ChainConfig
	if err := json.Unmarshal([]byte(`{"chainId":5150,"pqV05EquivocationPolicy":{"activationBlock":1,"penalty":"exclude","slash":true}}`), &p); err == nil {
		t.Error("unknown equivocation policy field accepted")
	}
}
