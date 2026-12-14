package params

import (
	"encoding/json"
	"math/big"
	"strings"
	"testing"
)

// qnet5051Forks is the fork schedule of QNet 5051, with the PQ blocks.
var qnet5051Forks = map[string]int64{
	"homesteadBlock": 1, "eip150Block": 2, "eip155Block": 3, "eip158Block": 3, "byzantiumBlock": 4,
	"tip2019Block": 1, "tipSigningBlock": 100, "tipRandomizeBlock": 200, "tipIncreaseMasternodesBlock": 300,
	"denylistBlock": 400, "tipNoHalvingMNRewardBlock": 400, "tipXDCXBlock": 400, "tipXDCXLendingBlock": 400,
	"tipXDCXCancellationFeeBlock": 400, "tipTRC21FeeBlock": 400, "constantinopleBlock": 400, "petersburgBlock": 400,
	"istanbulBlock": 400, "berlinBlock": 600, "londonBlock": 600, "mergeBlock": 600, "shanghaiBlock": 600,
	"gas50xBlock": 900, "tipXDCXMinerDisableBlock": 900, "tipXDCXReceiverDisableBlock": 1000,
	"eip1559Block": 1100, "cancunBlock": 1200, "dynamicGasLimitBlock": 1400, "gas2500xBlock": 1400,
	"tipFixedRewardBlock": 1400, "tipUpgradePenaltyBlock": 1400, "pragueBlock": 1500, "osakaBlock": 1650,
	"amsterdamBlock": 1750, "pqBlock": 1801, "tipProportionalRewardBlock": 1900, "pqConsensusBlock": 2700,
}

func qnet5051Config(t *testing.T) *ChainConfig {
	t.Helper()
	cfg := TestnetChainConfig.Clone()
	// The synthetic schedule uses chain 5051's block numbers. The V2 switch of
	// the testnet config is far later, so point it at the early switch these
	// rows sit above.
	if cfg.XDPoS != nil && cfg.XDPoS.V2 != nil {
		cfg.XDPoS.V2.SwitchBlock = big.NewInt(900)
		cfg.XDPoS.V2.SwitchEpoch = 1
	}
	cfg.ChainID = big.NewInt(5051)
	for _, field := range chainConfigForkBlockFields {
		if v, ok := qnet5051Forks[field.jsonKey]; ok {
			field.set(cfg, big.NewInt(v))
		} else {
			field.set(cfg, nil)
		}
	}
	return cfg
}

// The PQ blocks are fork fields: the 5051 schedule passes the fork order check, and
// a pqConsensusBlock or pqBlock out of place is refused.
func TestPQBlocksInForkOrder(t *testing.T) {
	cfg := qnet5051Config(t)
	if err := cfg.CheckConfigForkOrder(); err != nil {
		t.Fatalf("5051 schedule: %v", err)
	}
	bad := cfg.Clone()
	bad.PQBlock = big.NewInt(1600) // before amsterdamBlock
	if err := bad.CheckConfigForkOrder(); err == nil || !strings.Contains(err.Error(), "PQBlock") {
		t.Fatalf("pqBlock before amsterdamBlock: want a fork order error naming PQBlock, got %v", err)
	}
	bad = cfg.Clone()
	bad.PQConsensusBlock = big.NewInt(1850) // before tipProportionalRewardBlock
	if err := bad.CheckConfigForkOrder(); err == nil {
		t.Fatal("pqConsensusBlock before tipProportionalRewardBlock: want a fork order error")
	}
}

// Clone and the JSON round trip keep the PQ blocks, and a config without them stays without.
func TestPQBlocksSurviveCloneAndJSON(t *testing.T) {
	cfg := qnet5051Config(t)
	check := func(name string, got *ChainConfig) {
		t.Helper()
		if got.PQBlock == nil || got.PQBlock.Int64() != 1801 || got.PQConsensusBlock == nil || got.PQConsensusBlock.Int64() != 2700 {
			t.Fatalf("%s: pqBlock %v, pqConsensusBlock %v, want 1801 and 2700", name, got.PQBlock, got.PQConsensusBlock)
		}
	}
	check("clone", cfg.Clone())
	enc, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var back ChainConfig
	if err := json.Unmarshal(enc, &back); err != nil {
		t.Fatal(err)
	}
	check("json", &back)

	plain := TestnetChainConfig.Clone()
	if plain.PQBlock != nil || plain.PQConsensusBlock != nil {
		t.Fatalf("testnet config sets a PQ block: %v %v", plain.PQBlock, plain.PQConsensusBlock)
	}
	if got := plain.ActiveForks(big.NewInt(1 << 40)); strings.Contains(strings.Join(got, ","), "PQ") {
		t.Fatalf("PQ forks active without PQ blocks: %v", got)
	}
	active := cfg.ActiveForks(big.NewInt(2700))
	var pq []string
	for _, n := range active {
		if strings.HasPrefix(n, "PQ") {
			pq = append(pq, n)
		}
	}
	if strings.Join(pq, ",") != "PQ,PQConsensus" {
		t.Fatalf("active PQ forks at 2700: %v", pq)
	}
}
