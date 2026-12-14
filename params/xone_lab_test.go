package params

import (
	"errors"
	"math/big"
	"testing"
)

// xoneLabConfig is the fork schedule of the xOne lab genesis files (5051 to
// 5059): the standard forks sit at block 600 while TIPTRC21FeeBlock is at 400.
func xoneLabConfig(t *testing.T, chainID int64) *ChainConfig {
	t.Helper()
	cfg := qnet5051Config(t)
	cfg.ChainID = big.NewInt(chainID)
	cfg.ConstantinopleBlock = big.NewInt(600)
	cfg.PetersburgBlock = big.NewInt(600)
	cfg.IstanbulBlock = big.NewInt(600)
	cfg.TIPTRC21FeeBlock = big.NewInt(400)
	return cfg
}

func TestXOneLabChainIDs(t *testing.T) {
	for id := int64(5051); id <= 5059; id++ {
		if !IsXOneLabChainID(big.NewInt(id)) {
			t.Errorf("chain %d: want an xOne lab chain", id)
		}
	}
	for _, id := range []int64{0, 1, 50, 51, 551, 2040, 5050, 5060, 5151} {
		if IsXOneLabChainID(big.NewInt(id)) {
			t.Errorf("chain %d: must not be an xOne lab chain", id)
		}
	}
	if IsXOneLabChainID(nil) {
		t.Error("nil chain id must not be an xOne lab chain")
	}
}

// The lab schedule (Istanbul 600, TIPTRC21Fee 400) passes on 5051 to 5059 only.
func TestXOneLabForkOrderScopedToLabChains(t *testing.T) {
	for id := int64(5051); id <= 5059; id++ {
		if err := xoneLabConfig(t, id).CheckConfigForkOrder(); err != nil {
			t.Errorf("chain %d: %v", id, err)
		}
	}
	// the Falcon-1024 lab chain shares the exemption, and is not an IsXOneLabChainID chain
	if err := xoneLabConfig(t, 5061).CheckConfigForkOrder(); err != nil {
		t.Errorf("chain 5061: %v", err)
	}
	if IsXOneLabChainID(big.NewInt(5061)) || !IsXOneFalcon1024LabChainID(big.NewInt(5061)) || IsXOneFalcon1024LabChainID(big.NewInt(5060)) || IsXOneFalcon1024LabChainID(nil) {
		t.Error("5061 is the Falcon-1024 lab chain only")
	}
	for _, id := range []int64{50, 51, 551, 2040, 5050, 5060, 5062, 5151} {
		err := xoneLabConfig(t, id).CheckConfigForkOrder()
		if !errors.Is(err, ErrWrongForkSwitchOrder) {
			t.Errorf("chain %d: want ErrWrongForkSwitchOrder, got %v", id, err)
		}
	}
	// Mainnet and Apothem built-in configs are untouched.
	for name, cfg := range map[string]*ChainConfig{"mainnet": XDCMainnetChainConfig, "apothem": TestnetChainConfig} {
		if err := cfg.CheckConfigForkOrder(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The lab exemption is only for the standard forks. TIPTRC21FeeBlock still has
// to follow the XDC forks before it and precede Gas50xBlock.
func TestXOneLabTRC21FeeStillOrderedAgainstXDCForks(t *testing.T) {
	cfg := xoneLabConfig(t, 5052)
	cfg.TIPTRC21FeeBlock = big.NewInt(300) // before TIPXDCXCancellationFeeBlock 400
	if err := cfg.CheckConfigForkOrder(); !errors.Is(err, ErrWrongForkSwitchOrder) {
		t.Errorf("TIPTRC21FeeBlock before TIPXDCXCancellationFeeBlock: want ErrWrongForkSwitchOrder, got %v", err)
	}
	cfg = xoneLabConfig(t, 5052)
	cfg.TIPTRC21FeeBlock = big.NewInt(950) // after Gas50xBlock 900
	if err := cfg.CheckConfigForkOrder(); !errors.Is(err, ErrWrongForkSwitchOrder) {
		t.Errorf("TIPTRC21FeeBlock after Gas50xBlock: want ErrWrongForkSwitchOrder, got %v", err)
	}
	// Other disorder on a lab chain is still refused.
	cfg = xoneLabConfig(t, 5052)
	cfg.BerlinBlock = big.NewInt(500) // before IstanbulBlock 600
	if err := cfg.CheckConfigForkOrder(); !errors.Is(err, ErrWrongForkSwitchOrder) {
		t.Errorf("BerlinBlock before IstanbulBlock: want ErrWrongForkSwitchOrder, got %v", err)
	}
}

// The 5051 genesis declares no system contract addresses and no masternode cap;
// its backfill source supplies the values 5052 to 5059 get from the custom
// network backfill.
func TestQNet5051BackfillSystemContracts(t *testing.T) {
	src := QNet5051BackfillConfig
	for name, pair := range map[string][2]string{
		"TRC21IssuerSMC":         {src.TRC21IssuerSMC.Hex(), LocalnetChainConfig.TRC21IssuerSMC.Hex()},
		"XDCXListingSMC":         {src.XDCXListingSMC.Hex(), LocalnetChainConfig.XDCXListingSMC.Hex()},
		"RelayerRegistrationSMC": {src.RelayerRegistrationSMC.Hex(), LocalnetChainConfig.RelayerRegistrationSMC.Hex()},
		"LendingRegistrationSMC": {src.LendingRegistrationSMC.Hex(), LocalnetChainConfig.LendingRegistrationSMC.Hex()},
	} {
		if pair[0] != pair[1] || src.TRC21IssuerSMC.IsZero() {
			t.Errorf("%s: backfill %s, want %s", name, pair[0], pair[1])
		}
	}
	if src.XDPoS == nil || src.XDPoS.MaxMasternodesV2 != 108 {
		t.Errorf("backfill XDPoS %v, want MaxMasternodesV2 108", src.XDPoS)
	}
}
