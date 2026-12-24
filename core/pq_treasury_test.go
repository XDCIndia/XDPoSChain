package core

import (
	"encoding/json"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// pqFundGenesis loads the 5150 genesis with the four treasury keys set from
// keys (a nil value drops the key) and checks the config.
func pqFundGenesis(t *testing.T, keys map[string]any) (*params.ChainConfig, error) {
	t.Helper()
	data, err := os.ReadFile("testdata/pqv06/genesis-5150.json")
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]json.RawMessage
	var config map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(strings.NewReader(string(raw["config"])))
	dec.UseNumber()
	if err := dec.Decode(&config); err != nil {
		t.Fatal(err)
	}
	for k, v := range keys {
		if v == nil {
			delete(config, k)
		} else {
			config[k] = v
		}
	}
	if raw["config"], err = json.Marshal(config); err != nil {
		t.Fatal(err)
	}
	if data, err = json.Marshal(raw); err != nil {
		t.Fatal(err)
	}
	var g Genesis
	if err := json.Unmarshal(data, &g); err != nil {
		return nil, err
	}
	cfg, _, _, err := SetupGenesisBlock(rawdb.NewMemoryDatabase(), &g)
	return cfg, err
}

// The pqDevnetTreasuryFundBlock row: H2-1 and H2+1 leave the state unchanged,
// H2 moves the amount from the treasury to the PQ frame account (total supply
// unchanged), an unfunded treasury moves nothing, the row with its keys unset
// does nothing, and the amount parses as a decimal string, a 0x hex string or a
// 64-bit JSON integer. Invalid parameters are refused as the reference does.
func TestPQDevnetTreasuryFund(t *testing.T) {
	from := common.HexToAddress("0x6b5a210e5eba2934e341a52362629865b944f49c")
	to := common.HexToAddress("0x65a9d26f5dbce1f7d40c974ca512db5372553475")
	const h2 = 28000
	amount, _ := new(big.Int).SetString("20000000000000000000000000", 10)
	keys := func(amt any) map[string]any {
		return map[string]any{"pqDevnetTreasuryFundBlock": h2, "pqDevnetTreasuryFundFrom": from.Hex(),
			"pqDevnetTreasuryFundTo": strings.ToLower(to.Hex()), "pqDevnetTreasuryFundAmount": amt}
	}
	run := func(cfg *params.ChainConfig, b uint64, have *big.Int) (*big.Int, *big.Int) {
		st := newPQV05State(t)
		st.AddBalance(from, have, 0)
		st.AddBalance(to, big.NewInt(1), 0)
		ApplyPQRegistryUpgrade(vm.NewEVM(vm.BlockContext{BlockNumber: new(big.Int).SetUint64(b), GetHash: func(uint64) common.Hash { return common.Hash{} }}, st, nil, cfg, vm.Config{}))
		return st.GetBalance(from), st.GetBalance(to)
	}
	treasury := new(big.Int).Mul(amount, big.NewInt(3))
	for _, form := range []any{"20000000000000000000000000", "0x108b2a2c28029094000000", "0X108B2A2C28029094000000"} {
		cfg, err := pqFundGenesis(t, keys(form))
		if err != nil {
			t.Fatalf("%v: %v", form, err)
		}
		for _, b := range []uint64{h2 - 1, h2 + 1} {
			if f, r := run(cfg, b, treasury); f.Cmp(treasury) != 0 || r.Int64() != 1 {
				t.Fatalf("%v: block %d moved funds", form, b)
			}
		}
		f, r := run(cfg, h2, treasury)
		if want := new(big.Int).Sub(treasury, amount); f.Cmp(want) != 0 || r.Cmp(new(big.Int).Add(amount, common.Big1)) != 0 {
			t.Fatalf("%v: at H2 from %v to %v", form, f, r)
		}
		// a treasury short by one wei pays nothing
		short := new(big.Int).Sub(amount, common.Big1)
		if f, r := run(cfg, h2, short); f.Cmp(short) != 0 || r.Int64() != 1 {
			t.Fatalf("%v: unfunded treasury paid", form)
		}
	}
	// the stored config keeps the row across a restart
	if cfg, err := pqFundGenesis(t, keys("20000000000000000000000000")); err != nil {
		t.Fatal(err)
	} else if data, err := json.Marshal(cfg); err != nil {
		t.Fatal(err)
	} else {
		var back params.ChainConfig
		if err := json.Unmarshal(data, &back); err != nil {
			t.Fatal(err)
		}
		if f, r, a, ok := back.PQDevnetTreasuryFund(big.NewInt(h2)); !ok || f != from || r != to || a.Cmp(amount) != 0 {
			t.Fatalf("stored config lost the row: %s", data)
		}
	}
	// a 64-bit JSON integer
	cfg, err := pqFundGenesis(t, keys(json.Number("1000")))
	if err != nil || cfg.PQDevnetTreasuryFundAmount.Int64() != 1000 {
		t.Fatalf("integer amount: %v", err)
	}
	// keys unset: the genesis file as shipped before the row
	cfg, err = pqFundGenesis(t, map[string]any{"pqDevnetTreasuryFundBlock": nil, "pqDevnetTreasuryFundFrom": nil, "pqDevnetTreasuryFundTo": nil, "pqDevnetTreasuryFundAmount": nil})
	if err != nil {
		t.Fatal(err)
	}
	if f, r := run(cfg, h2, treasury); f.Cmp(treasury) != 0 || r.Int64() != 1 {
		t.Fatal("funds moved with the keys unset")
	}
	// refusals
	for name, k := range map[string]map[string]any{
		"zero":          keys("0"),
		"integer > u64": keys(json.Number("20000000000000000000000000")),
		"negative":      keys("-1"),
		"bad hex":       keys("0xzz"),
		"from == to":    func() map[string]any { m := keys("1"); m["pqDevnetTreasuryFundTo"] = from.Hex(); return m }(),
		"no amount":     keys(nil),
		"no from":       func() map[string]any { m := keys("1"); m["pqDevnetTreasuryFundFrom"] = nil; return m }(),
		"no block":      func() map[string]any { m := keys("1"); m["pqDevnetTreasuryFundBlock"] = nil; return m }(),
		"block 0":       func() map[string]any { m := keys("1"); m["pqDevnetTreasuryFundBlock"] = 0; return m }(),
	} {
		if _, err := pqFundGenesis(t, k); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
