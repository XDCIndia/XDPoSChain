package core

import (
	"encoding/json"
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// The pqDevnetTreasuryFunds list, on the spec's test vector (chain 5150
// rules): the single row at 901 and entries at 901, 903 and 905 (the last one
// short). Each entry applies once, on its block only, after the single row;
// the total supply is unchanged; a short treasury pays nothing; without the
// key nothing changes; every amount form parses and the invalid lists are
// refused.
func TestPQDevnetTreasuryFundsList(t *testing.T) {
	T := common.HexToAddress("0x6b5a210e5eba2934e341a52362629865b944f49c")
	A := common.HexToAddress("0x65a9d26f5dbce1f7d40c974ca512db5372553475")
	B := common.HexToAddress("0x1111111111111111111111111111111111111111")
	wei := func(s string) *big.Int { v, _ := new(big.Int).SetString(s, 10); return v }
	entry := func(block any, to common.Address, amount any) map[string]any {
		return map[string]any{"block": block, "from": T.Hex(), "to": to.Hex(), "amount": amount}
	}
	vector := []any{
		entry(json.Number("901"), B, json.Number("7")),
		entry(json.Number("903"), A, "70100000000000000000000000"),
		entry(json.Number("905"), A, "37000000000000000000000000000"),
	}
	single := map[string]any{"pqDevnetTreasuryFundBlock": json.Number("901"), "pqDevnetTreasuryFundFrom": T.Hex(),
		"pqDevnetTreasuryFundTo": A.Hex(), "pqDevnetTreasuryFundAmount": "20000000000000000000000000"}
	run := func(cfg *params.ChainConfig) map[uint64][3]*big.Int {
		st := newPQV05State(t)
		st.AddBalance(T, wei("37000000000000000000000000000"), 0)
		out := map[uint64][3]*big.Int{}
		for b := uint64(900); b <= 906; b++ {
			ApplyPQRegistryUpgrade(vm.NewEVM(vm.BlockContext{BlockNumber: new(big.Int).SetUint64(b), GetHash: func(uint64) common.Hash { return common.Hash{} }}, st, nil, cfg, vm.Config{}))
			out[b] = [3]*big.Int{st.GetBalance(T), st.GetBalance(A), st.GetBalance(B)}
			if !st.Exist(A) && out[b][1].Sign() != 0 || st.Exist(B) != (out[b][2].Sign() != 0) {
				t.Fatalf("block %d: account existence differs from its balance", b)
			}
		}
		return out
	}
	with := func(list any) map[string]any {
		m := map[string]any{"pqDevnetTreasuryFunds": list}
		for k, v := range single {
			m[k] = v
		}
		return m
	}
	cfg, err := pqFundGenesis(t, with(vector))
	if err != nil {
		t.Fatal(err)
	}
	got := run(cfg)
	want := map[uint64][3]string{
		900: {"37000000000000000000000000000", "0", "0"},
		901: {"36979999999999999999999999993", "20000000000000000000000000", "7"},
		902: {"36979999999999999999999999993", "20000000000000000000000000", "7"},
		903: {"36909899999999999999999999993", "90100000000000000000000000", "7"},
		904: {"36909899999999999999999999993", "90100000000000000000000000", "7"},
		905: {"36909899999999999999999999993", "90100000000000000000000000", "7"},
		906: {"36909899999999999999999999993", "90100000000000000000000000", "7"},
	}
	supply := wei("37000000000000000000000000000")
	for b, w := range want {
		for i := range w {
			if got[b][i].Cmp(wei(w[i])) != 0 {
				t.Errorf("block %d account %d: %v, want %s", b, i, got[b][i], w[i])
			}
		}
		if s := new(big.Int).Add(got[b][0], new(big.Int).Add(got[b][1], got[b][2])); s.Cmp(supply) != 0 {
			t.Errorf("block %d: supply %v", b, s)
		}
	}
	// the single row alone (no list key): the first funding as before
	cfg, err = pqFundGenesis(t, with(nil))
	if err != nil {
		t.Fatal(err)
	}
	if g := run(cfg); g[906][1].Cmp(wei("20000000000000000000000000")) != 0 || g[906][2].Sign() != 0 {
		t.Fatalf("single row alone: %v", g[906])
	}
	// the list alone, empty and absent
	for _, list := range []any{nil, []any{}} {
		cfg, err = pqFundGenesis(t, map[string]any{"pqDevnetTreasuryFunds": list})
		if err != nil {
			t.Fatal(err)
		}
		if g := run(cfg); g[906][0].Cmp(supply) != 0 {
			t.Fatalf("list %v moved funds", list)
		}
	}
	// the stored config keeps the list
	cfg, _ = pqFundGenesis(t, with(vector))
	data, _ := json.Marshal(cfg)
	var back params.ChainConfig
	if err := json.Unmarshal(data, &back); err != nil || len(back.PQDevnetTreasuryFunds) != 3 || back.PQDevnetTreasuryFunds[1].Amount.Cmp(wei("70100000000000000000000000")) != 0 {
		t.Fatalf("stored config lost the list: %v %s", err, data)
	}
	// amount forms
	for _, amount := range []any{"70100000000000000000000000", "0x39fc409d53ea44fc800000", "0x39FC409D53EA44FC800000"} {
		cfg, err := pqFundGenesis(t, map[string]any{"pqDevnetTreasuryFunds": []any{entry(json.Number("40000"), A, amount)}})
		if err != nil || cfg.PQDevnetTreasuryFunds[0].Amount.Cmp(wei("70100000000000000000000000")) != 0 {
			t.Fatalf("amount %v: %v", amount, err)
		}
	}
	if cfg, err := pqFundGenesis(t, map[string]any{"pqDevnetTreasuryFunds": []any{entry(json.Number("40000"), A, json.Number("7"))}}); err != nil || cfg.PQDevnetTreasuryFunds[0].Amount.Int64() != 7 {
		t.Fatalf("integer amount: %v", err)
	}
	// refusals
	extra := entry(json.Number("40000"), A, "1")
	extra["x"] = 1
	noTo := entry(json.Number("40000"), A, "1")
	delete(noTo, "to")
	upper := entry(json.Number("40000"), A, "1")
	delete(upper, "block")
	upper["Block"] = json.Number("40000")
	for name, list := range map[string]any{
		"block 0":      []any{entry(json.Number("0"), A, "1")},
		"amount 0":     []any{entry(json.Number("40000"), A, "0")},
		"amount -1":    []any{entry(json.Number("40000"), A, "-1")},
		"amount 1.5":   []any{entry(json.Number("40000"), A, json.Number("1.5"))},
		"not sorted":   []any{entry(json.Number("40001"), A, "1"), entry(json.Number("40000"), A, "1")},
		"duplicate":    []any{entry(json.Number("40000"), A, "1"), entry(json.Number("40000"), A, "1")},
		"from == to":   []any{entry(json.Number("40000"), T, "1")},
		"missing to":   []any{noTo},
		"extra field":  []any{extra},
		"field case":   []any{upper},
		"string block": []any{entry("40000", A, "1")},
		"not object":   []any{"x"},
		"not array":    entry(json.Number("40000"), A, "1"),
	} {
		if _, err := pqFundGenesis(t, map[string]any{"pqDevnetTreasuryFunds": list}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
