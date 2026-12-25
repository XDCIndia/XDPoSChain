// Copyright (c) 2026 XDC Network

package params

import (
	"encoding/json"
	"math/big"
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestPQV06SealProofAndLeanSigRows: pqV06SealProofBlock and pqLeanSigV06Block
// load from the genesis config (xOneRS custom_genesis
// pq_leansig_v06_row_parses_needs_extended_verify_and_defaults_to_never), are
// active from their block, are printed in the startup schedule, and the
// leanSig row needs pqVerifyExtendedBlock at or before it.
func TestPQV06SealProofAndLeanSigRows(t *testing.T) {
	base := loadPQV06Config(t, pqV06Networks[0].file)
	if base.PQV06SealProofBlock != nil || base.PQLeanSigV06Block != nil {
		t.Fatal("rows set without their keys")
	}
	raw, err := os.ReadFile(pqV06Networks[0].file)
	if err != nil {
		t.Fatal(err)
	}
	var g struct {
		Config map[string]any `json:"config"`
	}
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatal(err)
	}
	g.Config["pqV06SealProofBlock"], g.Config["pqLeanSigV06Block"] = 172800, 174600
	withRows, _ := json.Marshal(g.Config)
	var c ChainConfig
	if err := json.Unmarshal(withRows, &c); err != nil {
		t.Fatal(err)
	}
	if err := c.validatePQRows(); err != nil {
		t.Fatal(err)
	}
	if c.PQV06SealProofBlock.Uint64() != 172800 || c.PQLeanSigV06Block.Uint64() != 174600 {
		t.Fatalf("rows %v %v", c.PQV06SealProofBlock, c.PQLeanSigV06Block)
	}
	for _, d := range []int64{-1, 0, 1} {
		on := d >= 0
		if got := c.IsPQV06SealProof(big.NewInt(172800 + d)); got != on {
			t.Errorf("seal proof at 172800%+d: %v", d, got)
		}
		if got := c.Rules(big.NewInt(174600 + d)).IsPQLeanSigV06; got != on {
			t.Errorf("leanSig at 174600%+d: %v", d, got)
		}
		if got := c.IsPQLeanSigV06Block(big.NewInt(174600 + d)); got != (d == 0) {
			t.Errorf("leanSig registry block at 174600%+d: %v", d, got)
		}
		if base.IsPQV06SealProof(big.NewInt(172800+d)) || base.Rules(big.NewInt(174600+d)).IsPQLeanSigV06 {
			t.Error("row active without its key")
		}
	}
	for _, re := range []string{`pqV06SealProofBlock:\s+172800`, `pqLeanSigV06Block:\s+174600`} {
		if !regexp.MustCompile(re).MatchString(c.Description()) {
			t.Errorf("startup schedule lacks %s:\n%s", re, c.Description())
		}
	}
	if !regexp.MustCompile(`pqV06SealProofBlock:\s+<nil>\s+-\s+pqLeanSigV06Block:\s+<nil>`).MatchString(base.Description()) {
		t.Errorf("startup schedule without the rows:\n%s", base.Description())
	}
	refused := func(name string, mutate func(*ChainConfig), want string) {
		t.Helper()
		m := c.Clone()
		mutate(m)
		if err := m.validatePQRows(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", name, err, want)
		}
	}
	refused("leanSig before extended verify", func(m *ChainConfig) { m.PQVerifyExtendedBlock = big.NewInt(174601) }, "pqLeanSigV06Block")
	refused("leanSig without extended verify", func(m *ChainConfig) { m.PQVerifyExtendedBlock = nil }, "pqVerifyExtendedBlock")
	refused("zero seal proof row", func(m *ChainConfig) { m.PQV06SealProofBlock = new(big.Int) }, "pqV06SealProofBlock")
	refused("zero leanSig row", func(m *ChainConfig) { m.PQLeanSigV06Block = new(big.Int) }, "pqLeanSigV06Block")
	if err := json.Unmarshal([]byte(`{"pqLeanSigV06Block":"174600"}`), new(ChainConfig)); err == nil {
		t.Error("string row accepted")
	}
	// A row ahead of the head is a schedule change; a passed row cannot move.
	if err := base.CheckCompatible(&c, 172000); err != nil {
		t.Errorf("rows ahead of the head refused: %v", err)
	}
	if err := base.CheckCompatible(&c, 172800); err == nil {
		t.Error("seal proof row at the head accepted")
	}
}
