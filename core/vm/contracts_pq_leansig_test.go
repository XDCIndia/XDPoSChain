// Copyright (c) 2026 XDC Network

package vm

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// TestPQVerifyLeanSigRow is xOneRS
// pq_leansig_0017::precompile_0101_accepts_0x0017_only_from_the_leansig_row:
// before pqLeanSigV06Block (and with no row) the upstream leanSig signature is
// a flat 5,000-gas reject; from the row it verifies at 50,000 + 6 per message
// word, and a tampered one returns 0 at the same gas.
func TestPQVerifyLeanSigRow(t *testing.T) {
	raw, err := os.ReadFile("../../crypto/pqsig/leansig/testdata/leansig_0017.json")
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		PublicKey string `json:"public_key"`
		Vectors   []struct {
			Leaf      uint32 `json:"leaf"`
			Message   string `json:"message"`
			Signature string `json:"signature"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	pk, _ := hex.DecodeString(d.PublicKey)
	msg, _ := hex.DecodeString(d.Vectors[0].Message)
	ssz, _ := hex.DecodeString(d.Vectors[0].Signature)
	sig := append(binary.LittleEndian.AppendUint32(nil, d.Vectors[0].Leaf), ssz...)
	good := pqVerifyInput(0x0017, pk, msg, sig)
	if len(good) != 2880 || crypto.Keccak256Hash(good).Hex() != "0x9a471425f2426e696f6a3f3445b85273d247428bbce8d807200d2f75c542310f" {
		t.Fatalf("golden calldata: %d bytes, %x", len(good), crypto.Keccak256(good))
	}
	tampered := append([]byte{}, sig...)
	tampered[100] ^= 1
	bad := pqVerifyInput(0x0017, pk, msg, tampered)

	const row = 60_000
	live := loadPQV05Config(t, "5150") // no leanSig row
	cfg := live.Clone()
	cfg.PQLeanSigV06Block = big.NewInt(row)
	for _, c := range []struct {
		cfg      *params.ChainConfig
		n        int64
		in       []byte
		gas      uint64
		accepted byte
	}{
		{cfg, row - 1, good, 5_000, 0},
		{live, row, good, 5_000, 0},
		{live, 10 * row, good, 5_000, 0},
		{cfg, row, good, 50_006, 1},
		{cfg, row + 1, good, 50_006, 1},
		{cfg, row + 1, bad, 50_006, 0},
	} {
		p, ok := activePrecompiledContracts(rulesAt(c.cfg, c.n))[pqGenericVerifyAddr]
		if !ok {
			t.Fatalf("no 0x0101 at %d", c.n)
		}
		out, err := p.Run(c.in)
		if err != nil || len(out) != 32 {
			t.Fatalf("run at %d: %v", c.n, err)
		}
		if gas := p.RequiredGas(c.in); gas != c.gas || out[31] != c.accepted {
			t.Errorf("block %d row %v: gas %d out %d, want %d %d", c.n, c.cfg.PQLeanSigV06Block, gas, out[31], c.gas, c.accepted)
		}
	}
}
