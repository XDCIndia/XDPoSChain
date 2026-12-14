// Copyright (c) 2026 XDC Network

package params

import (
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
)

// falcon1024VectorRow is a Falcon-1024 lab profile row built from the xOneRS
// vectors (crypto/pqprofile/testdata/xoners-falcon1024-vectors.json): key from
// seed 0x63, proof of possession for chain 5061, profile 1, owner 0xaa..aa.
func falcon1024VectorRow(t *testing.T) *ChainConfig {
	t.Helper()
	raw, err := os.ReadFile("../crypto/pqprofile/testdata/xoners-falcon1024-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Falcon struct {
			PK  string `json:"pk"`
			Pop string `json:"pop"`
		} `json:"falcon1024"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	pk, _ := hex.DecodeString(v.Falcon.PK)
	pop, _ := hex.DecodeString(v.Falcon.Pop)
	keys := []PQProfileKey{{Address: common.HexToAddress("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), PublicKey: pk, Pop: pop}}
	return &ChainConfig{
		ChainID: big.NewInt(5061),
		XDPoS:   &XDPoSConfig{Epoch: 900, Gap: 450, V2: &V2{SwitchBlock: big.NewInt(0)}},
		XonePQProfileLab: &PQProfileLab{
			ProfileID: 1, ForkID: 1, Pair: "ecdsa+falcon1024", TimeoutForm: "roundOnly",
			LeafRule:        PQProfileLeafRule{Kind: "fixed", Stride: 3},
			SwitchCommittee: "headView", RosterCheck: "setOnly", MissingInputs: "pendingNotCounted",
			KeysetVersion: 1, KeysetHash: ComputeProfileKeysetHash(keys), Keys: keys,
		},
	}
}

func TestFalcon1024ProfileRowAccepted(t *testing.T) {
	c := falcon1024VectorRow(t)
	if err := c.validatePQRows(); err != nil {
		t.Fatal(err)
	}
	if c.ProfilePair().String() != "ecdsa+falcon1024" {
		t.Fatalf("pair %v", c.ProfilePair())
	}
}

func TestFalcon1024ProfileRowRefused(t *testing.T) {
	cases := map[string]func(c *ChainConfig){
		"pop of another chain": func(c *ChainConfig) { c.ChainID = big.NewInt(5053) },
		"named falcon512":      func(c *ChainConfig) { c.XonePQProfileLab.Pair = "ecdsa+falcon512" },
		"no pop": func(c *ChainConfig) {
			c.XonePQProfileLab.Keys[0].Pop = nil
			c.XonePQProfileLab.KeysetHash = ComputeProfileKeysetHash(c.XonePQProfileLab.Keys)
		},
		"flipped pop": func(c *ChainConfig) {
			c.XonePQProfileLab.Keys[0].Pop[100] ^= 1
			c.XonePQProfileLab.KeysetHash = ComputeProfileKeysetHash(c.XonePQProfileLab.Keys)
		},
	}
	for name, f := range cases {
		c := falcon1024VectorRow(t)
		f(c)
		if err := c.validatePQRows(); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}
