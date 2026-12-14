package params

import (
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
)

// profileVectorRow is a 5053 (ECDSA + Falcon-512) profile row built from the
// xOneRS vectors: Falcon key from seed 0x61, PoP for chain 5053, profile 1,
// owner 0xaa..aa (crypto/pqprofile/testdata).
func profileVectorRow(t *testing.T) *ChainConfig {
	t.Helper()
	raw, err := os.ReadFile("../crypto/pqprofile/testdata/xoners-profile-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Falcon struct {
			PK  string `json:"pk"`
			Pop string `json:"pop"`
		} `json:"falcon512"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	pk, _ := hex.DecodeString(v.Falcon.PK)
	pop, _ := hex.DecodeString(v.Falcon.Pop)
	keys := []PQProfileKey{{Address: common.HexToAddress("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), PublicKey: pk, Pop: pop}}
	return &ChainConfig{
		ChainID: big.NewInt(5053),
		XDPoS:   &XDPoSConfig{Epoch: 900, Gap: 450, V2: &V2{SwitchBlock: big.NewInt(900)}},
		XonePQProfileLab: &PQProfileLab{
			ProfileID: 1, ForkID: 0xb0b00001, Pair: "ecdsa+falcon512", TimeoutForm: "roundOnly",
			LeafRule:        PQProfileLeafRule{Kind: "fixed", Stride: 3},
			SwitchCommittee: "headView", RosterCheck: "setOnly", MissingInputs: "pendingNotCounted",
			KeysetVersion: 1, KeysetHash: ComputeProfileKeysetHash(keys), Keys: keys,
		},
	}
}

func TestProfileRowAccepted(t *testing.T) {
	c := profileVectorRow(t)
	if err := c.validatePQRows(); err != nil {
		t.Fatal(err)
	}
	if c.ProfilePair().String() != "ecdsa+falcon512" {
		t.Fatalf("pair %v", c.ProfilePair())
	}
	// Round trip through JSON keeps the row and its digest.
	enc, err := json.Marshal(c.XonePQProfileLab)
	if err != nil {
		t.Fatal(err)
	}
	var back PQProfileLab
	if err := json.Unmarshal(enc, &back); err != nil {
		t.Fatal(err)
	}
	if !c.XonePQProfileLab.equal(&back) {
		t.Fatal("JSON round trip changed the row")
	}
}

func TestProfileRowRefused(t *testing.T) {
	cases := map[string]func(c *ChainConfig){
		"unknown pair":          func(c *ChainConfig) { c.XonePQProfileLab.Pair = "ecdsa+sphincs" },
		"pair none":             func(c *ChainConfig) { c.XonePQProfileLab.Pair = "" },
		"carriedCounter leaves": func(c *ChainConfig) { c.XonePQProfileLab.LeafRule.Kind = "carriedCounter" },
		"stride 5":              func(c *ChainConfig) { c.XonePQProfileLab.LeafRule.Stride = 5 },
		"exactOrder roster":     func(c *ChainConfig) { c.XonePQProfileLab.RosterCheck = "exactOrder" },
		"timeout form":          func(c *ChainConfig) { c.XonePQProfileLab.TimeoutForm = "other" },
		"switch committee":      func(c *ChainConfig) { c.XonePQProfileLab.SwitchCommittee = "" },
		"missing inputs":        func(c *ChainConfig) { c.XonePQProfileLab.MissingInputs = "counted" },
		"keyset hash":           func(c *ChainConfig) { c.XonePQProfileLab.KeysetHash[0] ^= 1 },
		"pop of another chain":  func(c *ChainConfig) { c.ChainID = big.NewInt(5052) },
		"pop of another owner": func(c *ChainConfig) {
			k := &c.XonePQProfileLab.Keys[0]
			k.Address[0] ^= 1
			c.XonePQProfileLab.KeysetHash = ComputeProfileKeysetHash(c.XonePQProfileLab.Keys)
		},
		"no pop": func(c *ChainConfig) {
			c.XonePQProfileLab.Keys[0].Pop = nil
			c.XonePQProfileLab.KeysetHash = ComputeProfileKeysetHash(c.XonePQProfileLab.Keys)
		},
		"short public key": func(c *ChainConfig) {
			k := &c.XonePQProfileLab.Keys[0]
			k.PublicKey = k.PublicKey[:100]
			c.XonePQProfileLab.KeysetHash = ComputeProfileKeysetHash(c.XonePQProfileLab.Keys)
		},
		"leaves on falcon": func(c *ChainConfig) {
			c.XonePQProfileLab.Keys[0].Leaves = &[2]uint32{0, 9}
			c.XonePQProfileLab.KeysetHash = ComputeProfileKeysetHash(c.XonePQProfileLab.Keys)
		},
		"repeated row": func(c *ChainConfig) {
			p := c.XonePQProfileLab
			p.Keys = append(p.Keys, p.Keys[0])
			p.KeysetHash = ComputeProfileKeysetHash(p.Keys)
		},
		"empty key set": func(c *ChainConfig) {
			p := c.XonePQProfileLab
			p.Keys = nil
			p.KeysetHash = ComputeProfileKeysetHash(nil)
		},
		"with pqConsensusBlock": func(c *ChainConfig) { c.PQConsensusBlock = big.NewInt(1800) },
		"with backup switch":    func(c *ChainConfig) { c.PQBackupSwitchBlock = big.NewInt(1800) },
		"without V2":            func(c *ChainConfig) { c.XDPoS.V2 = nil },
		"next keyset version": func(c *ChainConfig) {
			p := c.XonePQProfileLab
			p.NextKeysets = []PQProfileKeyset{{KeysetVersion: 3, FromEpoch: 5, KeysetHash: p.KeysetHash, Keys: p.Keys}}
		},
		"next keyset epoch zero": func(c *ChainConfig) {
			p := c.XonePQProfileLab
			p.NextKeysets = []PQProfileKeyset{{KeysetVersion: 2, FromEpoch: 0, KeysetHash: p.KeysetHash, Keys: p.Keys}}
		},
	}
	for name, mutate := range cases {
		c := profileVectorRow(t)
		mutate(c)
		if err := c.validatePQRows(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A valid next key set (same rows, version 2) passes.
	c := profileVectorRow(t)
	p := c.XonePQProfileLab
	p.NextKeysets = []PQProfileKeyset{{KeysetVersion: 2, FromEpoch: 5, KeysetHash: p.KeysetHash, Keys: p.Keys}}
	if err := c.validatePQRows(); err != nil {
		t.Fatalf("next key set: %v", err)
	}
	if ks := p.KeysetAt(4); ks.Version != 1 {
		t.Fatalf("epoch 4 keyset %d", ks.Version)
	}
	if ks := p.KeysetAt(5); ks.Version != 2 {
		t.Fatalf("epoch 5 keyset %d", ks.Version)
	}
}

func TestProfileRowStrictJSON(t *testing.T) {
	c := profileVectorRow(t)
	enc, _ := json.Marshal(c.XonePQProfileLab)
	bad := strings.Replace(string(enc), `"profileId"`, `"extra":1,"profileId"`, 1)
	var p PQProfileLab
	if err := json.Unmarshal([]byte(bad), &p); err == nil {
		t.Fatal("unknown key accepted")
	}
	badKey := strings.Replace(string(enc), `"publicKey"`, `"leaf":1,"publicKey"`, 1)
	if err := json.Unmarshal([]byte(badKey), &p); err == nil {
		t.Fatal("unknown key in a key row accepted")
	}
}

// TestHybridConsensusAlgKnown: the hybrid pair must name a verifiable ML-DSA row.
func TestHybridConsensusAlgKnown(t *testing.T) {
	for _, pair := range []string{"ecdsa+mldsa65", "ecdsa+mldsa87"} {
		c := &ChainConfig{XonePQPolicy: &PQPolicy{Consensus: PQConsensusPolicy{Pair: pair}}}
		if err := c.validateConsensusAlg(); err != nil {
			t.Fatalf("%s: %v", pair, err)
		}
	}
}
