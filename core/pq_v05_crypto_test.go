// Copyright (c) 2026 XDC Network

package core

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/tracing"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// loadPQV05Genesis reads a network's own genesis file (testdata/pqv06, copied
// from the network's nodes, never edited).
func loadPQV05Genesis(t *testing.T, chain string) *Genesis {
	t.Helper()
	data, err := os.ReadFile("testdata/pqv06/genesis-" + chain + ".json")
	if err != nil {
		t.Fatal(err)
	}
	g := new(Genesis)
	if err := g.UnmarshalJSON(data); err != nil {
		t.Fatal(err)
	}
	return g
}

func TestPQRegistryRuntimeHashes(t *testing.T) {
	decodeRuntime := func(s string) []byte {
		b, err := hex.DecodeString(strings.TrimSpace(s))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, c := range []struct {
		hex, sha string
		size     int
	}{
		{pqRegistryV1Hex, "d0f94f90f8573bd58c0a69d04aaf15c790cecb58ea4da25269fe3514311ee30a", 18938},
		{pqRegistryV2LegacyHex, "891c502ea746044f91ca69a19e76eab28a4a29d4cdaec4a3eee08540918a1d75", 19102},
		{pqRegistryV06Hex, "6ea03f04704ba4dd216399db5be92bbd7abd0e174835be722bf0fef584a66497", 22267},
	} {
		sum := sha256.Sum256([]byte(c.hex))
		if hex.EncodeToString(sum[:]) != c.sha || len(decodeRuntime(c.hex)) != c.size {
			t.Errorf("runtime %d: sha256 %x, %d bytes", c.size, sum, len(decodeRuntime(c.hex)))
		}
	}
	if crypto.Keccak256Hash(decodeRuntime(pqRegistryV06Hex)).Hex() != "0xbe312cedfc41afc81ac6a5f9ec5103663f338fb2f95f24d1a327021ba3c3ef7e" {
		t.Error("v0.6 code hash")
	}
}

func TestPQRegistryUpgradeCodeBoundaries(t *testing.T) {
	fresh := func() common.Hash { return common.Hash{1} }
	for chain, at := range map[string]int64{"5150": 540, "5051": 5400} {
		g := loadPQV05Genesis(t, chain)
		for _, n := range []int64{at - 1, at, at + 1} {
			code := PQRegistryUpgradeCode(g.Config, big.NewInt(n), fresh)
			if want := n == at; (len(code) == 22267) != want || (code == nil) == want {
				t.Fatalf("%s@%d: %d bytes", chain, n, len(code))
			}
		}
		if code := PQRegistryUpgradeCode(g.Config, big.NewInt(at), func() common.Hash { return pqHistoricalQNet5051Genesis }); len(code) != 19102 {
			t.Fatalf("%s: historical genesis gets %d bytes", chain, len(code))
		}
	}
	// Rows on different blocks: v1, then v0.6. Block 0 never upgrades.
	cfg := &params.ChainConfig{PQRegistryUpgradeBlock: big.NewInt(10), PQRegistryV2UpgradeBlock: big.NewInt(20)}
	if len(PQRegistryUpgradeCode(cfg, big.NewInt(10), nil)) != 18938 || len(PQRegistryUpgradeCode(cfg, big.NewInt(20), nil)) != 22267 ||
		PQRegistryUpgradeCode(cfg, big.NewInt(0), nil) != nil || PQRegistryUpgradeCode(params.TestXDPoSMockChainConfig, big.NewInt(20), nil) != nil {
		t.Fatal("upgrade rows")
	}
}

// TestPQRegistryUpgradeKeepsAccount runs the block hook on the 5051 genesis
// registry: the code changes, storage, nonce and balance stay.
func TestPQRegistryUpgradeKeepsAccount(t *testing.T) {
	g := loadPQV05Genesis(t, "5051")
	acct, ok := g.Alloc[PQV05RegistryAddress]
	if !ok || len(acct.Code) != 19102 {
		t.Fatalf("5051 genesis registry: %v %d", ok, len(acct.Code))
	}
	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	statedb.SetCode(PQV05RegistryAddress, acct.Code)
	statedb.SetNonce(PQV05RegistryAddress, acct.Nonce, tracing.NonceChangeUnspecified)
	statedb.AddBalance(PQV05RegistryAddress, big.NewInt(7), tracing.BalanceChangeUnspecified)
	for k, v := range acct.Storage {
		statedb.SetState(PQV05RegistryAddress, k, v)
	}
	for _, n := range []int64{5399, 5400, 5401} {
		ctx := vm.BlockContext{BlockNumber: big.NewInt(n), GetHash: func(uint64) common.Hash { return common.Hash{2} }}
		ApplyPQRegistryUpgrade(vm.NewEVM(ctx, statedb, nil, g.Config, vm.Config{}))
		want := 19102
		if n >= 5400 {
			want = 22267
		}
		if got := len(statedb.GetCode(PQV05RegistryAddress)); got != want {
			t.Fatalf("%d: %d bytes", n, got)
		}
	}
	if statedb.GetNonce(PQV05RegistryAddress) != acct.Nonce || statedb.GetBalance(PQV05RegistryAddress).Int64() != 7 {
		t.Fatal("nonce or balance changed")
	}
	for k, v := range acct.Storage {
		if statedb.GetState(PQV05RegistryAddress, k) != v {
			t.Fatalf("slot %x changed", k)
		}
	}
}

func TestPQV05ECDSAFreeze(t *testing.T) {
	key, _ := crypto.GenerateKey()
	from := crypto.PubkeyToAddress(key.PublicKey)
	other := common.HexToAddress("0x1234")
	transfer := types.NewTx(&types.LegacyTx{To: &other, Gas: 21000, GasPrice: big.NewInt(1)})
	setCode := types.NewTx(&types.SetCodeTx{To: other, Gas: 21000})
	sign := types.NewTx(&types.LegacyTx{To: &common.BlockSignersBinary, Gas: 21000, GasPrice: big.NewInt(1)})
	pq := types.NewTx(&types.PQTx{To: &other, Gas: 21000})

	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	frozen := func(c *params.ChainConfig, n int64, tx *types.Transaction, block bool) bool {
		num := big.NewInt(n)
		freeze := c.IsPQV05Stage3(num)
		if block {
			freeze = c.IsPQEcdsaFreezeBlock(num)
			err := PQRefusesClassical(c, num, statedb, tx, from)
			if (err != nil) != errors.Is(err, ErrECDSAFrozen) {
				t.Fatalf("unexpected refusal: %v", err)
			}
			return err != nil
		}
		return errors.Is(pqECDSAFrozen(freeze, c, num, statedb, tx, from), ErrECDSAFrozen)
	}
	for chain, b := range map[string][2]int64{"5150": {720, 2880}, "5051": {7200, 28800}} {
		c := loadPQV05Genesis(t, chain).Config
		stage3, freezeBlk := b[0], b[1]
		for _, n := range []int64{stage3 - 1, stage3, stage3 + 1} {
			if got := frozen(c, n, transfer, false); got != (n >= stage3) {
				t.Fatalf("%s@%d pool: frozen %v", chain, n, got)
			}
			if frozen(c, n, transfer, true) {
				t.Fatalf("%s@%d: block frozen before pqEcdsaFreezeBlock", chain, n)
			}
		}
		for _, n := range []int64{freezeBlk - 1, freezeBlk, freezeBlk + 1} {
			want := n >= freezeBlk
			if got := frozen(c, n, transfer, true); got != want {
				t.Fatalf("%s@%d block: legacy frozen %v", chain, n, got)
			}
			if got := frozen(c, n, setCode, true); got != want {
				t.Fatalf("%s@%d block: 0x04 frozen %v", chain, n, got)
			}
			if frozen(c, n, pq, true) {
				t.Fatalf("%s@%d: type 0x50 frozen", chain, n)
			}
			// A sign transaction passes only from an 0x88 candidate.
			if got := frozen(c, n, sign, true); got != want {
				t.Fatalf("%s@%d: sign tx of a non-candidate frozen %v", chain, n, got)
			}
		}
	}
	statedb.SetState(common.MasternodeVotingSMCBinary, pqCandidateOwnerSlot(from), common.BytesToHash(other.Bytes()))
	c := loadPQV05Genesis(t, "5150").Config
	if frozen(c, 2880, sign, true) || frozen(c, 2880, sign, false) {
		t.Fatal("candidate sign tx frozen")
	}
	// Chains with no v0.5 rows never freeze.
	if frozen(params.TestXDPoSMockChainConfig, 1_000_000, transfer, true) {
		t.Fatal("freeze on a chain with no v0.5 rows")
	}
}
