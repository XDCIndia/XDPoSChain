// Copyright (c) 2026 XDC Network

package core

import (
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
)

// TestPQRegistryLeanSigRuntimeAtRow is xOneRS pq_registry_upgrade_fork (leanSig
// row): at pqLeanSigV06Block the code of 0x…009b becomes the 22,282-byte
// leanSig runtime with storage, balance and nonce kept; at N-1 and N+1 (and
// with no row) the v0.6 runtime stays.
func TestPQRegistryLeanSigRuntimeAtRow(t *testing.T) {
	const want = "0x3697d71173751015dd1af9e300ba43a478f411a751dc388bc5ed4280c718013f"
	if code := mustRegistryHex(pqRegistryLeanSigHex); len(code) != 22282 || crypto.Keccak256Hash(code).Hex() != want {
		t.Fatalf("leanSig runtime %d bytes, hash %x", len(code), crypto.Keccak256Hash(code))
	}
	live := setupPQV06(t, "5150")
	const row = 174_600
	cfg := live.Clone()
	cfg.PQLeanSigV06Block = big.NewInt(row)
	v06 := pqRegistryCode(true, common.Hash{})
	slot := common.BigToHash(big.NewInt(77))
	for _, c := range []struct {
		n       int64
		row     bool
		leanSig bool
	}{{row - 1, true, false}, {row, true, true}, {row + 1, true, false}, {row, false, false}} {
		st := newPQV05State(t)
		st.SetCode(PQV05RegistryAddress, v06)
		st.SetNonce(PQV05RegistryAddress, 1, 0)
		st.AddBalance(PQV05RegistryAddress, big.NewInt(42), 0)
		st.SetState(PQV05RegistryAddress, slot, common.HexToHash("0x1234"))
		c2 := live
		if c.row {
			c2 = cfg
		}
		ctx := vm.BlockContext{BlockNumber: big.NewInt(c.n), GetHash: func(uint64) common.Hash { return common.Hash{} }}
		ApplyPQRegistryUpgrade(vm.NewEVM(ctx, st, nil, c2, vm.Config{}))
		got := crypto.Keccak256Hash(st.GetCode(PQV05RegistryAddress))
		if (got.Hex() == want) != c.leanSig || (!c.leanSig && got != crypto.Keccak256Hash(v06)) {
			t.Errorf("block %d row %v: code hash %x", c.n, c.row, got)
		}
		if st.GetNonce(PQV05RegistryAddress) != 1 || st.GetBalance(PQV05RegistryAddress).Uint64() != 42 ||
			st.GetState(PQV05RegistryAddress, slot) != common.HexToHash("0x1234") {
			t.Errorf("block %d: account changed", c.n)
		}
	}
}
