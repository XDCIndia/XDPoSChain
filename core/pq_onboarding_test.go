package core

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
)

// At pqPostFreezeOnboardingBlock (H, read from the genesis files) and only
// there, the CREATE2 deployer and the PQ frame verifier are installed and the
// zero lanes of registry slot 0 are filled; existing code and set lanes stay.
// The expected words are the live values at H.
func TestPQPostFreezeOnboarding(t *testing.T) {
	slot0 := common.Hash{}
	for _, c := range []struct {
		id     string
		h      uint64
		before common.Hash // live slot 0 at H-1
		want   common.Hash // live slot 0 at H
	}{
		{"5150", 27630, common.Hash{}, common.HexToHash("0x000000000000000000000000000002d0000000000000002d000000000000005a")},
		{"5051", 18250, common.HexToHash("0x000000000000189c0000000000001c2000000000000001c20000000000000384"), common.HexToHash("0x000000000000189c0000000000001c2000000000000001c20000000000000384")},
	} {
		t.Run(c.id, func(t *testing.T) {
			cfg := setupPQV06(t, c.id)
			if cfg.PQPostFreezeOnboardingBlock == nil || cfg.PQPostFreezeOnboardingBlock.Uint64() != c.h {
				t.Fatalf("pqPostFreezeOnboardingBlock %v, want %d", cfg.PQPostFreezeOnboardingBlock, c.h)
			}
			run := func(b uint64, prep func(*vm.EVM)) *vm.EVM {
				st := newPQV05State(t)
				st.SetCode(PQV05RegistryAddress, []byte{0x60, 0x00})
				st.SetState(PQV05RegistryAddress, slot0, c.before)
				evm := vm.NewEVM(vm.BlockContext{BlockNumber: new(big.Int).SetUint64(b), GetHash: func(uint64) common.Hash { return common.Hash{} }}, st, nil, cfg, vm.Config{})
				if prep != nil {
					prep(evm)
				}
				ApplyPQRegistryUpgrade(evm)
				return evm
			}
			for _, b := range []uint64{c.h - 1, c.h + 1} {
				st := run(b, nil).StateDB
				if st.GetCodeSize(PQCreate2DeployerAddress) != 0 || st.GetCodeSize(PQFrameVerifierAddress) != 0 || st.GetState(PQV05RegistryAddress, slot0) != c.before {
					t.Fatalf("block %d changed the state", b)
				}
			}
			st := run(c.h, nil).StateDB
			if h := st.GetCodeHash(PQFrameVerifierAddress).Hex(); h != "0xf83f7db60a2c1c2eced3fc85a623aabb491a4532741d20976d8775fe8aef00cc" {
				t.Fatalf("0x9c code hash %s", h)
			}
			if !bytes.Equal(st.GetCode(PQCreate2DeployerAddress), pqCreate2DeployerCode) || len(pqCreate2DeployerCode) != 69 {
				t.Fatal("CREATE2 deployer not installed")
			}
			if got := st.GetState(PQV05RegistryAddress, slot0); got != c.want {
				t.Fatalf("slot 0 %x, want %x", got, c.want)
			}
			// Existing code and a set lane are kept; the other zero lanes fill.
			keep := []byte{0x60, 0x01}
			epoch := common.HexToHash("0x07")
			st = run(c.h, func(e *vm.EVM) {
				e.StateDB.SetCode(PQCreate2DeployerAddress, keep)
				e.StateDB.SetCode(PQFrameVerifierAddress, keep)
				e.StateDB.SetState(PQV05RegistryAddress, slot0, epoch)
			}).StateDB
			if !bytes.Equal(st.GetCode(PQCreate2DeployerAddress), keep) || !bytes.Equal(st.GetCode(PQFrameVerifierAddress), keep) {
				t.Fatal("existing code replaced")
			}
			if got := st.GetState(PQV05RegistryAddress, slot0); got[31] != 7 || [16]byte(got[8:24]) != [16]byte(c.want[8:24]) {
				t.Fatalf("slot 0 %x with epoch lane set", got)
			}
			// No registry code: slot 0 is not written.
			st = run(c.h, func(e *vm.EVM) {
				e.StateDB.SetCode(PQV05RegistryAddress, nil)
				e.StateDB.SetState(PQV05RegistryAddress, slot0, common.Hash{})
			}).StateDB
			if st.GetState(PQV05RegistryAddress, slot0) != (common.Hash{}) {
				t.Fatal("slot 0 written without registry code")
			}
		})
	}
}
