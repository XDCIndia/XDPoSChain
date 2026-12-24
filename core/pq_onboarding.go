package core

import (
	"encoding/binary"
	"math/big"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/tracing"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// The pqPostFreezeOnboardingBlock row (devnet only). Rule source: xOneRS
// xone-executor, is_pq_post_freeze_onboarding_block.
var (
	// PQCreate2DeployerAddress is the canonical deterministic CREATE2 deployer proxy.
	PQCreate2DeployerAddress = common.HexToAddress("0x4e59b44847b379578588920ca78fbf26c0b4956c")
	// PQFrameVerifierAddress is the pure PQ frame verifier next to the registry.
	PQFrameVerifierAddress = common.HexToAddress("0x000000000000000000000000000000000000009c")

	pqCreate2DeployerCode = common.FromHex("0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3")
	// pqFrameVerifierCode is the 187-byte runtime, keccak 0xf83f7db6… (pinned in a test).
	pqFrameVerifierCode = common.FromHex("0x604436106100b75760423560f01c806044018036106100b757803603600260405f37826044600237826002015f205f3514156100b75782601f01601f19168060a0018060400183601f01601f191680820160200160403560f01c5f52608060205283604052826060525f85608001528760805287604460a0376020845260203584602001525f828401528583528587846020013760205f825f6101015afa156100b7573d602014156100b7575f51600114156100b757005b5f5ffd")
)

// pqOnboardingLanes returns registry slot 0 with each zero lane filled from the
// chain config: epochLen (bits 0-63), gapLen (64-127), freezeBlock (128-191,
// Stage 3, else pqEcdsaFreezeBlock, else number). The deadline1Block lane
// (192-255) comes from the genesis registry slot 0, which this client does
// not keep; it is left as it is.
// ponytail: deadline lane untouched; both live chains have it set or the genesis value is zero.
func pqOnboardingLanes(config *params.ChainConfig, number *big.Int, cur common.Hash) common.Hash {
	next := cur
	fill := func(lane int, v uint64) {
		w := next[32-8*(lane+1) : 32-8*lane]
		if binary.BigEndian.Uint64(w) == 0 && v != 0 {
			binary.BigEndian.PutUint64(w, v)
		}
	}
	if x := config.XDPoS; x != nil {
		fill(0, x.Epoch)
		fill(1, x.Gap)
	}
	freeze := number
	switch {
	case config.PQV05Stage3Block != nil:
		freeze = config.PQV05Stage3Block
	case config.PQEcdsaFreezeBlock != nil:
		freeze = config.PQEcdsaFreezeBlock
	}
	fill(2, freeze.Uint64())
	return next
}

// ApplyPQPostFreezeOnboarding runs at pqPostFreezeOnboardingBlock, before the
// first transaction: it installs the CREATE2 deployer and the PQ frame
// verifier where there is no code, and fills the zero lanes of registry slot 0
// when the registry has code. Existing code and set lanes are kept.
func ApplyPQPostFreezeOnboarding(config *params.ChainConfig, statedb vm.StateDB, number *big.Int) {
	if number == nil || number.Sign() == 0 || config.PQPostFreezeOnboardingBlock == nil || config.PQPostFreezeOnboardingBlock.Cmp(number) != 0 {
		return
	}
	if statedb.GetCodeSize(PQCreate2DeployerAddress) == 0 {
		statedb.SetCode(PQCreate2DeployerAddress, pqCreate2DeployerCode)
	}
	if statedb.GetCodeSize(PQFrameVerifierAddress) == 0 {
		statedb.SetCode(PQFrameVerifierAddress, pqFrameVerifierCode)
	}
	if statedb.GetCodeSize(PQV05RegistryAddress) != 0 {
		slot := common.BigToHash(big.NewInt(pqV05SlotConfig))
		cur := statedb.GetState(PQV05RegistryAddress, slot)
		if next := pqOnboardingLanes(config, number, cur); next != cur {
			statedb.SetState(PQV05RegistryAddress, slot, next)
		}
	}
}

// ApplyPQDevnetTreasuryFund runs the pqDevnetTreasuryFundBlock row, after the
// onboarding row and before the first transaction: it moves the configured
// amount from the treasury to the PQ frame account, so total supply is
// unchanged. A treasury that cannot pay the full amount leaves both balances as
// they are (reference: xOneRS xone-executor). It reports whether it moved.
//
// Then each pqDevnetTreasuryFunds entry of the block runs the same transfer.
func ApplyPQDevnetTreasuryFund(config *params.ChainConfig, statedb vm.StateDB, number *big.Int) bool {
	if number == nil || number.Sign() == 0 {
		return false
	}
	moved := false
	if from, to, amount, ok := config.PQDevnetTreasuryFund(number); ok {
		moved = pqTreasuryTransfer(statedb, from, to, amount)
	}
	for _, f := range config.PQDevnetTreasuryFundsAt(number) {
		moved = pqTreasuryTransfer(statedb, f.From, f.To, f.Amount) || moved
	}
	return moved
}

// pqTreasuryTransfer moves amount from from to to, or nothing when from holds
// less than amount or the credit would pass 2^256-1.
func pqTreasuryTransfer(statedb vm.StateDB, from, to common.Address, amount *big.Int) bool {
	if statedb.GetBalance(from).Cmp(amount) < 0 || new(big.Int).Add(statedb.GetBalance(to), amount).BitLen() > 256 {
		return false
	}
	statedb.SubBalance(from, amount, tracing.BalanceChangeUnspecified)
	statedb.AddBalance(to, amount, tracing.BalanceChangeUnspecified)
	return true
}
