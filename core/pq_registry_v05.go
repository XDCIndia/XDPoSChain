// Copyright (c) 2026 XDC Network

package core

import (
	_ "embed" // the registry runtimes
	"encoding/hex"
	"math/big"
	"strings"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// PQRegistryV05Address is the WP v0.5/v0.6 PQRegistry (candidate keys,
// pqKeysRoot, equivocation flags).
var PQRegistryV05Address = common.HexToAddress("0x000000000000000000000000000000000000009b")

// historicalQNet5051Genesis is the pre-reset QNet 5051 genesis. It installed
// the 19,102-byte legacy v2 runtime at its pqRegistryV2UpgradeBlock; every
// other chain installs the 22,267-byte WP v0.6 runtime.
var historicalQNet5051Genesis = common.HexToHash("0x71de95836cf737a797ee11a96001a81140b74b4956ea12ce563c10505117fe8a")

// The registry runtimes as the reference pins them (solc 0.8.28), from xOneGo
// pkg/core/execution/pqstages/code (sha256 in TestPQRegistryRuntimes).
var (
	//go:embed pqregistry/PQRegistry.v1.bin-runtime
	pqRegistryV1Hex string
	//go:embed pqregistry/PQRegistry.v2legacy.bin-runtime
	pqRegistryV2LegacyHex string
	//go:embed pqregistry/PQRegistry.v06.bin-runtime
	pqRegistryV06Hex string
)

func pqRegistryCode(s string) []byte {
	code, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		panic("core: bad embedded PQRegistry runtime: " + err.Error())
	}
	return code
}

// PQRegistryUpgradeCode is the runtime the upgrade rows install at number:
// the v0.6 runtime (legacy v2 on the pre-reset QNet 5051 genesis) at
// pqRegistryV2UpgradeBlock, else v1 at pqRegistryUpgradeBlock, else nil.
// V2 wins when both rows name the same block.
func PQRegistryUpgradeCode(config *params.ChainConfig, number *big.Int, genesis func() common.Hash) []byte {
	at := func(b *big.Int) bool { return b != nil && number != nil && b.Cmp(number) == 0 }
	switch {
	case number == nil || number.Sign() == 0:
		return nil
	case at(config.PQRegistryV2UpgradeBlock):
		if genesis != nil && genesis() == historicalQNet5051Genesis {
			return pqRegistryCode(pqRegistryV2LegacyHex)
		}
		return pqRegistryCode(pqRegistryV06Hex)
	case at(config.PQRegistryUpgradeBlock):
		return pqRegistryCode(pqRegistryV1Hex)
	}
	return nil
}

// ApplyPQRegistryUpgrade installs the upgrade runtime of the block at
// 0x...009b before the first transaction, keeping the account's storage,
// balance and nonce. It is a no-op on every block that is not an upgrade row.
func ApplyPQRegistryUpgrade(evm *vm.EVM) {
	var genesis func() common.Hash
	if get := evm.Context.GetHash; get != nil {
		genesis = func() common.Hash { return get(0) }
	}
	if code := PQRegistryUpgradeCode(evm.ChainConfig(), evm.Context.BlockNumber, genesis); code != nil {
		evm.StateDB.SetCode(PQRegistryV05Address, code)
	}
}
