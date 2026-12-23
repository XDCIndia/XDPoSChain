// Copyright (c) 2026 XDC Network

package params

import (
	"bytes"
	"encoding/json"
	"math/big"
)

// PQV05Rows are the post-quantum rows of the WP v0.5/v0.6 networks (chain 5150
// and QNet 5051 of the epoch-900 genesis). ChainConfig embeds them, so their
// keys are top-level genesis keys. A chain that sets none of them, every
// network before these two, keeps its rules unchanged.
type PQV05Rows struct {
	// PQV05Stage1Block to PQV05Stage4Block are the migration stages:
	// registration, hybrid, classical freeze, pure post-quantum.
	PQV05Stage1Block *big.Int `json:"pqV05Stage1Block,omitempty"`
	PQV05Stage2Block *big.Int `json:"pqV05Stage2Block,omitempty"`
	PQV05Stage3Block *big.Int `json:"pqV05Stage3Block,omitempty"`
	PQV05Stage4Block *big.Int `json:"pqV05Stage4Block,omitempty"`
	// PQVerifyBlock activates the generic PQ_VERIFY precompile at 0x0101.
	PQVerifyBlock *big.Int `json:"pqVerifyBlock,omitempty"`
	// PQVerifyExtendedBlock raises the 0x0101 input cap to 64 KiB and adds
	// the extended schemes 0x0009 to 0x0016.
	PQVerifyExtendedBlock *big.Int `json:"pqVerifyExtendedBlock,omitempty"`
	// PQRegistryUpgradeBlock and PQRegistryV2UpgradeBlock install the v1 and
	// the WP v0.6 runtime of the PQRegistry at 0x...009b.
	PQRegistryUpgradeBlock   *big.Int `json:"pqRegistryUpgradeBlock,omitempty"`
	PQRegistryV2UpgradeBlock *big.Int `json:"pqRegistryV2UpgradeBlock,omitempty"`
	// PQV05EquivocationPolicy is the penalty for post-quantum equivocation.
	PQV05EquivocationPolicy *PQV05EquivocationPolicy `json:"pqV05EquivocationPolicy,omitempty"`
	// RestrictedEcrecoverBlock activates EIP-8151 ECRECOVER under XDC rules.
	RestrictedEcrecoverBlock *big.Int `json:"restrictedEcrecoverBlock,omitempty"`
	// PQMeasuredGasBlock and PQExtendedMeasuredGasBlock switch the verify
	// precompiles to their measured prices.
	PQMeasuredGasBlock         *big.Int `json:"pqMeasuredGasBlock,omitempty"`
	PQExtendedMeasuredGasBlock *big.Int `json:"pqExtendedMeasuredGasBlock,omitempty"`
	// PQV06SidecarBlock moves seal and QC signatures into the v0.6 sidecar.
	PQV06SidecarBlock *big.Int `json:"pqV06SidecarBlock,omitempty"`
	// PQEcdsaFreezeBlock makes a block with a classical ECDSA transaction
	// (types 0x00 to 0x04) invalid from Stage 3.
	PQEcdsaFreezeBlock *big.Int `json:"pqEcdsaFreezeBlock,omitempty"`
}

// PQV05EquivocationPolicy is the pqV05EquivocationPolicy object.
type PQV05EquivocationPolicy struct {
	ActivationBlock *big.Int `json:"activationBlock,omitempty"`
	Penalty         string   `json:"penalty,omitempty"` // "exclude"
}

func cloneBig(b *big.Int) *big.Int {
	if b == nil {
		return nil
	}
	return new(big.Int).Set(b)
}

func (r PQV05Rows) clone() PQV05Rows {
	out := PQV05Rows{
		PQV05Stage1Block:           cloneBig(r.PQV05Stage1Block),
		PQV05Stage2Block:           cloneBig(r.PQV05Stage2Block),
		PQV05Stage3Block:           cloneBig(r.PQV05Stage3Block),
		PQV05Stage4Block:           cloneBig(r.PQV05Stage4Block),
		PQVerifyBlock:              cloneBig(r.PQVerifyBlock),
		PQVerifyExtendedBlock:      cloneBig(r.PQVerifyExtendedBlock),
		PQRegistryUpgradeBlock:     cloneBig(r.PQRegistryUpgradeBlock),
		PQRegistryV2UpgradeBlock:   cloneBig(r.PQRegistryV2UpgradeBlock),
		RestrictedEcrecoverBlock:   cloneBig(r.RestrictedEcrecoverBlock),
		PQMeasuredGasBlock:         cloneBig(r.PQMeasuredGasBlock),
		PQExtendedMeasuredGasBlock: cloneBig(r.PQExtendedMeasuredGasBlock),
		PQV06SidecarBlock:          cloneBig(r.PQV06SidecarBlock),
		PQEcdsaFreezeBlock:         cloneBig(r.PQEcdsaFreezeBlock),
	}
	if p := r.PQV05EquivocationPolicy; p != nil {
		out.PQV05EquivocationPolicy = &PQV05EquivocationPolicy{ActivationBlock: cloneBig(p.ActivationBlock), Penalty: p.Penalty}
	}
	return out
}

func (r PQV05Rows) equal(o PQV05Rows) bool {
	a, _ := json.Marshal(r)
	b, _ := json.Marshal(o)
	return bytes.Equal(a, b)
}

// IsPQV05Chain reports a chain that runs the WP v0.5 rows: any of the stage or
// PQ_VERIFY rows is set. Lab chains 5052-5059 and 5061 set none.
func (c *ChainConfig) IsPQV05Chain() bool {
	return c.PQV05Stage1Block != nil || c.PQVerifyBlock != nil
}

// PQV05Stage returns the migration stage at num: 0 before Stage 1, else 1 to 4.
func (c *ChainConfig) PQV05Stage(num *big.Int) int {
	switch {
	case isForked(c.PQV05Stage4Block, num):
		return 4
	case isForked(c.PQV05Stage3Block, num):
		return 3
	case isForked(c.PQV05Stage2Block, num):
		return 2
	case isForked(c.PQV05Stage1Block, num):
		return 1
	}
	return 0
}

// IsRestrictedEcrecover returns whether EIP-8151 ECRECOVER runs at num.
func (c *ChainConfig) IsRestrictedEcrecover(num *big.Int) bool {
	return isForked(c.RestrictedEcrecoverBlock, num)
}

// IsECDSAFreezeBlock returns whether a block at num refuses classical ECDSA
// transactions: Stage 3 or 4 and pqEcdsaFreezeBlock.
func (c *ChainConfig) IsECDSAFreezeBlock(num *big.Int) bool {
	return c.PQV05Stage(num) >= 3 && isForked(c.PQEcdsaFreezeBlock, num)
}

// IsECDSAFreezePool returns whether the pool refuses classical ECDSA
// transactions at num: from Stage 3 alone.
func (c *ChainConfig) IsECDSAFreezePool(num *big.Int) bool {
	return c.PQV05Stage(num) >= 3
}

// IsPQEquivocationExclude returns whether flagged equivocators are excluded
// from the masternode set at num.
func (c *ChainConfig) IsPQEquivocationExclude(num *big.Int) bool {
	p := c.PQV05EquivocationPolicy
	return p != nil && p.Penalty == "exclude" && isForked(p.ActivationBlock, num)
}

// PQV05Rules are the rules of the PQV05Rows at one block.
type PQV05Rules struct {
	IsPQV05Chain bool
	// IsPQV05FixedVerify is the fixed-layout verifiers 0x0026 and 0x0114:
	// pqBlock and pqFixedVerifyBlock, with no pqTxBlock.
	IsPQV05FixedVerify      bool
	IsPQVerify              bool
	IsPQVerifyExtended      bool
	IsPQMeasuredGas         bool
	IsPQExtendedMeasuredGas bool
	IsRestrictedEcrecover   bool
	IsECDSAFreezeBlock      bool
}

func (c *ChainConfig) pqV05Rules(num *big.Int) PQV05Rules {
	if !c.IsPQV05Chain() {
		return PQV05Rules{}
	}
	return PQV05Rules{
		IsPQV05Chain:            true,
		IsPQV05FixedVerify:      c.IsPQBlock(num) && isForked(c.PQFixedVerifyBlock, num),
		IsPQVerify:              isForked(c.PQVerifyBlock, num),
		IsPQVerifyExtended:      isForked(c.PQVerifyExtendedBlock, num),
		IsPQMeasuredGas:         isForked(c.PQMeasuredGasBlock, num),
		IsPQExtendedMeasuredGas: isForked(c.PQExtendedMeasuredGasBlock, num),
		IsRestrictedEcrecover:   c.IsRestrictedEcrecover(num),
		IsECDSAFreezeBlock:      c.IsECDSAFreezeBlock(num),
	}
}
