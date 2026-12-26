package params

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
	"reflect"
	"strings"
	"sync"

	"github.com/XinFinOrg/XDPoSChain/common"
)

// The WP v0.5/v0.6 post-quantum migration rows. Chains 5150 and 5051 schedule
// them; chains 1, 50 and 51 refuse them; every other chain leaves them nil and
// is unchanged by them.

// PQV05EquivocationPolicy is the v0.5 PQ equivocation policy row.
type PQV05EquivocationPolicy struct {
	// ActivationBlock is the first block at which verified evidence is enforced.
	ActivationBlock *big.Int `json:"activationBlock"`
	// Penalty is "none" (key retirement only) or "exclude" (also exclude the
	// offender at the epoch switch). Empty means none.
	Penalty string `json:"penalty,omitempty"`
	// RetireKey retires the offender's PQ key. Nil means true.
	RetireKey *bool `json:"retireKey,omitempty"`
}

// UnmarshalJSON refuses unknown fields of the policy object.
func (p *PQV05EquivocationPolicy) UnmarshalJSON(data []byte) error {
	type alias PQV05EquivocationPolicy
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var out alias
	if err := dec.Decode(&out); err != nil {
		return fmt.Errorf("invalid chain config field pqV05EquivocationPolicy: %w", err)
	}
	*p = PQV05EquivocationPolicy(out)
	return nil
}

// Exclude reports whether flagged candidates are excluded at the epoch switch.
func (p *PQV05EquivocationPolicy) Exclude() bool { return p != nil && p.Penalty == "exclude" }

// ActiveAt reports whether verified equivocation evidence is enforced at num.
func (p *PQV05EquivocationPolicy) ActiveAt(num *big.Int) bool {
	return p != nil && isForked(p.ActivationBlock, num)
}

func (p *PQV05EquivocationPolicy) clone() *PQV05EquivocationPolicy {
	if p == nil {
		return nil
	}
	out := *p
	if p.ActivationBlock != nil {
		out.ActivationBlock = new(big.Int).Set(p.ActivationBlock)
	}
	if p.RetireKey != nil {
		v := *p.RetireKey
		out.RetireKey = &v
	}
	return &out
}

func (p *PQV05EquivocationPolicy) equal(o *PQV05EquivocationPolicy) bool {
	if p == nil || o == nil {
		return p == nil && o == nil
	}
	return configNumEqual(p.ActivationBlock, o.ActivationBlock) && p.Penalty == o.Penalty &&
		p.RetireKeyOrDefault() == o.RetireKeyOrDefault()
}

// RetireKeyOrDefault is RetireKey with nil read as true.
func (p *PQV05EquivocationPolicy) RetireKeyOrDefault() bool {
	return p != nil && (p.RetireKey == nil || *p.RetireKey)
}

func (p *PQV05EquivocationPolicy) validate() error {
	if p.ActivationBlock == nil || p.ActivationBlock.Sign() <= 0 {
		return fmt.Errorf("invalid chain config: pqV05EquivocationPolicy.activationBlock must be >= 1")
	}
	switch p.Penalty {
	case "", "none", "exclude":
	default:
		return fmt.Errorf("invalid chain config: pqV05EquivocationPolicy.penalty %q (none or exclude)", p.Penalty)
	}
	return nil
}

// PQMigrationStage is the WP v0.5 migration stage at a block.
type PQMigrationStage uint8

const (
	PQStageInactive      PQMigrationStage = iota // before Stage 1, or no stage scheduled
	PQStage1Registration                         // PQ registration open, ECDSA still active
	PQStage2Hybrid                               // hybrid consensus, PQ and ECDSA
	PQStage3ECDSAFreeze                          // ECDSA frozen in the pool
	PQStage4PurePQ                               // pure post-quantum consensus
)

// String is the stage name.
func (s PQMigrationStage) String() string {
	switch s {
	case PQStage1Registration:
		return "Stage1Registration"
	case PQStage2Hybrid:
		return "Stage2Hybrid"
	case PQStage3ECDSAFreeze:
		return "Stage3EcdsaFreeze"
	case PQStage4PurePQ:
		return "Stage4PurePq"
	}
	return "Inactive"
}

// IsPQV05Chain reports whether the config schedules the WP v0.5 stages. Chains
// 1, 50 and 51 never are: validatePQRows refuses the rows there.
func (c *ChainConfig) IsPQV05Chain() bool {
	return c != nil && c.PQV05Stage1Block != nil && !isPublicPQRefusedChain(c.ChainID)
}

func isPublicPQRefusedChain(id *big.Int) bool {
	if id == nil || !id.IsUint64() {
		return false
	}
	switch id.Uint64() {
	case 1, 50, 51:
		return true
	}
	return false
}

// PQMigrationStage is the v0.5 migration stage at num.
func (c *ChainConfig) PQMigrationStage(num *big.Int) PQMigrationStage {
	switch {
	case isForked(c.PQV05Stage4Block, num):
		return PQStage4PurePQ
	case isForked(c.PQV05Stage3Block, num):
		return PQStage3ECDSAFreeze
	case isForked(c.PQV05Stage2Block, num):
		return PQStage2Hybrid
	case isForked(c.PQV05Stage1Block, num):
		return PQStage1Registration
	}
	return PQStageInactive
}

func (c *ChainConfig) IsPQV05Stage1(num *big.Int) bool { return isForked(c.PQV05Stage1Block, num) }
func (c *ChainConfig) IsPQV05Stage2(num *big.Int) bool { return isForked(c.PQV05Stage2Block, num) }
func (c *ChainConfig) IsPQV05Stage3(num *big.Int) bool { return isForked(c.PQV05Stage3Block, num) }
func (c *ChainConfig) IsPQV05Stage4(num *big.Int) bool { return isForked(c.PQV05Stage4Block, num) }

// IsPQVerify reports whether the generic PQ_VERIFY precompile row is active.
func (c *ChainConfig) IsPQVerify(num *big.Int) bool { return isForked(c.PQVerifyBlock, num) }

// IsPQVerifyExtended reports whether the extended PQ_VERIFY schemes and input cap are active.
func (c *ChainConfig) IsPQVerifyExtended(num *big.Int) bool {
	return isForked(c.PQVerifyExtendedBlock, num)
}

// IsPQMeasuredGas reports whether the measured PQ verify gas row is active.
func (c *ChainConfig) IsPQMeasuredGas(num *big.Int) bool { return isForked(c.PQMeasuredGasBlock, num) }

// IsPQExtendedMeasuredGas reports whether the extended measured PQ verify gas row is active.
func (c *ChainConfig) IsPQExtendedMeasuredGas(num *big.Int) bool {
	return isForked(c.PQExtendedMeasuredGasBlock, num)
}

// IsRestrictedEcrecover reports whether the EIP-8151 ECRECOVER rule is active.
func (c *ChainConfig) IsRestrictedEcrecover(num *big.Int) bool {
	return isForked(c.RestrictedEcrecoverBlock, num)
}

// IsPQV06Sidecar reports whether the v0.6 header and sidecar rules are active.
func (c *ChainConfig) IsPQV06Sidecar(num *big.Int) bool { return isForked(c.PQV06SidecarBlock, num) }

// IsPQV06SealProof reports whether the v0.6 proposer seal of num signs
// keccak256(v2 seal hash || epochProofHash) (pqV06SealProofBlock, xOneRS #6723).
func (c *ChainConfig) IsPQV06SealProof(num *big.Int) bool {
	return isForked(c.PQV06SealProofBlock, num)
}

// IsPQLeanSigV06 reports whether 0x0101 verifies leanSig 0x0017 (pqLeanSigV06Block).
func (c *ChainConfig) IsPQLeanSigV06(num *big.Int) bool { return isForked(c.PQLeanSigV06Block, num) }

// IsPQLeanSigV06Block reports whether num is pqLeanSigV06Block, where the
// leanSig registry runtime is installed. Block 0 never is.
func (c *ChainConfig) IsPQLeanSigV06Block(num *big.Int) bool {
	return num != nil && num.Sign() > 0 && c.PQLeanSigV06Block != nil && c.PQLeanSigV06Block.Cmp(num) == 0
}

// IsPQFrameEcdsaFreeze reports whether the secp256k1 claims of Type 0x06 frame
// transactions fail in a block at num: Stage 3 or 4 and pqFrameEcdsaFreezeBlock.
// The pool is not covered: it takes no type 0x06.
func (c *ChainConfig) IsPQFrameEcdsaFreeze(num *big.Int) bool {
	return (c.IsPQV05Stage3(num) || c.IsPQV05Stage4(num)) && isForked(c.PQFrameEcdsaFreezeBlock, num)
}

// FoundationWalletAt is the foundation wallet the reward of the checkpoint
// block num pays: XDPoS.newFoundationWalletAddr from tipFoundationWalletBlock,
// else the genesis address. num is the number of the paying header.
func (c *ChainConfig) FoundationWalletAt(num *big.Int) common.Address {
	if c.XDPoS == nil {
		return common.Address{}
	}
	if c.XDPoS.NewFoundationWalletAddr != nil && isForked(c.TIPFoundationWalletBlock, num) {
		return *c.XDPoS.NewFoundationWalletAddr
	}
	return c.XDPoS.FoundationWalletAddr
}

// validateFoundationWallet: with the row set the row is >= 1, the old address
// is non-zero and the new one is non-zero and different.
func (c *ChainConfig) validateFoundationWallet() error {
	if c.TIPFoundationWalletBlock == nil {
		return nil
	}
	if c.TIPFoundationWalletBlock.Sign() <= 0 {
		return fmt.Errorf("invalid chain config: tipFoundationWalletBlock must be >= 1")
	}
	if c.XDPoS == nil || c.XDPoS.FoundationWalletAddr.IsZero() {
		return fmt.Errorf("invalid chain config: tipFoundationWalletBlock needs XDPoS.foundationWalletAddr")
	}
	if n := c.XDPoS.NewFoundationWalletAddr; n == nil || n.IsZero() || *n == c.XDPoS.FoundationWalletAddr {
		return fmt.Errorf("invalid chain config: XDPoS.newFoundationWalletAddr %v must be set, non-zero and differ from XDPoS.foundationWalletAddr", n)
	}
	return nil
}

// IsPQEcdsaFreezeBlock reports whether block validation refuses classical ECDSA
// transactions: Stage 3 or 4 and the pqEcdsaFreezeBlock row. The pool freezes
// from Stage 3 alone.
func (c *ChainConfig) IsPQEcdsaFreezeBlock(num *big.Int) bool {
	return (c.IsPQV05Stage3(num) || c.IsPQV05Stage4(num)) && isForked(c.PQEcdsaFreezeBlock, num)
}

// IsPQPurePQGap reports whether the epoch fixed at gap block gap is in Stage 4:
// its switch block (gap + XDPoS gap) is at or after pqV05Stage4Block.
func (c *ChainConfig) IsPQPurePQGap(gap uint64) bool {
	if c.XDPoS == nil || c.PQV05Stage4Block == nil {
		return false
	}
	return isForked(c.PQV05Stage4Block, new(big.Int).Add(new(big.Int).SetUint64(gap), new(big.Int).SetUint64(c.XDPoS.Gap)))
}

// hasPQV05Row reports whether any WP v0.5/v0.6 row is set.
func (c *ChainConfig) hasPQV05Row() bool {
	for _, b := range c.pqV05Rows() {
		if b.block != nil {
			return true
		}
	}
	return c.PQV05EquivocationPolicy != nil || len(c.PQDevnetTreasuryFunds) > 0
}

func bothPQV05RowsSet(before, after *big.Int) bool { return before != nil && after != nil }

type pqV05Row struct {
	key   string
	block *big.Int
}

func (c *ChainConfig) pqV05Rows() []pqV05Row {
	return []pqV05Row{
		{"pqV05Stage1Block", c.PQV05Stage1Block},
		{"pqV05Stage2Block", c.PQV05Stage2Block},
		{"pqV05Stage3Block", c.PQV05Stage3Block},
		{"pqV05Stage4Block", c.PQV05Stage4Block},
		{"pqVerifyBlock", c.PQVerifyBlock},
		{"pqVerifyExtendedBlock", c.PQVerifyExtendedBlock},
		{"pqRegistryUpgradeBlock", c.PQRegistryUpgradeBlock},
		{"pqRegistryV2UpgradeBlock", c.PQRegistryV2UpgradeBlock},
		{"restrictedEcrecoverBlock", c.RestrictedEcrecoverBlock},
		{"pqMeasuredGasBlock", c.PQMeasuredGasBlock},
		{"pqExtendedMeasuredGasBlock", c.PQExtendedMeasuredGasBlock},
		{"pqV06SidecarBlock", c.PQV06SidecarBlock},
		{"pqEcdsaFreezeBlock", c.PQEcdsaFreezeBlock},
		{"pqFrameEcdsaFreezeBlock", c.PQFrameEcdsaFreezeBlock},
		{"pqV06SealProofBlock", c.PQV06SealProofBlock},
		{"pqLeanSigV06Block", c.PQLeanSigV06Block},
		{"pqPostFreezeOnboardingBlock", c.PQPostFreezeOnboardingBlock},
		{"pqDevnetTreasuryFundBlock", c.PQDevnetTreasuryFundBlock},
	}
}

// validatePQV05Rows enforces the reference (xOneGo pkg/chainspec) rules of the
// v0.5/v0.6 rows: every row >= 1; a later stage needs the earlier one; Stage 3
// needs pqVerifyBlock at or before it; the v0.6 sidecar row needs EIP-1559;
// restrictedEcrecoverBlock is at or after pragueBlock. The pairwise order of
// the rows (Stage 1 <= 2 <= 3 <= 4 and the rest) is in the fork order
// special-case rules of config_backfill.go, which keep them out of the linear
// fork order.
func (c *ChainConfig) validatePQV05Rows() error {
	for _, r := range c.pqV05Rows() {
		if r.block != nil && r.block.Sign() <= 0 {
			return fmt.Errorf("invalid chain config: %s %v (must be >= 1)", r.key, r.block)
		}
	}
	stages := c.pqV05Rows()[:4]
	for i := 1; i < len(stages); i++ {
		later, earlier := stages[i], stages[i-1]
		if later.block == nil {
			continue
		}
		if earlier.block == nil {
			return fmt.Errorf("invalid chain config: %w: %s %v needs %s to be scheduled", ErrWrongForkSwitchOrder, later.key, later.block, earlier.key)
		}
	}
	if s3 := c.PQV05Stage3Block; s3 != nil && (c.PQVerifyBlock == nil || c.PQVerifyBlock.Cmp(s3) > 0) {
		return fmt.Errorf("invalid chain config: %w: pqV05Stage3Block %v needs pqVerifyBlock active at or before it", ErrWrongForkSwitchOrder, s3)
	}
	if n := c.PQV06SidecarBlock; n != nil && !c.IsEIP1559(n) {
		return fmt.Errorf("invalid chain config: %w: pqV06SidecarBlock %v needs eip1559Block active at that block", ErrWrongForkSwitchOrder, n)
	}
	if n := c.PQLeanSigV06Block; n != nil && (c.PQVerifyExtendedBlock == nil || c.PQVerifyExtendedBlock.Cmp(n) > 0) {
		return fmt.Errorf("invalid chain config: %w: pqLeanSigV06Block %v needs pqVerifyExtendedBlock at or before it", ErrWrongForkSwitchOrder, n)
	}
	if n := c.RestrictedEcrecoverBlock; n != nil && !c.IsPrague(n) {
		return fmt.Errorf("invalid chain config: %w: restrictedEcrecoverBlock %v must be at or after pragueBlock %v", ErrWrongForkSwitchOrder, n, c.PragueBlock)
	}
	if err := c.validatePQDevnetTreasuryFund(); err != nil {
		return err
	}
	if err := c.validatePQDevnetTreasuryFunds(); err != nil {
		return err
	}
	if c.PQV05EquivocationPolicy != nil {
		return c.PQV05EquivocationPolicy.validate()
	}
	return nil
}

// pqV05ForkOrderExempt names the forks a WP v0.5 chain keeps out of the linear
// fork order, and the fork each must still follow ("" for none). The 5150 and
// 5051 genesis files schedule TIPTRC21FeeBlock below Istanbul, dynamicGasLimit
// from block 1, and the reward rows below the PQ rows, as the live chains were
// started; the fork numbers are not changed to fit the generic order.
var pqV05ForkOrderExempt = map[string]string{
	"TIPTRC21FeeBlock":           "TIPXDCXCancellationFeeBlock",
	"DynamicGasLimitBlock":       "",
	"TIPEpochHalvingBlock":       "TIPUpgradePenaltyBlock",
	"TIPProportionalRewardBlock": "TIPFixedRewardBlock",
}

// unknownPQConfigKey returns the first key of raw that looks like a PQ or xOne
// row (a "pq" or "xone" prefix, case folded) but is no ChainConfig field, so
// such a row is refused instead of dropped silently.
func unknownPQConfigKey(raw map[string]json.RawMessage) string {
	known := chainConfigJSONKeys()
	for k := range raw {
		l := strings.ToLower(k)
		if (strings.HasPrefix(l, "pq") || strings.HasPrefix(l, "xone")) && !known[k] {
			return k
		}
	}
	return ""
}

var chainConfigJSONKeys = sync.OnceValue(func() map[string]bool {
	keys := make(map[string]bool)
	t := reflect.TypeOf(ChainConfig{})
	for i := 0; i < t.NumField(); i++ {
		if name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ","); name != "" && name != "-" {
			keys[name] = true
		}
	}
	return keys
})

// checkPQV05EquivocationCompatible refuses a rewrite of an already active
// equivocation policy: its activation block, or its penalty once active.
func checkPQV05EquivocationCompatible(stored, next *PQV05EquivocationPolicy, head *big.Int) *ConfigCompatError {
	var a, b *big.Int
	if stored != nil {
		a = stored.ActivationBlock
	}
	if next != nil {
		b = next.ActivationBlock
	}
	if isForkIncompatible(a, b, head) {
		return newCompatError("pqV05EquivocationPolicy activation block", a, b)
	}
	if stored.ActiveAt(head) && !stored.equal(next) {
		return newCompatError("pqV05EquivocationPolicy penalty", a, b)
	}
	return nil
}
