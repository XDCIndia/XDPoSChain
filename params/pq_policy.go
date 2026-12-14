// Copyright (c) 2026 XDC Network

package params

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
	"slices"
	"strings"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/crypto/pqsig"
	"github.com/XinFinOrg/XDPoSChain/rlp"
)

// PQPolicy is the xonePqPolicy genesis object.
type PQPolicy struct {
	Version     uint64            `json:"version"`
	Consensus   PQConsensusPolicy `json:"consensus"`
	Accounts    PQAccountsPolicy  `json:"accounts"`
	MinCategory int               `json:"minCategory"`
	Activation  PQActivation      `json:"activation"`
}

// PQConsensusPolicy selects the hybrid pair. Aggregate stays "none".
type PQConsensusPolicy struct {
	Pair      string `json:"pair"`
	Mode      string `json:"mode"`
	Aggregate string `json:"aggregate"`
}

// PQAccountsPolicy lists the account scheme ids allowed on the chain.
type PQAccountsPolicy struct {
	Schemes schemeIDList `json:"schemes"`
	Mode    string       `json:"mode"`
}

// PQActivation holds the optional registration and hybrid block numbers.
// PQOnly is refused while it is set.
type PQActivation struct {
	Registration *uint64 `json:"registration"`
	Hybrid       *uint64 `json:"hybrid"`
	PQOnly       *uint64 `json:"pqOnly"`
}

// PQProfileLab is the lab profile row. Pair is "ecdsa+leanxmss" or "ecdsa+falcon512".
type PQProfileLab struct {
	Pair string `json:"pair"`
}

type schemeIDList []uint16

func (s *schemeIDList) UnmarshalJSON(data []byte) error {
	var raw []json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	out := make([]uint16, len(raw))
	for i, item := range raw {
		id, err := parseSchemeID(item)
		if err != nil {
			return fmt.Errorf("schemes[%d]: %w", i, err)
		}
		out[i] = id
	}
	*s = out
	return nil
}

func parseSchemeID(raw json.RawMessage) (uint16, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return 0, fmt.Errorf("empty scheme id")
	}
	if raw[0] == '"' {
		var text string
		if err := json.Unmarshal(raw, &text); err != nil {
			return 0, err
		}
		base := 10
		text = strings.TrimSpace(text)
		if strings.HasPrefix(text, "0x") || strings.HasPrefix(text, "0X") {
			text = text[2:]
			base = 16
		}
		n, ok := new(big.Int).SetString(text, base)
		if !ok || !n.IsUint64() || n.Uint64() > 0xffff {
			return 0, fmt.Errorf("bad scheme id %q", text)
		}
		return uint16(n.Uint64()), nil
	}
	var n uint64
	if err := json.Unmarshal(raw, &n); err != nil {
		return 0, err
	}
	if n > 0xffff {
		return 0, fmt.Errorf("scheme id %d is out of range", n)
	}
	return uint16(n), nil
}

// UnmarshalJSON rejects a key this client does not know.
func (p *PQPolicy) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	type plain PQPolicy
	var decoded plain
	if err := dec.Decode(&decoded); err != nil {
		return err
	}
	*p = PQPolicy(decoded)
	return nil
}

// UnmarshalJSON rejects a key this client does not know.
func (p *PQProfileLab) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	type plain PQProfileLab
	var decoded plain
	if err := dec.Decode(&decoded); err != nil {
		return err
	}
	*p = PQProfileLab(decoded)
	return nil
}

func (p *PQPolicy) clone() *PQPolicy {
	if p == nil {
		return nil
	}
	out := *p
	out.Accounts.Schemes = slices.Clone(p.Accounts.Schemes)
	if p.Activation.Registration != nil {
		v := *p.Activation.Registration
		out.Activation.Registration = &v
	}
	if p.Activation.Hybrid != nil {
		v := *p.Activation.Hybrid
		out.Activation.Hybrid = &v
	}
	if p.Activation.PQOnly != nil {
		v := *p.Activation.PQOnly
		out.Activation.PQOnly = &v
	}
	return &out
}

func (p *PQProfileLab) clone() *PQProfileLab {
	if p == nil {
		return nil
	}
	out := *p
	return &out
}

func (p *PQPolicy) equal(o *PQPolicy) bool {
	if p == nil || o == nil {
		return p == nil && o == nil
	}
	if p.Version != o.Version || p.MinCategory != o.MinCategory || p.Consensus != o.Consensus || p.Accounts.Mode != o.Accounts.Mode {
		return false
	}
	if !slices.Equal(p.Accounts.Schemes, o.Accounts.Schemes) {
		return false
	}
	return sameUint64Ptr(p.Activation.Registration, o.Activation.Registration) &&
		sameUint64Ptr(p.Activation.Hybrid, o.Activation.Hybrid) &&
		sameUint64Ptr(p.Activation.PQOnly, o.Activation.PQOnly)
}

func (p *PQProfileLab) equal(o *PQProfileLab) bool {
	if p == nil || o == nil {
		return p == nil && o == nil
	}
	return p.Pair == o.Pair
}

func sameUint64Ptr(a, b *uint64) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// Hash is a canonical hash of the policy. Key order in the genesis file does
// not change it, and an absent pqOnly is the same as a null pqOnly.
func (p *PQPolicy) Hash() common.Hash {
	if p == nil {
		return common.Hash{}
	}
	schemes := slices.Clone([]uint16(p.Accounts.Schemes))
	slices.Sort(schemes)
	body := policyHashBody{
		Version:      p.Version,
		Pair:         p.Consensus.Pair,
		Mode:         p.Consensus.Mode,
		Aggregate:    p.Consensus.Aggregate,
		Schemes:      schemes,
		AccountsMode: p.Accounts.Mode,
		MinCategory:  uint64(p.MinCategory),
		Registration: p.Activation.Registration,
		Hybrid:       p.Activation.Hybrid,
	}
	enc, err := rlp.EncodeToBytes(&body)
	if err != nil {
		return common.Hash{}
	}
	return crypto.Keccak256Hash(enc)
}

type policyHashBody struct {
	Version      uint64
	Pair         string
	Mode         string
	Aggregate    string
	Schemes      []uint16
	AccountsMode string
	MinCategory  uint64
	Registration *uint64
	Hybrid       *uint64
}

// ConsensusAlg is the PQ half of the hybrid pair. A chain with no policy uses
// ML-DSA-65, which is the pair of chain 5051.
func (c *ChainConfig) ConsensusAlg() uint16 {
	if c != nil && c.XonePQPolicy != nil && c.XonePQPolicy.Consensus.Pair == "ecdsa+mldsa87" {
		return pqsig.AlgMLDSA87
	}
	return pqsig.AlgMLDSA65
}

// AccountSchemeAllowed reports whether id may register or spend on this chain.
func (c *ChainConfig) AccountSchemeAllowed(id uint16) bool {
	if c == nil || c.XonePQPolicy == nil {
		return id == pqsig.AlgMLDSA65
	}
	return c.XonePQPolicy.allows(id)
}

func (p *PQPolicy) allows(id uint16) bool {
	if p == nil || !slices.Contains([]uint16(p.Accounts.Schemes), id) {
		return false
	}
	row, ok := pqsig.Lookup(id)
	if !ok || !row.Account || row.Stateful {
		return false
	}
	return row.NISTCategory >= p.MinCategory
}

func (c *ChainConfig) pqEpoch() uint64 {
	if c != nil && c.XDPoS != nil && c.XDPoS.Epoch != 0 {
		return c.XDPoS.Epoch
	}
	return 900
}

func (c *ChainConfig) hasPQRow() bool {
	if c == nil {
		return false
	}
	return c.PQBlock != nil || c.PQConsensusBlock != nil || c.PQTxBlock != nil ||
		c.PQFixedVerifyBlock != nil || c.PQBackupSwitchBlock != nil || c.PQStrictBlock != nil ||
		c.XonePQPolicy != nil || c.XonePQProfileLab != nil
}

func (c *ChainConfig) validatePQRows() error {
	if c == nil {
		return nil
	}
	if err := c.validateFrameFee(); err != nil {
		return err
	}
	if !c.hasPQRow() {
		return nil
	}
	if c.ChainID != nil {
		switch c.ChainID.Uint64() {
		case 1, 50, 51:
			return fmt.Errorf("invalid chain config: PQ rows are refused on chain id %s", c.ChainID)
		}
	}
	if c.XDPoS == nil {
		return fmt.Errorf("invalid chain config: PQ rows require XDPoS")
	}
	if c.XonePQProfileLab != nil {
		switch c.XonePQProfileLab.Pair {
		case "ecdsa+leanxmss", "ecdsa+falcon512":
		default:
			return fmt.Errorf("invalid chain config: xonePqProfileLab.pair %q", c.XonePQProfileLab.Pair)
		}
	}
	epoch := c.pqEpoch()
	if c.PQConsensusBlock != nil {
		if epoch == 0 || c.PQConsensusBlock.Uint64()%epoch != 0 {
			return fmt.Errorf("invalid chain config: %w: pqConsensusBlock %v is not a multiple of epoch %d", ErrWrongForkSwitchOrder, c.PQConsensusBlock, epoch)
		}
		if c.XDPoS.V2 != nil && c.XDPoS.V2.SwitchBlock != nil && c.PQConsensusBlock.Cmp(c.XDPoS.V2.SwitchBlock) <= 0 {
			return fmt.Errorf("invalid chain config: %w: pqConsensusBlock %v must be above XDPoS.V2.SwitchBlock %v", ErrWrongForkSwitchOrder, c.PQConsensusBlock, c.XDPoS.V2.SwitchBlock)
		}
	}
	if c.PQBlock != nil && c.PQConsensusBlock != nil && c.PQBlock.Cmp(c.PQConsensusBlock) > 0 {
		return fmt.Errorf("invalid chain config: %w: pqBlock %v is after pqConsensusBlock %v", ErrWrongForkSwitchOrder, c.PQBlock, c.PQConsensusBlock)
	}
	if c.PQTxBlock != nil {
		if c.PQBlock == nil || c.PQTxBlock.Cmp(c.PQBlock) <= 0 {
			return fmt.Errorf("invalid chain config: %w: pqTxBlock %v must be after pqBlock %v", ErrWrongForkSwitchOrder, c.PQTxBlock, c.PQBlock)
		}
	}
	if c.PQFixedVerifyBlock != nil {
		if c.PQFixedVerifyBlock.Sign() == 0 {
			return fmt.Errorf("invalid chain config: pqFixedVerifyBlock must not be 0")
		}
		if c.PQTxBlock == nil || c.PQFixedVerifyBlock.Cmp(c.PQTxBlock) < 0 {
			return fmt.Errorf("invalid chain config: %w: pqFixedVerifyBlock %v requires pqTxBlock %v at or before it", ErrWrongForkSwitchOrder, c.PQFixedVerifyBlock, c.PQTxBlock)
		}
	}
	if c.PQBackupSwitchBlock != nil {
		if epoch == 0 || c.PQBackupSwitchBlock.Uint64()%epoch != 0 {
			return fmt.Errorf("invalid chain config: %w: pqBackupSwitchBlock %v is not a multiple of epoch %d", ErrWrongForkSwitchOrder, c.PQBackupSwitchBlock, epoch)
		}
		if c.PQConsensusBlock != nil && c.PQBackupSwitchBlock.Cmp(c.PQConsensusBlock) < 0 {
			return fmt.Errorf("invalid chain config: %w: pqBackupSwitchBlock %v is before pqConsensusBlock %v", ErrWrongForkSwitchOrder, c.PQBackupSwitchBlock, c.PQConsensusBlock)
		}
	}
	if c.XonePQPolicy != nil {
		if err := c.XonePQPolicy.validate(); err != nil {
			return err
		}
	}
	return nil
}

func (c *ChainConfig) validateFrameFee() error {
	if c == nil || c.XDCFrameFeeRule == "" && c.BogotaTime == nil {
		return nil
	}
	if c.ChainID != nil {
		switch c.ChainID.Uint64() {
		case 50, 51:
			if c.XDCFrameFeeRule != "" || c.BogotaTime != nil {
				return fmt.Errorf("invalid chain config: bogotaTime and xdcFrameFeeRule are refused on chain id %s", c.ChainID)
			}
		}
	}
	if c.XDCFrameFeeRule != "" {
		if c.BogotaTime == nil {
			return fmt.Errorf("invalid chain config: xdcFrameFeeRule requires bogotaTime")
		}
		switch c.XDCFrameFeeRule {
		case "burn", "coinbase":
		default:
			return fmt.Errorf("invalid chain config: xdcFrameFeeRule %q", c.XDCFrameFeeRule)
		}
	}
	return nil
}

func (p *PQPolicy) validate() error {
	if p.Version != 1 {
		return fmt.Errorf("invalid chain config: xonePqPolicy.version %d", p.Version)
	}
	switch p.Consensus.Pair {
	case "ecdsa+mldsa65", "ecdsa+mldsa87":
	default:
		return fmt.Errorf("invalid chain config: xonePqPolicy.consensus.pair %q", p.Consensus.Pair)
	}
	if p.Consensus.Mode != "hybrid" {
		return fmt.Errorf("invalid chain config: xonePqPolicy.consensus.mode %q", p.Consensus.Mode)
	}
	if p.Consensus.Aggregate != "none" {
		return fmt.Errorf("invalid chain config: xonePqPolicy.consensus.aggregate %q", p.Consensus.Aggregate)
	}
	if p.Accounts.Mode != "hybrid" {
		return fmt.Errorf("invalid chain config: xonePqPolicy.accounts.mode %q", p.Accounts.Mode)
	}
	if p.MinCategory < 0 {
		return fmt.Errorf("invalid chain config: xonePqPolicy.minCategory %d", p.MinCategory)
	}
	if p.Activation.PQOnly != nil {
		return fmt.Errorf("invalid chain config: xonePqPolicy.activation.pqOnly is refused")
	}
	seen := make(map[uint16]struct{}, len(p.Accounts.Schemes))
	for _, id := range p.Accounts.Schemes {
		if _, dup := seen[id]; dup {
			return fmt.Errorf("invalid chain config: xonePqPolicy.accounts.schemes repeats %d", id)
		}
		seen[id] = struct{}{}
		row, ok := pqsig.Lookup(id)
		if !ok || !row.Account || row.Stateful {
			return fmt.Errorf("invalid chain config: scheme %d is not an account scheme", id)
		}
		if row.NISTCategory < p.MinCategory {
			return fmt.Errorf("invalid chain config: scheme %d category %d is below minCategory %d", id, row.NISTCategory, p.MinCategory)
		}
	}
	return nil
}

// FrameFeeCoinbase reports whether the whole fee is paid to the coinbase owner.
// An absent rule means coinbase. "burn" pays only the priority fee to the coinbase.
func (c *ChainConfig) FrameFeeCoinbase() bool {
	return c == nil || c.XDCFrameFeeRule != "burn"
}
