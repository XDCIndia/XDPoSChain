// Copyright (c) 2026 XDC Network

package params

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/hexutil"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/crypto/pqprofile"
	"github.com/XinFinOrg/XDPoSChain/crypto/pqsig"
)

// PQProfileLab is the xonePqProfileLab genesis row of the lab profile chains
// (5052 leanXMSS, 5053 Falcon-512): the row of xOneRS xone-chainspec PqProfile,
// field for field. Every field is required and an unknown key is refused.
type PQProfileLab struct {
	ProfileID       uint32            `json:"profileId"`
	ForkID          uint32            `json:"forkId"`
	Pair            string            `json:"pair"`
	TimeoutForm     string            `json:"timeoutForm"`
	LeafRule        PQProfileLeafRule `json:"leafRule"`
	SwitchCommittee string            `json:"switchCommittee"`
	RosterCheck     string            `json:"rosterCheck"`
	MissingInputs   string            `json:"missingInputs"`
	KeysetVersion   uint32            `json:"keysetVersion"`
	KeysetHash      common.Hash       `json:"keysetHash"`
	Keys            []PQProfileKey    `json:"keys"`
	NextKeysets     []PQProfileKeyset `json:"nextKeysets,omitempty"`
}

// PQProfileLeafRule is {"kind":"fixed","originRound":R,"stride":3|4}.
type PQProfileLeafRule struct {
	Kind        string `json:"kind"`
	OriginRound uint64 `json:"originRound,omitempty"`
	Stride      uint8  `json:"stride,omitempty"`
}

// PQProfileKey is one masternode of a key set.
type PQProfileKey struct {
	Address   common.Address `json:"address"`
	PublicKey hexutil.Bytes  `json:"publicKey"`
	Leaves    *[2]uint32     `json:"leaves,omitempty"`
	Pop       hexutil.Bytes  `json:"pop,omitempty"`
}

// PQProfileKeyset is a key set that takes over at FromEpoch.
type PQProfileKeyset struct {
	KeysetVersion uint32         `json:"keysetVersion"`
	FromEpoch     uint64         `json:"fromEpoch"`
	KeysetHash    common.Hash    `json:"keysetHash"`
	OriginRound   *uint64        `json:"originRound,omitempty"`
	Keys          []PQProfileKey `json:"keys"`
}

func strictDecode(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// UnmarshalJSON rejects a key this client does not know.
func (p *PQProfileLab) UnmarshalJSON(data []byte) error {
	type plain PQProfileLab
	var d plain
	if err := strictDecode(data, &d); err != nil {
		return err
	}
	*p = PQProfileLab(d)
	return nil
}

// UnmarshalJSON rejects a key this client does not know.
func (r *PQProfileLeafRule) UnmarshalJSON(data []byte) error {
	type plain PQProfileLeafRule
	var d plain
	if err := strictDecode(data, &d); err != nil {
		return err
	}
	*r = PQProfileLeafRule(d)
	return nil
}

// UnmarshalJSON rejects a key this client does not know.
func (k *PQProfileKey) UnmarshalJSON(data []byte) error {
	type plain PQProfileKey
	var d plain
	if err := strictDecode(data, &d); err != nil {
		return err
	}
	*k = PQProfileKey(d)
	return nil
}

// UnmarshalJSON rejects a key this client does not know.
func (k *PQProfileKeyset) UnmarshalJSON(data []byte) error {
	type plain PQProfileKeyset
	var d plain
	if err := strictDecode(data, &d); err != nil {
		return err
	}
	*k = PQProfileKeyset(d)
	return nil
}

func cloneKeys(keys []PQProfileKey) []PQProfileKey {
	if keys == nil {
		return nil
	}
	out := make([]PQProfileKey, len(keys))
	for i, k := range keys {
		out[i] = PQProfileKey{Address: k.Address, PublicKey: slices.Clone(k.PublicKey), Pop: slices.Clone(k.Pop)}
		if k.Leaves != nil {
			l := *k.Leaves
			out[i].Leaves = &l
		}
	}
	return out
}

func (p *PQProfileLab) clone() *PQProfileLab {
	if p == nil {
		return nil
	}
	out := *p
	out.Keys = cloneKeys(p.Keys)
	if p.NextKeysets != nil {
		out.NextKeysets = make([]PQProfileKeyset, len(p.NextKeysets))
		for i, k := range p.NextKeysets {
			out.NextKeysets[i] = k
			out.NextKeysets[i].Keys = cloneKeys(k.Keys)
			if k.OriginRound != nil {
				v := *k.OriginRound
				out.NextKeysets[i].OriginRound = &v
			}
		}
	}
	return &out
}

func (p *PQProfileLab) equal(o *PQProfileLab) bool {
	if p == nil || o == nil {
		return p == nil && o == nil
	}
	a, _ := json.Marshal(p)
	b, _ := json.Marshal(o)
	return bytes.Equal(a, b)
}

// ComputeProfileKeysetHash is keccak256 over the rows in file order, per row
// address || u16 len(pk) || pk || u32 first_leaf || u32 last_leaf || u16 len(pop) || pop
// (xone-chainspec PqProfile::compute_keyset_hash).
func ComputeProfileKeysetHash(keys []PQProfileKey) common.Hash {
	var buf []byte
	for _, k := range keys {
		buf = append(buf, k.Address[:]...)
		buf = binary.BigEndian.AppendUint16(buf, uint16(len(k.PublicKey)))
		buf = append(buf, k.PublicKey...)
		var lo, hi uint32
		if k.Leaves != nil {
			lo, hi = k.Leaves[0], k.Leaves[1]
		}
		buf = binary.BigEndian.AppendUint32(buf, lo)
		buf = binary.BigEndian.AppendUint32(buf, hi)
		buf = binary.BigEndian.AppendUint16(buf, uint16(len(k.Pop)))
		buf = append(buf, k.Pop...)
	}
	return crypto.Keccak256Hash(buf)
}

// ProfileKeyset is the key set in force in one epoch.
type ProfileKeyset struct {
	Version     uint32
	FromEpoch   uint64
	OriginRound uint64
	Hash        common.Hash
	Keys        []PQProfileKey
}

// KeysetAt is the last key set whose FromEpoch is at or below epoch, else the
// genesis set (PqProfile::keyset_at).
func (p *PQProfileLab) KeysetAt(epoch uint64) ProfileKeyset {
	ks := ProfileKeyset{Version: p.KeysetVersion, OriginRound: p.LeafRule.OriginRound, Hash: p.KeysetHash, Keys: p.Keys}
	for _, n := range p.NextKeysets {
		if n.FromEpoch <= epoch {
			ks = ProfileKeyset{Version: n.KeysetVersion, FromEpoch: n.FromEpoch, OriginRound: p.LeafRule.OriginRound, Hash: n.KeysetHash, Keys: n.Keys}
			if n.OriginRound != nil {
				ks.OriginRound = *n.OriginRound
			}
		}
	}
	return ks
}

// ProfilePair is the parsed pair of the row, PairNone without a row.
func (c *ChainConfig) ProfilePair() pqprofile.Pair {
	if c == nil || c.XonePQProfileLab == nil {
		return pqprofile.PairNone
	}
	p, err := pqprofile.ParsePair(c.XonePQProfileLab.Pair)
	if err != nil {
		return pqprofile.PairNone
	}
	return p
}

func (c *ChainConfig) validateProfileRow() error {
	p := c.XonePQProfileLab
	bad := func(format string, a ...any) error {
		return fmt.Errorf("invalid chain config: xonePqProfileLab: "+format, a...)
	}
	pair, err := pqprofile.ParsePair(p.Pair)
	if err != nil {
		return bad("%v", err)
	}
	if c.PQConsensusBlock != nil || c.XonePQPolicy != nil || c.PQBackupSwitchBlock != nil {
		return bad("a profile chain must not also set pqConsensusBlock, pqBackupSwitchBlock or xonePqPolicy")
	}
	if c.XDPoS.V2 == nil || c.XDPoS.V2.SwitchBlock == nil {
		return bad("requires XDPoS.v2")
	}
	switch p.TimeoutForm {
	case "withGap", "roundOnly":
	default:
		return bad("timeoutForm %q", p.TimeoutForm)
	}
	switch p.LeafRule.Kind {
	case "fixed":
		if p.LeafRule.Stride != 3 && p.LeafRule.Stride != 4 {
			return bad("leafRule.stride %d, want 3 or 4", p.LeafRule.Stride)
		}
	case "carriedCounter":
		return bad("leafRule carriedCounter has no specification")
	default:
		return bad("leafRule.kind %q", p.LeafRule.Kind)
	}
	switch p.SwitchCommittee {
	case "headView", "fromRound":
	default:
		return bad("switchCommittee %q", p.SwitchCommittee)
	}
	if p.RosterCheck != "setOnly" {
		return bad("rosterCheck %q (exactOrder has no specification)", p.RosterCheck)
	}
	if p.MissingInputs != "pendingNotCounted" {
		return bad("missingInputs %q", p.MissingInputs)
	}
	chainID := uint64(0)
	if c.ChainID != nil {
		chainID = c.ChainID.Uint64()
	}
	if err := validateProfileKeys(pair, chainID, p.ProfileID, p.Keys, p.KeysetHash); err != nil {
		return bad("keys: %v", err)
	}
	prev, prevEpoch := p.KeysetVersion, uint64(0)
	for i, n := range p.NextKeysets {
		if n.KeysetVersion != prev+1 {
			return bad("nextKeysets[%d].keysetVersion %d, want %d", i, n.KeysetVersion, prev+1)
		}
		if n.FromEpoch <= prevEpoch {
			return bad("nextKeysets[%d].fromEpoch %d does not go up", i, n.FromEpoch)
		}
		if err := validateProfileKeys(pair, chainID, p.ProfileID, n.Keys, n.KeysetHash); err != nil {
			return bad("nextKeysets[%d]: %v", i, err)
		}
		if !sameAddresses(p.Keys, n.Keys) {
			return bad("nextKeysets[%d] names other validators", i)
		}
		prev, prevEpoch = n.KeysetVersion, n.FromEpoch
	}
	return nil
}

func sameAddresses(a, b []PQProfileKey) bool {
	if len(a) != len(b) {
		return false
	}
	set := make(map[common.Address]bool, len(a))
	for _, k := range a {
		set[k.Address] = true
	}
	for _, k := range b {
		if !set[k.Address] {
			return false
		}
	}
	return true
}

func validateProfileKeys(pair pqprofile.Pair, chainID uint64, profileID uint32, keys []PQProfileKey, hash common.Hash) error {
	if len(keys) == 0 {
		return fmt.Errorf("empty key set")
	}
	pkLen, _ := pair.Sizes()
	seen := make(map[common.Address]bool, len(keys))
	for i, k := range keys {
		if seen[k.Address] {
			return fmt.Errorf("row %d repeats %s", i, k.Address)
		}
		seen[k.Address] = true
		if len(k.PublicKey) != pkLen {
			return fmt.Errorf("row %d public key is %d bytes, want %d", i, len(k.PublicKey), pkLen)
		}
		if pair.Stateful() {
			if k.Leaves == nil || k.Leaves[0] > k.Leaves[1] {
				return fmt.Errorf("row %d needs a leaf range first <= last", i)
			}
		} else if k.Leaves != nil {
			return fmt.Errorf("row %d has a leaf range on a stateless pair", i)
		}
		if len(k.Pop) == 0 || !pqprofile.VerifyPop(pair, chainID, profileID, k.Address, k.PublicKey, k.Pop) {
			return fmt.Errorf("row %d (%s) has no valid proof of possession", i, k.Address)
		}
	}
	if got := ComputeProfileKeysetHash(keys); got != hash {
		return fmt.Errorf("keysetHash %s, the rows hash to %s", hash, got)
	}
	return nil
}

// validateConsensusAlg refuses a hybrid consensus pair the scheme table cannot
// verify, so the engine never falls back to another algorithm.
func (c *ChainConfig) validateConsensusAlg() error {
	alg := c.ConsensusAlg()
	row, ok := pqsig.Lookup(alg)
	if !ok || row.Family != pqsig.FamilyMLDSA || row.SignatureSize == 0 || row.PublicKeySize == 0 {
		return fmt.Errorf("invalid chain config: consensus algorithm %#04x is not a verifiable ML-DSA row", alg)
	}
	return nil
}
