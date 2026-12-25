// Copyright (c) 2026 XDC Network
//
// Lab profile chains 5052 (ECDSA + leanXMSS) and 5053 (ECDSA + Falcon-512): the
// verify side of crates/xone-consensus/src/v2/profile.rs of xOneSH/xOneRS.
// One signature item is the 65-byte ECDSA half then the PQ signature of the
// pair, no length byte and no id. Both halves sign the 36-byte typed message;
// the ECDSA half signs its first 32 bytes, keccak256(preimage). A 65-byte item,
// a missing or invalid PQ half, a signer without exactly one key row, or a
// leanXMSS leaf that is not the rule's is refused. Nothing falls back to the
// classical check. This client has no profile signer: it follows only.

package engine_v2

import (
	"errors"
	"fmt"
	"slices"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	xdposutils "github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/crypto/pqprofile"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/rlp"
)

// profileScheme is one message's verifier (ProfileScheme of xOneRS): the
// intent as signed, its 36 bytes, the key rows and the leaf rule of the key set
// in force in the intent's epoch.
type profileScheme struct {
	pair   pqprofile.Pair
	intent pqprofile.Intent
	msg    pqprofile.Msg36
	keys   []params.PQProfileKey
	rule   pqprofile.LeafRule
}

// profileOn reports whether the chain has a profile row with a known pair.
func (x *XDPoS_v2) profileOn() bool {
	return x != nil && x.chainConfig != nil && x.chainConfig.ProfilePair() != pqprofile.PairNone
}

// profileActive reports whether block num is a V2 block of a profile chain.
func (x *XDPoS_v2) profileActive(num uint64) bool {
	return x.profileOn() && x.config.V2 != nil && x.config.V2.SwitchBlock != nil && num > x.config.V2.SwitchBlock.Uint64()
}

// profileEpoch is switch_epoch + round / epoch (profile::epoch_number).
func (x *XDPoS_v2) profileEpoch(round uint64) uint64 {
	return x.config.V2.SwitchEpoch + round/x.config.Epoch
}

// newProfileScheme writes the profile's own fields over the intent, as
// ProfileScheme::new does, and zeroes the head fields of a round-only timeout.
func (x *XDPoS_v2) newProfileScheme(in pqprofile.Intent) *profileScheme {
	p := x.chainConfig.XonePQProfileLab
	ks := p.KeysetAt(in.Epoch)
	in.ProfileID = p.ProfileID
	in.ForkID = p.ForkID
	in.KeysetVersion = ks.Version
	in.KeysetHash = ks.Hash
	if in.Kind == pqprofile.KindTimeout && p.TimeoutForm == "roundOnly" {
		in = in.RoundOnlyTimeout(p.ProfileID)
	}
	return &profileScheme{
		pair:   x.chainConfig.ProfilePair(),
		intent: in,
		msg:    in.Msg36(),
		keys:   ks.Keys,
		rule:   pqprofile.LeafRule{OriginRound: ks.OriginRound, Stride: uint64(p.LeafRule.Stride), EpochLen: x.config.Epoch, GapLen: x.config.Gap},
	}
}

func (x *XDPoS_v2) profileBase(kind pqprofile.Kind, round, epoch, gap uint64, payload common.Hash) pqprofile.Intent {
	return pqprofile.Intent{Kind: kind, ChainID: x.chainConfig.ChainID.Uint64(), Genesis: x.genesisHash(), Round: round, Epoch: epoch, Gap: gap, Payload: payload}
}

// profileVote is the scheme of a vote of info in the epoch of gap: payload
// keccak256(rlp(BlockInfo)). Nil on a chain without a profile.
func (x *XDPoS_v2) profileVote(info *types.BlockInfo, gap uint64) *profileScheme {
	if !x.profileOn() || info == nil {
		return nil
	}
	enc, _ := rlp.EncodeToBytes(info)
	round := uint64(info.Round)
	return x.newProfileScheme(x.profileBase(pqprofile.KindVote, round, x.profileEpoch(round), gap, crypto.Keccak256Hash(enc)))
}

// profileTimeout is the scheme of a timeout of round with gap: payload zero.
// The key set is the one of the round's epoch. With switchCommittee headView
// xOneRS takes the head's epoch; the two differ only in a switch round of a
// chain with nextKeysets.
func (x *XDPoS_v2) profileTimeout(round types.Round, gap uint64) *profileScheme {
	if !x.profileOn() {
		return nil
	}
	r := uint64(round)
	return x.newProfileScheme(x.profileBase(pqprofile.KindTimeout, r, x.profileEpoch(r), gap, common.Hash{}))
}

// profileSeal is the scheme of the proposer seal of header, for the gap of the
// header's epoch: gapOf is the gap block of that epoch.
func (x *XDPoS_v2) profileSeal(header *types.Header, round types.Round, gap uint64) *profileScheme {
	r := uint64(round)
	return x.newProfileScheme(x.profileBase(pqprofile.KindSeal, r, x.profileEpoch(r), gap, x.sealHash(header)))
}

// profileGap is seal_gap: (switch - switch % epoch) - gap, saturating.
func (x *XDPoS_v2) profileGap(switchNum uint64) uint64 {
	base := switchNum - switchNum%x.config.Epoch
	if base < x.config.Gap {
		return 0
	}
	return base - x.config.Gap
}

var errProfileItem = errors.New("profile signature item refused")

// item checks one signature item in xOneRS order: exact length, ECDSA recovery
// over keccak256(preimage), exactly one key row, the PQ half over the 36 bytes,
// then for a stateful pair the carried leaf.
func (s *profileScheme) item(sig []byte) (common.Address, error) {
	want := s.pair.ItemSize()
	if want == 0 || len(sig) != want {
		return common.Address{}, fmt.Errorf("%w: %s item of %d bytes, the pair takes exactly %d", errProfileItem, s.intent.Kind, len(sig), want)
	}
	ec, pq := sig[:65], sig[65:]
	if !hasLowS(ec) {
		return common.Address{}, fmt.Errorf("%w: %s ECDSA half has a high S value", errProfileItem, s.intent.Kind)
	}
	pub, err := crypto.SigToPub(s.msg[:32], ec)
	if err != nil {
		return common.Address{}, fmt.Errorf("%w: %s ECDSA half: %v", errProfileItem, s.intent.Kind, err)
	}
	who := crypto.PubkeyToAddress(*pub)
	var row *params.PQProfileKey
	for i := range s.keys {
		if s.keys[i].Address == who {
			if row != nil {
				return who, fmt.Errorf("%w: %s has more than one key row", errProfileItem, who)
			}
			row = &s.keys[i]
		}
	}
	if row == nil {
		return who, fmt.Errorf("%w: %s has no row in the profile key table", errProfileItem, who)
	}
	leaf, carried, ok := s.pair.Verify(row.PublicKey, &s.msg, s.intent.Kind, pq)
	if !ok {
		return who, fmt.Errorf("%w: %s of %s has no valid %s half", errProfileItem, s.intent.Kind, who, s.pair)
	}
	if s.pair.Stateful() {
		if !carried {
			return who, fmt.Errorf("%w: leaf of %s: no leaf carried", errProfileItem, who)
		}
		rule, err := s.rule.Leaf(&s.intent)
		if err != nil || rule != leaf {
			return who, fmt.Errorf("%w: leaf of %s: %d is not the leaf of the rule (%d, %v)", errProfileItem, who, leaf, rule, err)
		}
		if row.Leaves == nil || leaf < row.Leaves[0] || leaf > row.Leaves[1] {
			return who, fmt.Errorf("%w: leaf of %s: %d is outside the key row's range", errProfileItem, who, leaf)
		}
		if leaf == 0 {
			return who, fmt.Errorf("%w: leaf of %s: leaf 0 is the proof of possession", errProfileItem, who)
		}
	} else if carried {
		return who, fmt.Errorf("%w: %s carried a leaf on a stateless pair", errProfileItem, who)
	}
	return who, nil
}

// certSigners is precheck then item for every distinct signature: at most
// committee items, each of the exact size, before any signature is read. It
// returns one signature per signer. Any refused item refuses the certificate.
func (s *profileScheme) certSigners(sigs []types.Signature, committee int) ([]types.Signature, []common.Address, error) {
	if len(sigs) > committee {
		return nil, nil, fmt.Errorf("%w: %d signature items, the committee has %d", errProfileItem, len(sigs), committee)
	}
	want := s.pair.ItemSize()
	for _, sig := range sigs {
		if len(sig) != want {
			return nil, nil, fmt.Errorf("%w: signature item of %d bytes, the pair takes exactly %d", errProfileItem, len(sig), want)
		}
	}
	var (
		unique  []types.Signature
		signers []common.Address
	)
	for _, sig := range sigs {
		who, err := s.item(sig)
		if err != nil {
			return nil, nil, err
		}
		if !slices.Contains(signers, who) {
			unique = append(unique, sig)
			signers = append(signers, who)
		}
	}
	return unique, signers, nil
}

// profileSealSigner checks both halves of the seal of a V2 header of a profile
// chain. switchNum is the epoch switch block of the header's epoch.
func (x *XDPoS_v2) profileSealSigner(header *types.Header, switchNum uint64) (common.Address, error) {
	var extra types.ExtraFields_v2
	if err := xdposutils.DecodeBytesExtraFields(header.Extra, &extra); err != nil {
		return common.Address{}, fmt.Errorf("block %d: profile seal: %v", header.Number, err)
	}
	s := x.profileSeal(header, extra.Round, x.profileGap(switchNum))
	who, err := s.item(header.Validator)
	if err != nil {
		return who, fmt.Errorf("block %d: seal: %w", header.Number, err)
	}
	return who, nil
}

// profileSwitchOf is the epoch switch block number of header's epoch.
func (x *XDPoS_v2) profileSwitchOf(chain consensus.ChainReader, parents []*types.Header, header *types.Header) (uint64, error) {
	isSwitch, _, err := x.IsEpochSwitch(header)
	if err != nil {
		return 0, err
	}
	if isSwitch {
		return header.Number.Uint64(), nil
	}
	info, err := x.getEpochSwitchInfo(chain, parents, header.ParentHash)
	if err != nil {
		return 0, fmt.Errorf("epoch switch of block %d: %v", header.Number, err)
	}
	return info.EpochSwitchBlockInfo.Number.Uint64(), nil
}

// profileSwitchFromHeader derives the switch block of header's epoch without a
// chain: the header itself when it is a switch block, else the gap of its QC
// (the QC certifies the parent, which is in the header's epoch) is used in
// profileGap through gapToSwitch.
func (x *XDPoS_v2) profileSealSignerHeaderOnly(header *types.Header) (common.Address, error) {
	isSwitch, _, err := x.IsEpochSwitch(header)
	if err != nil {
		return common.Address{}, err
	}
	if isSwitch {
		return x.profileSealSigner(header, header.Number.Uint64())
	}
	var extra types.ExtraFields_v2
	if err := xdposutils.DecodeBytesExtraFields(header.Extra, &extra); err != nil {
		return common.Address{}, err
	}
	if extra.QuorumCert == nil {
		return common.Address{}, fmt.Errorf("block %d: no QC", header.Number)
	}
	s := x.profileSeal(header, extra.Round, extra.QuorumCert.GapNumber)
	who, err := s.item(header.Validator)
	if err != nil {
		return who, fmt.Errorf("block %d: seal: %w", header.Number, err)
	}
	return who, nil
}
