// Copyright (c) 2026 XDC Network

package params

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/XinFinOrg/XDPoSChain/crypto"
)

// ErrPQProfileTagUnknown is returned for a row whose fields have no xOneRS tag byte.
var ErrPQProfileTagUnknown = errors.New("xonePqProfileLab: no xprof tag for this row")

// Tag is xOneRS PqProfile::tag (crates/xone-chainspec): the first 4 bytes,
// big-endian, of keccak256 over profileId, forkId (u32), the pair, timeout
// form, leaf rule (0 || u64 originRound || u8 stride for "fixed", 1 for
// "carriedCounter"), switch committee, roster check and missing-inputs bytes,
// keysetVersion (u32) and keysetHash, then for each next key set its version
// (u32), fromEpoch (u64), originRound (u64, all ones when absent) and hash.
// xOneRS advertises it as the version of the RLPx "xprof" capability and
// refuses a peer whose tag differs. A field xOneRS has no byte for (for
// example a pair it does not define) is an error.
func (p *PQProfileLab) Tag() (uint32, error) {
	if p == nil {
		return 0, ErrPQProfileTagUnknown
	}
	unknown := func(field, v string) (uint32, error) {
		return 0, fmt.Errorf("%w: %s %q", ErrPQProfileTagUnknown, field, v)
	}
	b := make([]byte, 0, 64+len(p.NextKeysets)*52)
	b = binary.BigEndian.AppendUint32(b, p.ProfileID)
	b = binary.BigEndian.AppendUint32(b, p.ForkID)
	switch p.Pair {
	case "ecdsa+leanxmss":
		b = append(b, 0)
	case "ecdsa+mldsa65":
		b = append(b, 1)
	case "ecdsa+falcon512":
		b = append(b, 2)
	case "ecdsa+falcon1024":
		b = append(b, 3)
	default:
		return unknown("pair", p.Pair)
	}
	switch p.TimeoutForm {
	case "withGap":
		b = append(b, 0)
	case "roundOnly":
		b = append(b, 1)
	default:
		return unknown("timeoutForm", p.TimeoutForm)
	}
	switch p.LeafRule.Kind {
	case "fixed":
		b = append(b, 0)
		b = binary.BigEndian.AppendUint64(b, p.LeafRule.OriginRound)
		b = append(b, p.LeafRule.Stride)
	case "carriedCounter":
		b = append(b, 1)
	default:
		return unknown("leafRule.kind", p.LeafRule.Kind)
	}
	switch p.SwitchCommittee {
	case "headView":
		b = append(b, 0)
	case "fromRound":
		b = append(b, 1)
	default:
		return unknown("switchCommittee", p.SwitchCommittee)
	}
	switch p.RosterCheck {
	case "setOnly":
		b = append(b, 0)
	case "exactOrder":
		b = append(b, 1)
	default:
		return unknown("rosterCheck", p.RosterCheck)
	}
	switch p.MissingInputs {
	case "pendingNotCounted":
		b = append(b, 0)
	default:
		return unknown("missingInputs", p.MissingInputs)
	}
	b = binary.BigEndian.AppendUint32(b, p.KeysetVersion)
	b = append(b, p.KeysetHash[:]...)
	for _, k := range p.NextKeysets {
		b = binary.BigEndian.AppendUint32(b, k.KeysetVersion)
		b = binary.BigEndian.AppendUint64(b, k.FromEpoch)
		origin := ^uint64(0)
		if k.OriginRound != nil {
			origin = *k.OriginRound
		}
		b = binary.BigEndian.AppendUint64(b, origin)
		b = append(b, k.KeysetHash[:]...)
	}
	h := crypto.Keccak256(b)
	return binary.BigEndian.Uint32(h[:4]), nil
}

// PQProfileTag is the xprof tag of the chain's xonePqProfileLab row. ok is
// false on every chain without a row: nothing is advertised or checked there.
func (c *ChainConfig) PQProfileTag() (tag uint32, ok bool, err error) {
	if c == nil || c.XonePQProfileLab == nil {
		return 0, false, nil
	}
	tag, err = c.XonePQProfileLab.Tag()
	if err != nil {
		return 0, false, err
	}
	return tag, true, nil
}
