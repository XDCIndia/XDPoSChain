// Copyright (c) 2026 XDC Network

package eth

import (
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/p2p"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// profileCapName is the xOneRS RLPx capability whose version is the chain's
// PQ signature profile tag (xoners crates/xone-net rlpx.rs PROFILE_CAP). It has
// no messages. xOneRS refuses at Hello, with UselessPeer, a peer whose tag
// differs from its own, or that has none while it has one (or the reverse).
const profileCapName = "xprof"

// profileTag is the xprof tag of chains with an xonePqProfileLab row. ok is
// false on every other chain: nothing is advertised or checked there, so the
// Hello of those chains is unchanged.
func profileTag(config *params.ChainConfig) (tag uint32, ok bool) {
	tag, ok, err := config.PQProfileTag()
	if err != nil {
		log.Warn("xonePqProfileLab row has no xprof tag, xOneRS peers will refuse this node", "err", err)
		return 0, false
	}
	return tag, ok
}

// makeProfileProtocol is the xprof capability for tag. It takes no message
// codes (Length 0), so it shifts no other protocol's codes; Run only waits for
// the peer to go away.
func makeProfileProtocol(tag uint32) p2p.Protocol {
	return p2p.Protocol{
		Name:    profileCapName,
		Version: uint(tag),
		Length:  0,
		Run: func(_ *p2p.Peer, rw p2p.MsgReadWriter) error {
			for {
				msg, err := rw.ReadMsg()
				if err != nil {
					return err
				}
				msg.Discard()
			}
		},
	}
}

// profileMatches is xOneRS profile_matches on a chain with a profile row: the
// remote Hello must carry the same xprof tag as ours. On every other chain
// (ok false) nothing is checked, so peering there is unchanged; xOneRS itself
// still refuses a tag on one side only.
func profileMatches(tag uint32, ok bool, remote []p2p.Cap) bool {
	if !ok {
		return true
	}
	for _, c := range remote {
		if c.Name == profileCapName {
			return c.Version == uint(tag)
		}
	}
	return false
}
