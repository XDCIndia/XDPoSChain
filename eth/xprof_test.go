// Copyright (c) 2026 XDC Network

package eth

import (
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/p2p"
	"github.com/XinFinOrg/XDPoSChain/params"
)

func TestProfileMatches(t *testing.T) {
	base := []p2p.Cap{{Name: "eth", Version: 100}, {Name: "snap", Version: 1}}
	with := func(v uint) []p2p.Cap {
		return append(append([]p2p.Cap{}, base...), p2p.Cap{Name: profileCapName, Version: v})
	}
	if !profileMatches(0, false, base) {
		t.Error("no tag on either side must match")
	}
	if !profileMatches(7, true, with(7)) {
		t.Error("equal tags must match")
	}
	if profileMatches(7, true, with(8)) {
		t.Error("different tags must not match")
	}
	if profileMatches(7, true, base) {
		t.Error("a remote without a tag must not match when we have one")
	}
	if !profileMatches(0, false, with(7)) {
		t.Error("a chain without a profile row must check nothing")
	}
}

func TestProfileProtocolOnlyOnProfileChains(t *testing.T) {
	if _, ok := profileTag(&params.ChainConfig{}); ok {
		t.Fatal("a chain without a profile row must not get a tag")
	}
	cfg := &params.ChainConfig{XonePQProfileLab: &params.PQProfileLab{
		ProfileID: 1, ForkID: 1, Pair: "ecdsa+falcon512", TimeoutForm: "roundOnly",
		LeafRule:        params.PQProfileLeafRule{Kind: "fixed", OriginRound: 1, Stride: 3},
		SwitchCommittee: "headView", RosterCheck: "setOnly", MissingInputs: "pendingNotCounted",
		KeysetVersion: 1, KeysetHash: common.HexToHash("0x36b83a3ac37b439bfeaccd97dc2d3cf8126237fde25c1fc68a9d2c5c9b7da05a"),
	}}
	tag, ok := profileTag(cfg)
	if !ok || tag != 0xaada9b86 {
		t.Fatalf("5053 row: tag %#08x ok %v, want 0xaada9b86", tag, ok)
	}
	p := makeProfileProtocol(tag)
	if p.Name != "xprof" || p.Version != 0xaada9b86 || p.Length != 0 {
		t.Fatalf("protocol %s/%d length %d", p.Name, p.Version, p.Length)
	}
	// An unknown pair (falcon1024 has no xOneRS tag byte yet) advertises nothing.
	cfg.XonePQProfileLab.Pair = "ecdsa+falcon1024"
	if _, ok := profileTag(cfg); ok {
		t.Fatal("a row without a tag must not advertise xprof")
	}
}
