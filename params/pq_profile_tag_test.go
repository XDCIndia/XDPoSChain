// Copyright (c) 2026 XDC Network

package params

import (
	"errors"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
)

// The expected tags come from xOneRS 69e80a1 PqProfile::tag
// (crates/xone-chainspec), run on the same rows.
func labRow(pair string, hash string) *PQProfileLab {
	return &PQProfileLab{
		ProfileID: 1, ForkID: 1, Pair: pair, TimeoutForm: "roundOnly",
		LeafRule:        PQProfileLeafRule{Kind: "fixed", OriginRound: 1, Stride: 3},
		SwitchCommittee: "headView", RosterCheck: "setOnly", MissingInputs: "pendingNotCounted",
		KeysetVersion: 1, KeysetHash: common.HexToHash(hash),
	}
}

func syntheticRow(pair string) *PQProfileLab {
	return &PQProfileLab{
		ProfileID: 7, ForkID: 3, Pair: pair, TimeoutForm: "withGap",
		LeafRule:        PQProfileLeafRule{Kind: "fixed", OriginRound: 0x0102030405060708, Stride: 4},
		SwitchCommittee: "fromRound", RosterCheck: "setOnly", MissingInputs: "pendingNotCounted",
		KeysetVersion: 2, KeysetHash: common.BytesToHash(bytes32(0x11)),
	}
}

func bytes32(b byte) []byte {
	out := make([]byte, 32)
	for i := range out {
		out[i] = b
	}
	return out
}

func TestPQProfileTagMatchesXoneRS(t *testing.T) {
	origin := uint64(9000)
	withNext := syntheticRow("ecdsa+mldsa65")
	withNext.NextKeysets = []PQProfileKeyset{
		{KeysetVersion: 3, FromEpoch: 10, KeysetHash: common.BytesToHash(bytes32(0x22)), OriginRound: &origin},
		{KeysetVersion: 4, FromEpoch: 20, KeysetHash: common.BytesToHash(bytes32(0x33))},
	}
	carried := syntheticRow("ecdsa+mldsa65")
	carried.LeafRule = PQProfileLeafRule{Kind: "carriedCounter"}
	carried.TimeoutForm, carried.SwitchCommittee, carried.RosterCheck = "roundOnly", "headView", "exactOrder"
	for _, tc := range []struct {
		name string
		row  *PQProfileLab
		want uint32
	}{
		// The rows of the live genesis files of chains 5052 and 5053.
		{"5052 leanxmss", labRow("ecdsa+leanxmss", "0xad8bc2396357ff94b9fe4f6c60403471e832610c304fa22a305371ce8bfcee73"), 0x6563bd05},
		{"5053 falcon512", labRow("ecdsa+falcon512", "0x36b83a3ac37b439bfeaccd97dc2d3cf8126237fde25c1fc68a9d2c5c9b7da05a"), 0xaada9b86},
		{"synthetic leanxmss", syntheticRow("ecdsa+leanxmss"), 0xf0b0861a},
		{"synthetic mldsa65", syntheticRow("ecdsa+mldsa65"), 0x55d01bbe},
		{"synthetic falcon512", syntheticRow("ecdsa+falcon512"), 0x40016851},
		// pair byte 3, as xOneRS PqProfile::tag gives ecdsa+falcon1024
		{"synthetic falcon1024", syntheticRow("ecdsa+falcon1024"), 0x8069fb8c},
		{"synthetic mldsa65 next key sets", withNext, 0x253d85b9},
		{"synthetic carried counter", carried, 0x7fabfc35},
	} {
		got, err := tc.row.Tag()
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got != tc.want {
			t.Errorf("%s: tag %#08x, want %#08x", tc.name, got, tc.want)
		}
	}
}

// A pair or rule xOneRS has no tag byte for gets no made-up tag.
func TestPQProfileTagRefusesUnknownFields(t *testing.T) {
	for _, mut := range []func(*PQProfileLab){
		func(p *PQProfileLab) { p.Pair = "ecdsa+falcon2048" },
		func(p *PQProfileLab) { p.TimeoutForm = "" },
		func(p *PQProfileLab) { p.SwitchCommittee = "" },
		func(p *PQProfileLab) { p.RosterCheck = "" },
		func(p *PQProfileLab) { p.MissingInputs = "" },
		func(p *PQProfileLab) { p.LeafRule = PQProfileLeafRule{Kind: "other"} },
	} {
		row := syntheticRow("ecdsa+mldsa65")
		mut(row)
		if _, err := row.Tag(); !errors.Is(err, ErrPQProfileTagUnknown) {
			t.Errorf("row %+v: err %v, want ErrPQProfileTagUnknown", row, err)
		}
	}
}

func TestChainConfigPQProfileTag(t *testing.T) {
	if _, ok, err := (&ChainConfig{}).PQProfileTag(); ok || err != nil {
		t.Fatalf("no row: ok %v err %v, want no tag", ok, err)
	}
	cfg := &ChainConfig{XonePQProfileLab: labRow("ecdsa+falcon512", "0x36b83a3ac37b439bfeaccd97dc2d3cf8126237fde25c1fc68a9d2c5c9b7da05a")}
	if tag, ok, err := cfg.PQProfileTag(); !ok || err != nil || tag != 0xaada9b86 {
		t.Fatalf("5053 row: tag %#08x ok %v err %v", tag, ok, err)
	}
}
