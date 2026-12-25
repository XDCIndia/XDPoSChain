// Copyright (c) 2026 XDC Network

package engine_v2

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// TestSealProofDigestVectors is xOneRS
// pq_sidecar::tests::v06_seal_binds_the_epoch_proof_hash_only_from_its_row
// (spec section 7.1), with pqV06SealProofBlock 10 checked at 9, 10 and 11.
func TestSealProofDigestVectors(t *testing.T) {
	digest := common.BytesToHash(bytes.Repeat([]byte{7}, 32))
	one := common.BytesToHash(bytes.Repeat([]byte{1}, 32))
	zero := common.Hash{}
	active := common.HexToHash("0x2cb0811af890b80ef8c544103bc8d251e6dd6681050287e6655b4ab678f57e45")
	activeZero := common.HexToHash("0x5ee51eb159c71a8e8e6cd63802f8b11ac8b80470f43351daa056db35649c57ac")

	never := &params.ChainConfig{ChainID: big.NewInt(5150)}
	row := never.Clone()
	row.PQV06SealProofBlock = big.NewInt(10)
	h := func(n int64, p *common.Hash) *types.Header {
		hd := &types.Header{Number: big.NewInt(n)}
		hd.SetEpochProofHash(p)
		return hd
	}
	for _, c := range []struct {
		cfg  *params.ChainConfig
		h    *types.Header
		want common.Hash
	}{
		{never, h(10, &one), digest},
		{row, h(9, &one), digest},
		{row, h(10, &one), active},
		{row, h(11, &one), active},
		{row, h(10, &zero), activeZero},
		{row, h(11, nil), digest}, // no epoch proof slot
	} {
		if got := sealProofDigest(c.cfg, c.h, digest); got != c.want {
			t.Errorf("block %v row %v: %x, want %x", c.h.Number, c.cfg.PQV06SealProofBlock, got, c.want)
		}
	}
}
