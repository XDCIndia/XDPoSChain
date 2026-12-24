// Copyright (c) 2026 XDC Network

package engine_v2

import (
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
)

// A 1-block lag behind the block of the latest QC (the QC arrived first, the block is on its
// way) does not gate proposing and voting; a real lag does (live 5150: the node was gated on
// almost every head and missed its turns).
func TestLagGateAllowsTheCertifiedBlockInFlight(t *testing.T) {
	x := newIsolated(loadV06Config(t, "5150"), rawdb.NewMemoryDatabase(), nil, nil)
	head := &types.Header{Number: big.NewInt(1000)}
	qcAt := func(n int64) {
		x.highestQuorumCert = &types.QuorumCert{ProposedBlockInfo: &types.BlockInfo{Number: big.NewInt(n)}}
	}
	peer := uint64(1001)
	x.HookPeerHead = func() uint64 { return peer }
	for _, c := range []struct {
		qc   int64
		peer uint64
		lag  bool
	}{
		{1000, 1001, false}, // synced
		{1001, 1001, false}, // the certified block is one ahead, on its way
		{1002, 1002, true},  // two blocks behind the QC
		{1000, 1003, true},  // the best peer is three ahead
	} {
		qcAt(c.qc)
		peer = c.peer
		if got := x.lagging(nil, head); got != c.lag {
			t.Errorf("QC block %d, peer head %d: lagging %v, want %v", c.qc, c.peer, got, c.lag)
		}
	}
}
