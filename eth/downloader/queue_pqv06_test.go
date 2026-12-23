package downloader

import (
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/rlp"
)

// Full sync of empty-tx v0.6 blocks whose header commits to a body epoch proof
// must fetch the body: without it the block is built with no proof and fails
// VerifyEpochProofCommitment (public 5051 block 16200).
func TestEmptyTxBlocksWithEpochProof(t *testing.T) {
	item, _ := rlp.EncodeToBytes(&types.BodyEpochProof{Epoch: 18, Proof: []byte("XONE-EPB")})
	p, _ := types.DecodeBodyEpochProof(item)
	ph, zero := p.Hash(), common.Hash{}

	src := emptyChain.headers()[:10]
	headers := make([]*types.Header, len(src))
	for i, h := range src {
		h = types.CopyHeader(h)
		if i > 0 {
			h.ParentHash = headers[i-1].Hash()
		}
		if i%2 == 0 {
			h.SetEpochProofHash(&ph)
		} else {
			h.SetEpochProofHash(&zero)
		}
		headers[i] = h
	}
	q := newQueue(64, 64)
	q.Prepare(1, FullSync)
	q.Schedule(headers, 1)

	req, _, _ := q.ReserveBodies(dummyPeer("peer-1"), 50)
	if req == nil || len(req.Headers) != 5 {
		n := -1
		if req != nil {
			n = len(req.Headers)
		}
		t.Fatalf("%d body requests, want the 5 headers with a proof", n)
	}
	txs := make([][]*types.Transaction, len(req.Headers))
	uncles := make([][]*types.Header, len(req.Headers))
	tails := make([][]rlp.RawValue, len(req.Headers))
	for i := range tails {
		tails[i] = types.NewBodyEpochProofTail(item)
	}
	if n, err := q.DeliverBodies("peer-1", txs, uncles, tails); err != nil || n != 5 {
		t.Fatalf("deliver: %d, %v", n, err)
	}
	results := q.Results(false)
	if len(results) != 10 {
		t.Fatalf("results %d, want 10", len(results))
	}
	for i, r := range results {
		if err := types.VerifyEpochProofCommitment(r.Header, r.V06Tail, true); err != nil {
			t.Errorf("block %d: %v", i+1, err)
		}
	}
}
