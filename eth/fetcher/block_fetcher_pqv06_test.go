package fetcher

import (
	"math/big"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/rlp"
)

// An announced empty-tx v0.6 block whose header commits to a body epoch proof
// is not short-circuited: the fetcher requests its body and imports the block
// with the proof.
func TestEpochProofBlockNotShortCircuited(t *testing.T) {
	item, _ := rlp.EncodeToBytes(&types.BodyEpochProof{Epoch: 18, Proof: []byte("XONE-EPB")})
	p, _ := types.DecodeBodyEpochProof(item)
	ph := p.Hash()
	h := &types.Header{
		ParentHash: genesis.Hash(), Number: big.NewInt(1), GasLimit: params.GenesisGasLimit,
		TxHash: types.EmptyRootHash, UncleHash: types.EmptyUncleHash, ReceiptHash: types.EmptyRootHash,
		Root: genesis.Root(), Difficulty: big.NewInt(1), BaseFee: common.Big1,
	}
	h.SetEpochProofHash(&ph)
	tail := types.NewBodyEpochProofTail(item)
	block := types.NewBlockWithHeader(h).WithBody(types.Body{V06Tail: tail})
	blocks := map[common.Hash]*types.Block{block.Hash(): block}

	tester := newTester()
	headerFetcher := tester.makeHeaderFetcher("valid", blocks, -gatherSlack)
	bodyFetcher := func(hashes []common.Hash) error {
		tails := make([][]rlp.RawValue, len(hashes))
		for i := range tails {
			tails[i] = tail
		}
		go tester.fetcher.FilterBodiesV06("valid", make([][]*types.Transaction, len(hashes)), make([][]*types.Header, len(hashes)), tails, time.Now())
		return nil
	}
	fetching := make(chan []common.Hash)
	tester.fetcher.fetchingHook = func(hashes []common.Hash) { fetching <- hashes }
	completing := make(chan []common.Hash)
	tester.fetcher.completingHook = func(hashes []common.Hash) { completing <- hashes }
	imported := make(chan *types.Block, 1)
	tester.fetcher.signHook = func(b *types.Block) error {
		imported <- b
		return nil
	}

	tester.fetcher.Notify("valid", block.Hash(), 1, time.Now().Add(-arriveTimeout), headerFetcher, bodyFetcher)
	verifyFetchingEvent(t, fetching, true)
	verifyCompletingEvent(t, completing, true)
	select {
	case b := <-imported:
		if err := types.VerifyEpochProofCommitment(b.Header(), b.V06Tail(), true); err != nil {
			t.Fatalf("imported block: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("import timeout")
	}
}

// Live 5150: a v0.6 block that came a moment before its sidecar was parked and resumed at once
// (the sidecar was already there), but the re-enqueue reached the fetcher while the block was
// still marked queued, was dropped, and the block waited ~2 s for the downloader. A parked
// block resumed at once is imported.
func TestParkedBlockResumedAtOnceIsImported(t *testing.T) {
	h := &types.Header{
		ParentHash: genesis.Hash(), Number: big.NewInt(1), GasLimit: params.GenesisGasLimit,
		TxHash: types.EmptyRootHash, UncleHash: types.EmptyUncleHash, ReceiptHash: types.EmptyRootHash,
		Root: genesis.Root(), Difficulty: big.NewInt(1),
	}
	block := types.NewBlockWithHeader(h)
	tester := newTester()
	var sidecarHeld atomic.Bool
	tester.fetcher.verifyHeader = func(*types.Header) error {
		if !sidecarHeld.Load() {
			return consensus.ErrSidecarMissing
		}
		return nil
	}
	tester.fetcher.SetSidecarParking(func(peer string, b *types.Block) {
		sidecarHeld.Store(true) // the sidecar settled meanwhile: resumed at once
		tester.fetcher.Enqueue(peer, b)
	})
	imported := make(chan *types.Block, 1)
	tester.fetcher.signHook = func(b *types.Block) error {
		imported <- b
		return nil
	}
	tester.fetcher.Enqueue("valid", block)
	select {
	case <-imported:
	case <-time.After(time.Second):
		t.Fatal("the resumed block was not imported")
	}
}
