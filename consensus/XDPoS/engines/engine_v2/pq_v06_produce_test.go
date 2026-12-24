// Copyright (c) 2026 XDC Network

package engine_v2

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/pqsidecar"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
)

// A sealed V2-form header becomes its v0.6 form: the sidecar of the own block matches the
// header commitment, goes into the local store (no peer budget) and expands back to the
// sealed form, whose seal digest is unchanged.
func TestV06AssembleOwnBlock(t *testing.T) {
	cfg := loadV06Config(t, "5150")
	x := newIsolated(cfg, rawdb.NewMemoryDatabase(), nil, nil)
	src := &pqsidecar.Source{Store: pqsidecar.NewStore(pqsidecar.StoreOptions{MaxPeerBytes: 1}), EpochLen: cfg.XDPoS.Epoch}
	x.SetSidecarSource(src)
	number := cfg.PQV06SidecarBlock.Uint64() + 5
	sigs := []types.Signature{bytes.Repeat([]byte{1}, hybridSealSize), bytes.Repeat([]byte{2}, hybridSealSize)}
	extra := &types.ExtraFields_v2{Round: 900, QuorumCert: &types.QuorumCert{
		ProposedBlockInfo: &types.BlockInfo{Hash: common.Hash{0x11}, Round: 899, Number: new(big.Int).SetUint64(number - 1)},
		Signatures:        sigs, GapNumber: 1575,
	}}
	enc, err := extra.EncodeToBytes()
	if err != nil {
		t.Fatal(err)
	}
	seal := bytes.Repeat([]byte{0x5e}, hybridSealSize)
	h := &types.Header{Number: new(big.Int).SetUint64(number), Difficulty: common.Big1, BaseFee: common.Big1, Extra: enc, Validator: seal}
	h.SetEpochProofHash(&common.Hash{})
	sealed := types.CopyHeader(h)

	p, err := v06Assemble(h, extra, []int{0, 3}, seal)
	if err != nil {
		t.Fatal(err)
	}
	if err := x.storeOwnSidecar(number, p); err != nil {
		t.Fatal(err)
	}
	x3, err := x.checkV06Layout(h)
	if err != nil || x3 == nil {
		t.Fatalf("v0.6 layout of the own block: %v", err)
	}
	if got := x3.QuorumCert.Bitmap.Slots(); len(got) != 2 || got[0] != 0 || got[1] != 3 {
		t.Fatalf("bitmap slots %v", got)
	}
	exp, qc, err := x.v06Expand(h, x3)
	if err != nil || exp == nil {
		t.Fatalf("own sidecar not found in the store: %v", err)
	}
	if sigHash(exp) != sigHash(sealed) || !bytes.Equal(exp.Validator, seal) || len(qc.Signatures) != 2 {
		t.Fatal("the expanded header is not the sealed form")
	}
}
