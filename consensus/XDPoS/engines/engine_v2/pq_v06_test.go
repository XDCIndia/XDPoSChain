package engine_v2

import (
	"bytes"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/lru"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/pqsidecar"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/ethdb/memorydb"
	"github.com/XinFinOrg/XDPoSChain/params"
)

func loadV06Config(t *testing.T, chain string) *params.ChainConfig {
	t.Helper()
	raw, err := os.ReadFile("../../../../params/testdata/pqv06/genesis-" + chain + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var g struct {
		Config *params.ChainConfig `json:"config"`
	}
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatal(err)
	}
	return g.Config
}

// v06Fixture is a v0.6 header with its sidecar: three hybrid QC signatures in slots 0, 2, 5.
func v06Fixture(t *testing.T, number uint64) (*types.Header, *pqsidecar.Payload) {
	t.Helper()
	bitmap, _ := types.NewSignerBitmap([]int{0, 2, 5})
	p := &pqsidecar.Payload{Seal: bytes.Repeat([]byte{0x5e}, 3309), ECDSASeal: new([65]byte)}
	for i := 0; i < 3; i++ {
		p.QCSigs = append(p.QCSigs, bytes.Repeat([]byte{byte(i + 1)}, 3309))
		var e [65]byte
		e[0] = byte(0xa0 + i)
		p.ECDSAQC = append(p.ECDSAQC, e)
	}
	p.ECDSASeal[0] = 0xee
	x3 := &types.ExtraFields_v3{Round: 77, QuorumCert: types.QuorumCertV3{
		ProposedBlockInfo: types.BlockInfo{Hash: common.HexToHash("0x11"), Round: 76, Number: new(big.Int).SetUint64(number - 1)},
		GapNumber:         number - number%90 - 45,
		Bitmap:            bitmap,
		SigsRoot:          pqsidecar.SigsRootHybrid(p.QCSigs, p.Seal, p.ECDSAQC, p.ECDSASeal),
	}}
	extra, err := x3.EncodeToBytes()
	if err != nil {
		t.Fatal(err)
	}
	seal := pqsidecar.SealHashHybrid(p.Seal, p.ECDSASeal)
	h := &types.Header{Number: new(big.Int).SetUint64(number), Difficulty: common.Big1, BaseFee: common.Big1, Extra: extra, Validator: seal[:]}
	h.SetEpochProofHash(&common.Hash{})
	p.BlockHash = h.Hash()
	return h, p
}

type fakeSidecars struct {
	held   map[common.Hash]*pqsidecar.Payload
	pruned func(uint64) bool
}

func (f *fakeSidecars) Sidecar(h *types.Header) (*pqsidecar.Payload, bool) {
	p, ok := f.held[h.Hash()]
	return p, ok
}

func (f *fakeSidecars) PrunedHistorical(n uint64) bool { return f.pruned != nil && f.pruned(n) }

// TestV06LayoutBoundary checks slot 9 and Extra v3 at N-1, N and N+1 of pqV06SidecarBlock on
// both networks.
func TestV06LayoutBoundary(t *testing.T) {
	for _, chain := range []string{"5150", "5051"} {
		cfg := loadV06Config(t, chain)
		x := &XDPoS_v2{chainConfig: cfg}
		row := cfg.PQV06SidecarBlock.Uint64()
		for _, n := range []uint64{row - 1, row, row + 1} {
			h, _ := v06Fixture(t, n)
			active := n >= row
			x3, err := x.checkV06Layout(h)
			if active && (err != nil || x3 == nil) {
				t.Fatalf("%s block %d: v0.6 header refused: %v", chain, n, err)
			}
			if !active && err == nil {
				t.Fatalf("%s block %d: v0.6 header accepted before the row", chain, n)
			}
			// Extra v3 without slot 9, and slot 9 on an Extra v2 header before the row
			noTail := types.CopyHeader(h)
			noTail.SetEpochProofHash(nil)
			if _, err := x.checkV06Layout(noTail); err == nil {
				t.Fatalf("%s block %d: Extra v3 without slot 9 accepted", chain, n)
			}
			v2 := types.CopyHeader(h)
			v2.Extra, v2.Validator = []byte{2, 0xc0}, make([]byte, 65)
			_, err = x.checkV06Layout(v2)
			if active != (err == nil) {
				t.Fatalf("%s block %d: Extra v2 with slot 9: %v", chain, n, err)
			}
			v2.SetEpochProofHash(nil)
			if _, err = x.checkV06Layout(v2); active == (err == nil) {
				t.Fatalf("%s block %d: Extra v2 without slot 9: %v", chain, n, err)
			}
			if active {
				bad := types.CopyHeader(h)
				bad.Validator = make([]byte, 65)
				if _, err := x.checkV06Layout(bad); !errors.Is(err, errV06Validator) {
					t.Fatalf("%s block %d: 65-byte Validator on Extra v3: %v", chain, n, err)
				}
			}
		}
	}
}

// TestV06Expand rebuilds the sealed form from the sidecar and treats a missing sidecar as not
// yet held, except outside the retention window.
func TestV06Expand(t *testing.T) {
	cfg := loadV06Config(t, "5150")
	x := &XDPoS_v2{chainConfig: cfg}
	h, p := v06Fixture(t, cfg.PQV06SidecarBlock.Uint64()+5)
	x3, err := x.checkV06Layout(h)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := x.v06Expand(h, x3); !errors.Is(err, consensus.ErrSidecarMissing) {
		t.Fatalf("no store: %v", err)
	}
	src := &fakeSidecars{held: map[common.Hash]*pqsidecar.Payload{}}
	x.SetSidecarSource(src)
	if _, _, err := x.v06Expand(h, x3); !errors.Is(err, consensus.ErrSidecarMissing) {
		t.Fatalf("missing sidecar: %v", err)
	}
	src.pruned = func(uint64) bool { return true }
	if exp, qc, err := x.v06Expand(h, x3); err != nil || exp != nil || qc != nil {
		t.Fatalf("pruned historical: %v %v %v", exp, qc, err)
	}
	src.pruned = nil
	src.held[h.Hash()] = p
	exp, qc, err := x.v06Expand(h, x3)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(exp.Validator, append(p.ECDSASeal[:], p.Seal...)) {
		t.Fatal("sealed form Validator is not ecdsa || pq")
	}
	var v2 types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(exp.Extra, &v2); err != nil || exp.Extra[0] != 2 {
		t.Fatalf("sealed form extra: %v", err)
	}
	if v2.Round != x3.Round || v2.QuorumCert.GapNumber != x3.QuorumCert.GapNumber || len(v2.QuorumCert.Signatures) != 3 ||
		!bytes.Equal(v2.QuorumCert.Signatures[1], append(p.ECDSAQC[1][:], p.QCSigs[1]...)) || len(qc.Signatures) != 3 {
		t.Fatalf("sealed form QC differs: %+v", v2.QuorumCert)
	}
	// every field but the extra data and the seal is the header's
	if exp.Number.Cmp(h.Number) != 0 || exp.Coinbase != h.Coinbase || sigHash(exp) == sigHash(h) {
		t.Fatal("sealed form fields")
	}
	// the V2 view of the Extra v3 header has the round and QC info, no signatures
	var view types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(h.Extra, &view); err != nil || view.Round != 77 || len(view.QuorumCert.Signatures) != 0 {
		t.Fatalf("V2 view: %v %+v", err, view)
	}
	// Author of a v0.6 header is its coinbase
	x.signatures = lru.NewCache[common.Hash, common.Address](8)
	h.Coinbase = common.HexToAddress("0xc0ffee")
	if a, err := x.ecrecoverWith(h); err != nil || a != h.Coinbase {
		t.Fatalf("author %v %v", a, err)
	}
}

// TestV06SidecarSourceSettles: the store's complete variant that matches the header is
// settled by the engine's lookup; a forged one is never served.
func TestV06SidecarSourceSettles(t *testing.T) {
	cfg := loadV06Config(t, "5051")
	h, p := v06Fixture(t, cfg.PQV06SidecarBlock.Uint64())
	raw, err := p.Encode()
	if err != nil {
		t.Fatal(err)
	}
	forged := *p
	forged.Seal = bytes.Repeat([]byte{0x01}, 3309)
	fraw, _ := forged.Encode()
	st := pqsidecar.NewStore(pqsidecar.StoreOptions{DB: memorydb.New()})
	src := &pqsidecar.Source{Store: st, EpochLen: cfg.XDPoS.Epoch}
	epoch := src.Epoch(h.Number.Uint64())
	if _, err := st.Insert("forger", epoch, h.Hash(), 2, 0, 1, fraw); err != nil {
		t.Fatal(err)
	}
	if _, ok := src.Sidecar(h); ok || !src.Lacks(h) {
		t.Fatal("forged sidecar served")
	}
	if _, err := st.Insert("honest", epoch, h.Hash(), 2, 0, 1, raw); err != nil {
		t.Fatal(err)
	}
	got, ok := src.Sidecar(h)
	if !ok || got.BlockHash != h.Hash() || src.Lacks(h) {
		t.Fatal("matching sidecar not served")
	}
	if s := st.Stats(); s.Settled != 1 || s.PeerBytes != 0 {
		t.Fatalf("store after settle %+v", s)
	}
}
