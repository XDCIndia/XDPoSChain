package eth

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/pqsidecar"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/ethdb/memorydb"
	"github.com/XinFinOrg/XDPoSChain/p2p"
	"github.com/XinFinOrg/XDPoSChain/p2p/enode"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/rlp"
)

func loadV06ChainConfig(t *testing.T, chain string) *params.ChainConfig {
	t.Helper()
	raw, err := os.ReadFile("../params/testdata/pqv06/genesis-" + chain + ".json")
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

// The post-quantum versions are offered only on a chain with the v0.6 row.
func TestPQV06ProtocolVersions(t *testing.T) {
	for _, chain := range []string{"5150", "5051"} {
		if got := protocolVersionsFor(loadV06ChainConfig(t, chain)); !reflect.DeepEqual(got, []uint{xdc111, xdc110, xdc100}) {
			t.Fatalf("%s: versions %v", chain, got)
		}
	}
	for name, cfg := range map[string]*params.ChainConfig{"mainnet": params.XDCMainnetChainConfig, "testnet": params.TestnetChainConfig, "devnet": params.DevnetChainConfig} {
		if got := protocolVersionsFor(cfg); !reflect.DeepEqual(got, []uint{xdc165, xdc164, xdc100}) {
			t.Fatalf("%s: versions %v", name, got)
		}
	}
	if protocolLengths[xdc110] != 0xe9 || protocolLengths[xdc111] != 0xed || protocolLengths[xdc100] != 227 {
		t.Fatalf("lengths %v", protocolLengths)
	}
}

func pipePeer(t *testing.T, version int) (*peer, *p2p.MsgPipeRW) {
	t.Helper()
	app, net := p2p.MsgPipe()
	t.Cleanup(func() { app.Close() })
	return newPeer(version, p2p.NewPeer(enode.ID{byte(version)}, "pq", nil), net, nil), app
}

// On eth/110 a request carries the next id of the session and the answer echoes the id of
// the request it answers; on xdc100 neither carries one.
func TestPQV06RequestIDs(t *testing.T) {
	p, app := pipePeer(t, xdc110)
	go func() { _ = p.RequestHeadersByNumber(7, 3, 0, false) }()
	msg, err := app.ReadMsg()
	if err != nil {
		t.Fatal(err)
	}
	var req struct {
		ID    uint64
		Query getBlockHeadersData
	}
	if err := msg.Decode(&req); err != nil || req.ID != 1 || req.Query.Origin.Number != 7 || req.Query.Amount != 3 {
		t.Fatalf("request %+v: %v", req, err)
	}
	// an inbound request: the id is stripped and kept for the answer
	in, _ := rlp.EncodeToBytes([]interface{}{uint64(42), &getBlockHeadersData{Origin: hashOrNumber{Number: 9}, Amount: 1}})
	m := p2p.Msg{Code: GetBlockHeadersMsg, Size: uint32(len(in)), Payload: bytes.NewReader(in)}
	if err := p.unwrapReqID(&m); err != nil || p.reqID != 42 {
		t.Fatalf("unwrap: %v id %d", err, p.reqID)
	}
	var q getBlockHeadersData
	if err := m.Decode(&q); err != nil || q.Origin.Number != 9 {
		t.Fatalf("inner query %+v: %v", q, err)
	}
	go func() { _ = p.SendBlockHeaders(nil) }()
	if msg, err = app.ReadMsg(); err != nil {
		t.Fatal(err)
	}
	var resp struct {
		ID      uint64
		Headers []*types.Header
	}
	if err := msg.Decode(&resp); err != nil || resp.ID != 42 {
		t.Fatalf("response %+v: %v", resp, err)
	}
	// a malformed wrapper is refused
	for _, bad := range [][]byte{{0xc0}, {0xc1, 0x01}, {0xc3, 0x01, 0xc0, 0xc0}} {
		m := p2p.Msg{Code: BlockHeadersMsg, Size: uint32(len(bad)), Payload: bytes.NewReader(bad)}
		if err := p.unwrapReqID(&m); err == nil {
			t.Fatalf("wrapper %x accepted", bad)
		}
	}
	// xdc100, xdc164 and xdc165 (numbered above 110) keep the bare request
	for _, v := range []int{xdc100, xdc164, xdc165} {
		old, oldApp := pipePeer(t, v)
		if old.pqWire() {
			t.Fatalf("version %d on the post-quantum wire", v)
		}
		go func() { _ = old.RequestHeadersByNumber(7, 3, 0, false) }()
		if msg, err = oldApp.ReadMsg(); err != nil {
			t.Fatal(err)
		}
		if err := msg.Decode(&q); err != nil || q.Origin.Number != 7 {
			t.Fatalf("version %d request %+v: %v", v, q, err)
		}
	}
	if !p.pqWire() {
		t.Fatal("eth/110 not on the post-quantum wire")
	}
}

func newV06TestManager(t *testing.T) *ProtocolManager {
	t.Helper()
	src := &pqsidecar.Source{Store: pqsidecar.NewStore(pqsidecar.StoreOptions{DB: memorydb.New()}), EpochLen: 90}
	return &ProtocolManager{peers: newPeerSet(), sidecars: src, held: &heldV06{blocks: map[common.Hash]heldBlock{}}}
}

func send(t *testing.T, app *p2p.MsgPipeRW, code uint64, body []byte) {
	t.Helper()
	go func() { _ = app.WriteMsg(p2p.Msg{Code: code, Size: uint32(len(body)), Payload: bytes.NewReader(body)}) }()
}

// A 0xe5 chunk is stored, a 0xec request is answered with the chunks of a settled sidecar,
// and the size caps of the PQ codes hold.
func TestPQV06SidecarWire(t *testing.T) {
	pm := newV06TestManager(t)
	p, app := pipePeer(t, xdc111)
	block := common.HexToHash("0xb10c")
	payload := bytes.Repeat([]byte{7}, 300)
	frames, err := pqsidecar.SplitSidecar(18, block, 2, payload)
	if err != nil {
		t.Fatal(err)
	}
	send(t, app, pqsidecar.SidecarMsg, frames[0])
	if err := pm.handleMsg(p); err != nil {
		t.Fatal(err)
	}
	if got, _, ok := pm.sidecars.Store.Get(18, block); !ok || !bytes.Equal(got, payload) {
		t.Fatal("chunk not stored")
	}
	// not settled yet: a request is not answered
	req := (&pqsidecar.GetSidecar{Epoch: 18, Block: block}).Encode()
	send(t, app, pqsidecar.GetSidecarMsg, req)
	if err := pm.handleMsg(p); err != nil {
		t.Fatal(err)
	}
	pm.sidecars.Store.Settle(18, block, func(uint16, []byte) bool { return true })
	send(t, app, pqsidecar.GetSidecarMsg, req)
	done := make(chan error, 1)
	go func() { done <- pm.handleMsg(p) }()
	msg, err := app.ReadMsg()
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(msg.Payload)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if msg.Code != pqsidecar.SidecarMsg || !bytes.Equal(body, frames[0]) {
		t.Fatalf("answer code %#x differs", msg.Code)
	}
	// a malformed frame ends the session; an oversized one too
	send(t, app, pqsidecar.SidecarMsg, []byte{0xc0})
	if err := pm.handleMsg(p); err == nil {
		t.Fatal("malformed frame accepted")
	}
	send(t, app, pqsidecar.SidecarMsg, make([]byte, pqsidecar.MaxSidecarFrame+1))
	if err := pm.handleMsg(p); err == nil {
		t.Fatal("oversized frame accepted")
	}
	// eth/110 has no 0xec: it is out of the code space and not served
	p110, app110 := pipePeer(t, xdc110)
	if handled, _ := pm.handleV06Msg(p110, p2p.Msg{Code: pqsidecar.GetSidecarMsg}); handled {
		t.Fatal("0xec handled on eth/110")
	}
	// a 0xe7 is answered with the empty proof
	ask := (&pqsidecar.EpochProofMessage{Code: pqsidecar.GetEpochProof, RequestID: 5, Epoch: 3}).Encode()
	send(t, app110, pqsidecar.GetEpochProof, ask)
	go func() { done <- pm.handleMsg(p110) }()
	if msg, err = app110.ReadMsg(); err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(msg.Payload)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if ans, err := pqsidecar.DecodeEpochProofMessage(msg.Code, body); err != nil || ans.RequestID != 5 || ans.Proof != nil {
		t.Fatalf("epoch proof answer %+v: %v", ans, err)
	}
	// the eth/100 pooled transaction codes are drained
	for _, code := range []uint64{OrderTxMsg, LendingTxMsg, 0x0a} {
		send(t, app110, code, []byte{0xc0})
		if err := pm.handleMsg(p110); err != nil {
			t.Fatalf("code %#x: %v", code, err)
		}
	}
}

// A body with an epoch proof keeps it through the BlockBodies message.
func TestPQV06BodyTail(t *testing.T) {
	item, _ := rlp.EncodeToBytes(&types.BodyEpochProof{Epoch: 17, Proof: []byte("proof")})
	in := blockBodiesData{{V06Tail: types.NewBodyEpochProofTail(item)}, {}}
	enc, err := rlp.EncodeToBytes(in)
	if err != nil {
		t.Fatal(err)
	}
	var out blockBodiesData
	if err := rlp.DecodeBytes(enc, &out); err != nil {
		t.Fatal(err)
	}
	if got, err := types.BodyEpochProofItem(out[0].V06Tail); err != nil || !bytes.Equal(got, item) || len(out[1].V06Tail) != 0 {
		t.Fatalf("tail lost: %v", err)
	}
}

// The park is bounded, and a block whose sidecar is not held stays parked.
func TestPQV06ParkBounded(t *testing.T) {
	pm := newV06TestManager(t)
	var last common.Hash
	for i := 0; i < maxHeldV06Blocks+5; i++ {
		h := &types.Header{Number: big.NewInt(1700), Extra: []byte{3, byte(i)}, Difficulty: common.Big1}
		pm.parkV06Block("p", types.NewBlockWithHeader(h))
		last = h.Hash()
	}
	if len(pm.held.blocks) != maxHeldV06Blocks {
		t.Fatalf("%d held", len(pm.held.blocks))
	}
	pm.resumeV06Block(last)
	if _, ok := pm.held.blocks[last]; !ok {
		t.Fatal("block without a sidecar resumed")
	}
}

// A store full of settled sidecars does not refuse a new chunk: the oldest settled one is
// evicted and the chunk stored, so import cannot wedge behind a backlog.
func TestPQV06SidecarStoreFullEvictsSettled(t *testing.T) {
	src := &pqsidecar.Source{Store: pqsidecar.NewStore(pqsidecar.StoreOptions{DB: memorydb.New(), MaxEntries: 2}), EpochLen: 90}
	pm := &ProtocolManager{peers: newPeerSet(), sidecars: src, held: &heldV06{blocks: map[common.Hash]heldBlock{}}}
	p, app := pipePeer(t, xdc111)
	put := func(epoch uint64, block common.Hash) {
		t.Helper()
		frames, err := pqsidecar.SplitSidecar(epoch, block, 2, bytes.Repeat([]byte{7}, 300))
		if err != nil {
			t.Fatal(err)
		}
		send(t, app, pqsidecar.SidecarMsg, frames[0])
		if err := pm.handleMsg(p); err != nil {
			t.Fatal(err)
		}
	}
	old, mid, next := common.HexToHash("0x01"), common.HexToHash("0x02"), common.HexToHash("0x03")
	for i, b := range []common.Hash{old, mid} {
		put(uint64(18+i), b)
		src.Store.Settle(uint64(18+i), b, func(uint16, []byte) bool { return true })
	}
	put(20, next)
	if _, _, ok := src.Store.Get(20, next); !ok {
		t.Fatal("chunk refused by a store full of settled sidecars")
	}
	if _, _, ok := src.Store.Get(18, old); ok {
		t.Fatal("oldest settled sidecar kept")
	}
	if _, _, ok := src.Store.Get(19, mid); !ok {
		t.Fatal("newer settled sidecar evicted")
	}
}

// The own sidecar of a mined v0.6 block goes to an eth/110 or eth/111 peer before the block.
func TestPQV06OwnSidecarSentWithBlock(t *testing.T) {
	pm := newV06TestManager(t)
	p, app := pipePeer(t, xdc111)
	sigs := [][]byte{bytes.Repeat([]byte{1}, 100)}
	seal := bytes.Repeat([]byte{2}, 100)
	bm, _ := types.NewSignerBitmap([]int{0})
	x3 := &types.ExtraFields_v3{Round: 5, QuorumCert: types.QuorumCertV3{ProposedBlockInfo: types.BlockInfo{Number: big.NewInt(1799)}, Bitmap: bm, SigsRoot: pqsidecar.SigsRoot(sigs, seal)}}
	extra, _ := x3.EncodeToBytes()
	sh := pqsidecar.SealHash(seal)
	h := &types.Header{Number: big.NewInt(1800), Difficulty: common.Big1, BaseFee: common.Big1, Extra: extra, Validator: sh[:]}
	h.SetEpochProofHash(&common.Hash{})
	enc, _ := (&pqsidecar.Payload{BlockHash: h.Hash(), QCSigs: sigs, Seal: seal}).Encode()
	if _, err := pm.sidecars.Store.Insert("", 20, h.Hash(), 1, 0, 1, enc); err != nil {
		t.Fatal(err)
	}
	go pm.sendBlockSidecar(p, h)
	msg, err := app.ReadMsg()
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(msg.Payload)
	f, err := pqsidecar.DecodeFrame(body)
	if msg.Code != pqsidecar.SidecarMsg || err != nil || f.Block != h.Hash() || !bytes.Equal(f.Payload, enc) {
		t.Fatalf("own sidecar frame: code %#x err %v", msg.Code, err)
	}
	// nothing to an xdc100 peer
	old, oldApp := pipePeer(t, xdc100)
	pm.sendBlockSidecar(old, h)
	go func() { time.Sleep(100 * time.Millisecond); oldApp.Close() }()
	if _, err := oldApp.ReadMsg(); err == nil {
		t.Fatal("sidecar sent to an xdc100 peer")
	}
}

// Live 5150 (round 55,814): the leader's block arrived without its sidecar and was parked;
// the request for the sidecar went unanswered and the block waited ~11 s for the downloader,
// so the next leader missed its round. A block parked for longer than heldRetry is asked of
// every eth/111 peer again, once per heldRetry, until its sidecar settles.
func TestPQV06ParkedBlockAsksAllPeersAgain(t *testing.T) {
	pm := newV06TestManager(t)
	var apps []*p2p.MsgPipeRW
	for i := 0; i < 3; i++ {
		p, app := pipePeer(t, xdc111)
		p.id = string(rune('a' + i))
		if err := pm.peers.Register(p); err != nil {
			t.Fatal(err)
		}
		apps = append(apps, app)
	}
	h := &types.Header{Number: big.NewInt(1800), Extra: []byte{3, 1}, Difficulty: common.Big1}
	block := types.NewBlockWithHeader(h)
	pm.held.blocks[block.Hash()] = heldBlock{peer: "a", block: block, at: time.Now(), asked: time.Now()}

	pm.retryHeldSidecars(time.Now()) // just asked: no new request
	go pm.retryHeldSidecars(time.Now().Add(2 * heldRetry))
	want := (&pqsidecar.GetSidecar{Epoch: 20, Block: block.Hash()}).Encode()
	// The peers are asked in peer-set order, which is not fixed, and a pipe write blocks
	// until it is read: read every peer at once.
	errs := make(chan error, len(apps))
	for i, app := range apps {
		go func(i int, app *p2p.MsgPipeRW) {
			msg, err := app.ReadMsg()
			if err != nil {
				errs <- err
				return
			}
			body, _ := io.ReadAll(msg.Payload)
			if msg.Code != pqsidecar.GetSidecarMsg || !bytes.Equal(body, want) {
				errs <- fmt.Errorf("peer %d: code %#x, body %x", i, msg.Code, body)
				return
			}
			errs <- nil
		}(i, app)
	}
	for range apps {
		select {
		case err := <-errs:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("not every eth/111 peer was asked again")
		}
	}
}
