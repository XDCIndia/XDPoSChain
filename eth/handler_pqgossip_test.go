// Copyright (c) 2026 XDC Network

package eth

import (
	"bytes"
	"io"
	"math/big"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/pqsidecar"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/eth/downloader"
	"github.com/XinFinOrg/XDPoSChain/p2p"
	"github.com/XinFinOrg/XDPoSChain/rlp"
)

// handleAndRead runs one handleMsg of p while the answer is read from app.
func handleAndRead(t *testing.T, pm *ProtocolManager, p *peer, app *p2p.MsgPipeRW) (uint64, []byte) {
	t.Helper()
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
	return msg.Code, body
}

func gossipManager(t *testing.T) *ProtocolManager {
	t.Helper()
	pm, _ := newTestProtocolManagerMust(t, downloader.FullSync, 0, nil, nil)
	t.Cleanup(pm.Stop)
	pm.gossip = newPQGossip()
	return pm
}

// eth/111: an announced vote of an unknown digest is fetched from the announcer; the body
// is taken only from the peer asked and only if keccak256 of it is the digest, then handled
// as a full vote. A 0xea is answered from the bodies held.
func TestPQVoteAnnounceFetch(t *testing.T) {
	pm := gossipManager(t)
	p, app := pipePeer(t, xdc111)
	vote := &types.Vote{ProposedBlockInfo: &types.BlockInfo{Hash: common.Hash{9}, Round: 5, Number: big.NewInt(100)}, Signature: []byte{1, 2, 3}}
	body, _ := rlp.EncodeToBytes(vote)
	d := crypto.Keccak256Hash(body)

	ann, _ := rlp.EncodeToBytes(&voteAnnounce{Code: VoteMsg, Round: 5, Block: common.Hash{9}, Digest: d})
	send(t, app, pqsidecar.VoteAnnounceMsg, ann)
	code, req := handleAndRead(t, pm, p, app)
	var q getVote
	if code != pqsidecar.GetVoteMsg || !decodeStrict(req, &q) || q.Digest != d {
		t.Fatalf("announcement answered with code %#x %x", code, req)
	}
	// a body nobody asked for, and one that is not the digest's, are not handled
	other, _ := rlp.EncodeToBytes(&voteBody{Code: VoteMsg, Digest: common.Hash{1}, Body: body})
	send(t, app, pqsidecar.VoteBodyMsg, other)
	if err := pm.handleMsg(p); err != nil {
		t.Fatal(err)
	}
	if pm.knownVotes.Contains(vote.Hash()) {
		t.Fatal("an unsolicited body was handled")
	}
	good, _ := rlp.EncodeToBytes(&voteBody{Code: VoteMsg, Digest: d, Body: body})
	send(t, app, pqsidecar.VoteBodyMsg, good)
	if err := pm.handleMsg(p); err != nil {
		t.Fatal(err)
	}
	if !pm.knownVotes.Contains(vote.Hash()) {
		t.Fatal("the fetched vote was not handled")
	}
	// the body is served to a peer that asks for it
	get, _ := rlp.EncodeToBytes(&getVote{d})
	send(t, app, pqsidecar.GetVoteMsg, get)
	code, ans := handleAndRead(t, pm, p, app)
	var b voteBody
	if code != pqsidecar.VoteBodyMsg || !decodeStrict(ans, &b) || !bytes.Equal(b.Body, body) || b.Code != VoteMsg {
		t.Fatalf("0xea answered with code %#x", code)
	}
}

// eth/111: a SyncInfo by certificate hash (a 0xe2 body of at most 160 bytes) is not a
// decode error; a certificate it names and this node lacks is fetched from the sender, and
// the answer completes the SyncInfo, which goes to the BFT handler. A TC sidecar is kept by
// its certificate hash.
func TestPQSyncInfoRef(t *testing.T) {
	pm := gossipManager(t)
	p, app := pipePeer(t, xdc111)
	qc := &types.QuorumCert{ProposedBlockInfo: &types.BlockInfo{Hash: common.Hash{7}, Round: 41, Number: big.NewInt(100)}, Signatures: []types.Signature{{1}, {2}}, GapNumber: 45}
	ref := &pqsidecar.SyncInfoRef{QCRound: 41, QCHash: pqsidecar.QCHash(qc)}
	enc, _ := rlp.EncodeToBytes(ref)
	send(t, app, SyncInfoMsg, enc)
	code, body := handleAndRead(t, pm, p, app)
	if code != pqsidecar.GetSidecarMsg || !pqsidecar.IsCertRequest(body) {
		t.Fatalf("SyncInfoRef answered with code %#x", code)
	}
	req, err := pqsidecar.DecodeCertRequest(body)
	if err != nil || req.Kind != pqsidecar.CertQC || req.Hash != ref.QCHash {
		t.Fatalf("certificate request %+v: %v", req, err)
	}
	payload, _ := rlp.EncodeToBytes(qc)
	// an answer whose payload is not the named certificate is not used
	bad, _ := (&pqsidecar.CertResponse{ID: req.ID, Kind: pqsidecar.CertQC, Hash: ref.QCHash, Payload: payload[:len(payload)-1]}).Encode()
	send(t, app, pqsidecar.SidecarMsg, bad)
	if err := pm.handleMsg(p); err == nil && pm.knownSyncInfos.Len() != 0 {
		t.Fatal("a bad certificate answer completed the SyncInfo")
	}
	resp, _ := (&pqsidecar.CertResponse{ID: req.ID, Kind: pqsidecar.CertQC, Hash: ref.QCHash, Payload: payload}).Encode()
	send(t, app, pqsidecar.SidecarMsg, resp)
	if err := pm.handleMsg(p); err != nil {
		t.Fatal(err)
	}
	si := &types.SyncInfo{HighestQuorumCert: qc, HighestTimeoutCert: &types.TimeoutCert{Signatures: []types.Signature{}}}
	if !pm.knownSyncInfos.Contains(si.Hash()) {
		t.Fatal("the completed SyncInfo was not handled")
	}
	// the held QC is served by hash
	ask := (&pqsidecar.CertRequest{ID: 3, Kind: pqsidecar.CertQC, Hash: ref.QCHash}).Encode()
	send(t, app, pqsidecar.GetSidecarMsg, ask)
	if code, body = handleAndRead(t, pm, p, app); code != pqsidecar.SidecarMsg {
		t.Fatalf("certificate request answered with code %#x", code)
	}
	if r, err := pqsidecar.DecodeCertResponse(body); err != nil || r.ID != 3 || !bytes.Equal(r.Payload, payload) {
		t.Fatalf("certificate answer %+v: %v", r, err)
	}

	// a TC sidecar: kept under the certificate hash of the TC it carries, in any order
	sigs := [][]byte{{5}, {3}}
	bm := [pqsidecar.BitmapBytes]byte{0x03}
	tcp := &pqsidecar.TCPayload{Round: 42, GapNumber: 45, TCHash: pqsidecar.TCSigsRoot(42, 45, sigs), Bitmap: bm, Sigs: sigs}
	raw, _ := tcp.Encode()
	send(t, app, pqsidecar.SidecarMsg, raw)
	if err := pm.handleMsg(p); err != nil {
		t.Fatal(err)
	}
	tc := &types.TimeoutCert{Round: 42, GapNumber: 45, Signatures: []types.Signature{{3}, {5}}}
	if _, ok := pm.gossip.cert(pqsidecar.CertTC, pqsidecar.TCHash(tc)); !ok {
		t.Fatal("the TC of a TC sidecar is not held by its certificate hash")
	}
}

// A full table of fetches that timed out does not stop a new announcement from being fetched.
func TestPQVoteFetchTableExpires(t *testing.T) {
	pm := gossipManager(t)
	p, app := pipePeer(t, xdc111)
	old := time.Now().Add(-time.Minute)
	for i := 0; i < gossipFetches; i++ {
		pm.gossip.fetches[common.BigToHash(big.NewInt(int64(i+1)))] = voteFetch{peer: "x", at: old}
	}
	ann, _ := rlp.EncodeToBytes(&voteAnnounce{Code: TimeoutMsg, Round: 5, Digest: common.Hash{0xdd}})
	send(t, app, pqsidecar.VoteAnnounceMsg, ann)
	if code, _ := handleAndRead(t, pm, p, app); code != pqsidecar.GetVoteMsg {
		t.Fatalf("announcement answered with code %#x", code)
	}
	if len(pm.gossip.fetches) != 1 {
		t.Fatalf("%d fetches left, want the new one", len(pm.gossip.fetches))
	}
}

// A QC that arrives before its block makes the node ask the sender for that block at once
// (live 5150: the block came only with the next announcement and the node lagged a round).
func TestPQCertifiedBlockFetchedFromQCSender(t *testing.T) {
	pm := gossipManager(t)
	p, app := pipePeer(t, xdc100)
	want := common.HexToHash("0xb10cc")
	qc := &types.QuorumCert{ProposedBlockInfo: &types.BlockInfo{Hash: want, Round: 11, Number: big.NewInt(10)}, Signatures: []types.Signature{{1}}}
	body, _ := rlp.EncodeToBytes(&types.SyncInfo{HighestQuorumCert: qc, HighestTimeoutCert: &types.TimeoutCert{Signatures: []types.Signature{}}})
	send(t, app, SyncInfoMsg, body)
	if err := pm.handleMsg(p); err != nil {
		t.Fatal(err)
	}
	got := make(chan p2p.Msg, 1)
	go func() {
		if msg, err := app.ReadMsg(); err == nil {
			got <- msg
		}
	}()
	select {
	case msg := <-got:
		var req getBlockHeadersData
		if msg.Code != GetBlockHeadersMsg || msg.Decode(&req) != nil || req.Origin.Hash != want {
			t.Fatalf("asked with code %#x for %x", msg.Code, req.Origin.Hash)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the certified block was not asked for")
	}
}

// Live 5150: a TC sidecar goes to the BFT handler at once with this node's highest QC (the
// round moves without waiting for the SyncInfoRef); a SyncInfoRef naming this node's own QC
// resolves without a fetch; an announced timeout (0xe9 of code 0xe1) is fetched and handled.
func TestPQTimeoutPathsMoveTheRound(t *testing.T) {
	pm := gossipManager(t)
	p, app := pipePeer(t, xdc111)
	own := &types.QuorumCert{ProposedBlockInfo: &types.BlockInfo{Hash: common.Hash{7}, Round: 41, Number: big.NewInt(100)}, Signatures: []types.Signature{{1}}, GapNumber: 45}
	pm.gossip.own = func() (*types.QuorumCert, *types.TimeoutCert) { return own, nil }

	sigs := [][]byte{{3}, {5}}
	tcp := &pqsidecar.TCPayload{Round: 42, GapNumber: 45, TCHash: pqsidecar.TCSigsRoot(42, 45, sigs), Bitmap: [pqsidecar.BitmapBytes]byte{0x03}, Sigs: sigs}
	raw, _ := tcp.Encode()
	send(t, app, pqsidecar.SidecarMsg, raw)
	if err := pm.handleMsg(p); err != nil {
		t.Fatal(err)
	}
	tc := &types.TimeoutCert{Round: 42, GapNumber: 45, Signatures: []types.Signature{{3}, {5}}}
	if !pm.knownSyncInfos.Contains((&types.SyncInfo{HighestQuorumCert: own, HighestTimeoutCert: tc}).Hash()) {
		t.Fatal("the TC sidecar did not reach the BFT handler")
	}

	ref := &pqsidecar.SyncInfoRef{QCRound: 41, QCHash: pqsidecar.QCHash(own), TCRound: 43, TCHash: common.Hash{}}
	enc, _ := rlp.EncodeToBytes(ref)
	send(t, app, SyncInfoMsg, enc)
	if err := pm.handleMsg(p); err != nil {
		t.Fatal(err)
	}
	if !pm.knownSyncInfos.Contains((&types.SyncInfo{HighestQuorumCert: own, HighestTimeoutCert: &types.TimeoutCert{Signatures: []types.Signature{}}}).Hash()) {
		t.Fatal("a SyncInfoRef naming the own QC was not resolved")
	}

	timeout := &types.Timeout{Round: 43, Signature: []byte{9}, GapNumber: 45}
	body, _ := rlp.EncodeToBytes(timeout)
	d := crypto.Keccak256Hash(body)
	ann, _ := rlp.EncodeToBytes(&voteAnnounce{Code: TimeoutMsg, Round: 43, Gap: 45, Digest: d})
	send(t, app, pqsidecar.VoteAnnounceMsg, ann)
	if code, _ := handleAndRead(t, pm, p, app); code != pqsidecar.GetVoteMsg {
		t.Fatalf("announced timeout answered with code %#x", code)
	}
	got, _ := rlp.EncodeToBytes(&voteBody{Code: TimeoutMsg, Digest: d, Body: body})
	send(t, app, pqsidecar.VoteBodyMsg, got)
	if err := pm.handleMsg(p); err != nil {
		t.Fatal(err)
	}
	if !pm.knownTimeouts.Contains(timeout.Hash()) {
		t.Fatal("the announced timeout was not handled")
	}
}
