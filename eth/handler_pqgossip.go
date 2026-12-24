// Copyright (c) 2026 XDC Network
// Post-quantum WP v0.6 BFT gossip on eth/111: announce-and-fetch votes and timeouts (0xe9 to
// 0xeb, spec/consensus/pq-vote-announce-fetch.md of xOneRS), and SyncInfo by certificate
// hash with the TC sidecar and the certificate fetch (pq-v06-tc-syncinfo.md).
//
// This node floods full vote and timeout bodies to every peer (allowed by the spec) and
// announces nothing; it fetches what peers announce, answers 0xea from the bodies it sent or
// received, resolves a SyncInfoRef from the certificates it holds and fetches the others.

package eth

import (
	"bytes"
	"math/big"
	"sync"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/lru"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/pqsidecar"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/p2p"
	"github.com/XinFinOrg/XDPoSChain/rlp"
)

const (
	gossipBodies     = 4096            // vote and timeout bodies held by digest
	gossipFetches    = 1024            // fetches in flight
	gossipFetchAfter = 4 * time.Second // a fetch not answered by then is asked of the next announcer
	gossipCerts      = 64              // certificates held by hash
	gossipRefs       = 16              // SyncInfoRefs waiting for a certificate
)

type gossipBody struct {
	code uint64
	body []byte
}

type voteFetch struct {
	peer string
	at   time.Time
}

type pendingRef struct {
	peer string
	ref  *pqsidecar.SyncInfoRef
}

// pqGossip is the state of the v0.6 BFT gossip.
type pqGossip struct {
	own func() (*types.QuorumCert, *types.TimeoutCert) // this node's highest QC and TC

	bodies *lru.Cache[common.Hash, gossipBody]
	certs  *lru.Cache[common.Hash, []byte] // QC and TC payloads by certificate hash

	mu        sync.Mutex
	lastTC    common.Hash // the last TC whose sidecar was sent
	lastFetch common.Hash // the last certified block fetched (logged once)
	fetches   map[common.Hash]voteFetch
	refs      []pendingRef
	reqID     uint64
}

func newPQGossip() *pqGossip {
	return &pqGossip{
		own:     func() (*types.QuorumCert, *types.TimeoutCert) { return nil, nil },
		bodies:  lru.NewCache[common.Hash, gossipBody](gossipBodies),
		certs:   lru.NewCache[common.Hash, []byte](gossipCerts),
		fetches: map[common.Hash]voteFetch{},
	}
}

// Wire bodies of 0xe9 to 0xeb.
type voteAnnounce struct {
	Code   uint64
	Round  uint64
	Block  common.Hash
	Gap    uint64
	Digest common.Hash
}

type getVote struct{ Digest common.Hash }

type voteBody struct {
	Code   uint64
	Digest common.Hash
	Body   []byte
}

// decodeStrict decodes body into v and refuses a non-canonical encoding.
func decodeStrict(body []byte, v interface{}) bool {
	if rlp.DecodeBytes(body, v) != nil {
		return false
	}
	enc, err := rlp.EncodeToBytes(v)
	return err == nil && bytes.Equal(enc, body)
}

// remember keeps a vote or timeout body under its digest, to answer 0xea and to know it.
func (g *pqGossip) remember(code uint64, body []byte) common.Hash {
	d := crypto.Keccak256Hash(body)
	if g != nil {
		g.bodies.Add(d, gossipBody{code, body})
		g.mu.Lock()
		delete(g.fetches, d)
		g.mu.Unlock()
	}
	return d
}

// rememberMsg encodes and remembers a vote or timeout this node sends.
func (pm *ProtocolManager) rememberMsg(code uint64, msg interface{}) {
	if pm.gossip == nil {
		return
	}
	if body, err := rlp.EncodeToBytes(msg); err == nil {
		pm.gossip.remember(code, body)
	}
}

// handleBFTBody handles the body of a full vote or timeout (0xe0, 0xe1), received in full or
// fetched after an announcement.
func (pm *ProtocolManager) handleBFTBody(p *peer, code uint64, body []byte) error {
	pm.gossip.remember(code, body)
	switch code {
	case VoteMsg:
		var vote types.Vote
		if err := rlp.DecodeBytes(body, &vote); err != nil {
			return errResp(ErrDecode, "vote: %v", err)
		}
		p.MarkVote(vote.Hash())
		pm.fetchCertified(p, vote.ProposedBlockInfo)
		// The sender never resends a message it marked as known to us, so queue
		// it while synchronising instead of dropping it.
		if pm.bftQueue.enqueueIf(pm.downloader.Synchronising, p.id, vote.Hash(), uint32(len(body)), &vote) {
			return nil
		}
		pm.handleVote(p.id, &vote)
	case TimeoutMsg:
		var timeout types.Timeout
		if err := rlp.DecodeBytes(body, &timeout); err != nil {
			return errResp(ErrDecode, "timeout: %v", err)
		}
		p.MarkTimeout(timeout.Hash())
		if pm.bftQueue.enqueueIf(pm.downloader.Synchronising, p.id, timeout.Hash(), uint32(len(body)), &timeout) {
			return nil
		}
		pm.handleTimeout(p.id, &timeout)
	}
	return nil
}

// handleVoteGossip handles 0xe9 (fetch an unknown digest from its announcer), 0xea (answer
// from the held bodies) and 0xeb (a fetched body: from the peer asked, keccak256 of it the
// digest, then handled as a full vote or timeout).
func (pm *ProtocolManager) handleVoteGossip(p *peer, msg p2p.Msg) error {
	body, err := readBody(msg)
	if err != nil {
		return err
	}
	g := pm.gossip
	if g == nil {
		return nil
	}
	switch msg.Code {
	case pqsidecar.VoteAnnounceMsg:
		var a voteAnnounce
		if !decodeStrict(body, &a) || (a.Code != VoteMsg && a.Code != TimeoutMsg) || a.Digest == (common.Hash{}) {
			return errResp(ErrDecode, "vote announcement")
		}
		if g.bodies.Contains(a.Digest) {
			return nil
		}
		now := time.Now()
		g.mu.Lock()
		if len(g.fetches) >= gossipFetches {
			for d, f := range g.fetches { // fetches that timed out leave the table
				if now.Sub(f.at) > gossipFetchAfter {
					delete(g.fetches, d)
				}
			}
		}
		f, asked := g.fetches[a.Digest]
		// ponytail: no alternate list; a fetch not answered in time goes to the next announcer
		ask := (!asked || now.Sub(f.at) > gossipFetchAfter) && (asked || len(g.fetches) < gossipFetches)
		if ask {
			g.fetches[a.Digest] = voteFetch{peer: p.id, at: now}
		}
		g.mu.Unlock()
		if ask {
			req, _ := rlp.EncodeToBytes(&getVote{a.Digest})
			return writeRaw(p, pqsidecar.GetVoteMsg, req)
		}
	case pqsidecar.GetVoteMsg:
		var q getVote
		if !decodeStrict(body, &q) || q.Digest == (common.Hash{}) {
			return errResp(ErrDecode, "vote request")
		}
		ans := voteBody{Code: VoteMsg, Digest: q.Digest, Body: []byte{}}
		if b, ok := g.bodies.Get(q.Digest); ok {
			ans.Code, ans.Body = b.code, b.body
		}
		enc, _ := rlp.EncodeToBytes(&ans)
		return writeRaw(p, pqsidecar.VoteBodyMsg, enc)
	case pqsidecar.VoteBodyMsg:
		var b voteBody
		if !decodeStrict(body, &b) || (b.Code != VoteMsg && b.Code != TimeoutMsg) || b.Digest == (common.Hash{}) {
			return errResp(ErrDecode, "vote body")
		}
		g.mu.Lock()
		f, asked := g.fetches[b.Digest]
		if asked && f.peer == p.id {
			delete(g.fetches, b.Digest) // answered: an empty or bad answer lets the next announcer be asked
		}
		g.mu.Unlock()
		if !asked || f.peer != p.id || len(b.Body) == 0 {
			return nil // not asked of this peer, or not held there
		}
		if crypto.Keccak256Hash(b.Body) != b.Digest {
			p.Log().Debug("Fetched vote body does not match its digest", "digest", b.Digest)
			return nil
		}
		return pm.handleBFTBody(p, b.Code, b.Body)
	}
	return nil
}

// putCerts keeps the QC and TC of a SyncInfo by certificate hash.
func (g *pqGossip) putCerts(si *types.SyncInfo) {
	if g == nil || si == nil {
		return
	}
	if qc := si.HighestQuorumCert; qc != nil && qc.ProposedBlockInfo != nil {
		if enc, err := rlp.EncodeToBytes(qc); err == nil {
			g.certs.Add(pqsidecar.QCHash(qc), enc)
		}
	}
	if tc := si.HighestTimeoutCert; tc != nil {
		if h := pqsidecar.TCHash(tc); h != (common.Hash{}) {
			if enc, err := rlp.EncodeToBytes(tc); err == nil {
				g.certs.Add(h, enc)
			}
		}
	}
}

// cert returns the certificate of kind held under hash; the zero TC hash is the blank TC.
func (g *pqGossip) cert(kind pqsidecar.CertKind, hash common.Hash) (any, bool) {
	if kind == pqsidecar.CertTC && hash == (common.Hash{}) {
		return &types.TimeoutCert{Signatures: []types.Signature{}}, true
	}
	raw, ok := g.certs.Get(hash)
	if !ok {
		return nil, false
	}
	h, c, err := pqsidecar.CertHash(kind, raw)
	return c, err == nil && h == hash
}

// handleSyncInfoRef resolves a SyncInfoRef from the held certificates and hands the full
// SyncInfo to the BFT handler (which verifies it), or asks the sender for what is missing.
func (pm *ProtocolManager) handleSyncInfoRef(p *peer, ref *pqsidecar.SyncInfoRef) error {
	g := pm.gossip
	if g == nil {
		return nil
	}
	si, haveQC, haveTC := g.resolve(ref)
	if si != nil {
		pm.fetchCertified(p, si.HighestQuorumCert.ProposedBlockInfo)
		p.MarkSyncInfo(si.Hash())
		pm.handleSyncInfo(p.id, si)
		return nil
	}
	g.mu.Lock()
	if len(g.refs) >= gossipRefs {
		g.refs = g.refs[1:]
	}
	g.refs = append(g.refs, pendingRef{peer: p.id, ref: ref})
	var reqs []*pqsidecar.CertRequest
	for _, want := range []struct {
		have bool
		kind pqsidecar.CertKind
		hash common.Hash
	}{{haveQC, pqsidecar.CertQC, ref.QCHash}, {haveTC, pqsidecar.CertTC, ref.TCHash}} {
		if !want.have {
			g.reqID++
			reqs = append(reqs, &pqsidecar.CertRequest{ID: g.reqID, Kind: want.kind, Hash: want.hash})
		}
	}
	g.mu.Unlock()
	for _, r := range reqs {
		if err := writeRaw(p, pqsidecar.GetSidecarMsg, r.Encode()); err != nil {
			return err
		}
	}
	return nil
}

// resolve builds the SyncInfo ref names from the held certificates; nil and what is held
// when a certificate is missing.
func (g *pqGossip) resolve(ref *pqsidecar.SyncInfoRef) (si *types.SyncInfo, haveQC, haveTC bool) {
	qc, haveQC := g.cert(pqsidecar.CertQC, ref.QCHash)
	tc, haveTC := g.cert(pqsidecar.CertTC, ref.TCHash)
	// the certificates this node holds itself resolve without a fetch
	own, ownTC := g.own()
	if !haveQC && own != nil && pqsidecar.QCHash(own) == ref.QCHash {
		qc, haveQC = own, true
	}
	if !haveTC && ownTC != nil && pqsidecar.TCHash(ownTC) == ref.TCHash {
		tc, haveTC = ownTC, true
	}
	if !haveQC || !haveTC {
		return nil, haveQC, haveTC
	}
	return &types.SyncInfo{HighestQuorumCert: qc.(*types.QuorumCert), HighestTimeoutCert: tc.(*types.TimeoutCert)}, true, true
}

// retryRefs hands the waiting SyncInfoRefs whose certificates are now held to the BFT handler.
func (pm *ProtocolManager) retryRefs() {
	g := pm.gossip
	type ready struct {
		peer string
		si   *types.SyncInfo
	}
	var done []ready
	g.mu.Lock()
	keep := g.refs[:0]
	for _, r := range g.refs {
		if si, _, _ := g.resolve(r.ref); si != nil {
			done = append(done, ready{r.peer, si})
		} else {
			keep = append(keep, r)
		}
	}
	g.refs = keep
	g.mu.Unlock()
	for _, r := range done {
		if p := pm.peers.Peer(r.peer); p != nil {
			p.MarkSyncInfo(r.si.Hash())
		}
		pm.handleSyncInfo(r.peer, r.si)
	}
}

// handleCertMsg handles a TC sidecar or a certificate answer on 0xe5. A TC sidecar whose
// commitment holds is kept by certificate hash, so the SyncInfoRef naming it resolves; its
// signatures are verified by the BFT handler when the SyncInfo is used. An answer is kept
// only if its payload is the certificate its hash names.
func (pm *ProtocolManager) handleCertMsg(p *peer, body []byte) error {
	g := pm.gossip
	if g == nil {
		return nil
	}
	if pqsidecar.IsTCSidecar(body) {
		t, err := pqsidecar.DecodeTC(body)
		if err != nil {
			return errResp(ErrDecode, "TC sidecar: %v", err)
		}
		if t.Check() != nil || len(t.Sigs) == 0 {
			return errResp(ErrDecode, "TC sidecar commitment")
		}
		tc := &types.TimeoutCert{Round: types.Round(t.Round), GapNumber: t.GapNumber}
		for _, s := range t.Sigs {
			tc.Signatures = append(tc.Signatures, s)
		}
		enc, err := rlp.EncodeToBytes(tc)
		if err != nil {
			return nil
		}
		g.certs.Add(pqsidecar.TCHash(tc), enc)
		pm.retryRefs()
		// The TC moves the round now, with this node's highest QC; the BFT handler verifies
		// it (keys, gap, threshold) and processes it. Waiting for the SyncInfoRef that names
		// it cost a round on live 5150.
		if qc, _ := pm.highestCerts(); qc != nil {
			si := &types.SyncInfo{HighestQuorumCert: qc, HighestTimeoutCert: tc}
			p.MarkSyncInfo(si.Hash())
			pm.handleSyncInfo(p.id, si)
		}
		return nil
	}
	r, err := pqsidecar.DecodeCertResponse(body)
	if err != nil {
		return errResp(ErrDecode, "certificate answer: %v", err)
	}
	if len(r.Payload) == 0 {
		return nil
	}
	if h, _, err := pqsidecar.CertHash(r.Kind, r.Payload); err != nil || h != r.Hash {
		p.Log().Debug("Certificate answer does not match its hash", "kind", r.Kind, "hash", r.Hash)
		return nil
	}
	g.certs.Add(r.Hash, bytes.Clone(r.Payload))
	pm.retryRefs()
	return nil
}

// serveCert answers a certificate request from the held certificates.
func (pm *ProtocolManager) serveCert(p *peer, body []byte) error {
	req, err := pqsidecar.DecodeCertRequest(body)
	if err != nil {
		return errResp(ErrDecode, "certificate request: %v", err)
	}
	ans := &pqsidecar.CertResponse{ID: req.ID, Kind: req.Kind, Hash: req.Hash}
	if pm.gossip != nil {
		if raw, ok := pm.gossip.certs.Get(req.Hash); ok {
			ans.Payload = raw
		}
	}
	enc, err := ans.Encode()
	if err != nil {
		return nil
	}
	log.Trace("Served certificate", "kind", req.Kind, "hash", req.Hash, "held", len(ans.Payload) > 0)
	return writeRaw(p, pqsidecar.SidecarMsg, enc)
}

// sendTCSidecar sends, once per TC and from pqV06SidecarBlock, the TC sidecar of the TC of si
// to every eth/111 peer, before the SyncInfo that names it.
func (pm *ProtocolManager) sendTCSidecar(si *types.SyncInfo) {
	g := pm.gossip
	if g == nil || si == nil || si.HighestTimeoutCert == nil || len(si.HighestTimeoutCert.Signatures) == 0 {
		return
	}
	head := pm.blockchain.CurrentBlock()
	if head == nil || !pm.blockchain.Config().IsPQV06Sidecar(new(big.Int).Add(head.Number, common.Big1)) {
		return
	}
	h := pqsidecar.TCHash(si.HighestTimeoutCert)
	g.mu.Lock()
	sent := g.lastTC == h
	g.lastTC = h
	g.mu.Unlock()
	if sent {
		return
	}
	x, ok := pm.blockchain.Engine().(*XDPoS.XDPoS)
	if !ok || x.EngineV2 == nil {
		return
	}
	t, err := x.EngineV2.TCSidecar(pm.blockchain, si.HighestTimeoutCert)
	if err != nil {
		log.Debug("No TC sidecar", "round", si.HighestTimeoutCert.Round, "err", err)
		return
	}
	enc, err := t.Encode()
	if err != nil {
		return
	}
	for _, p := range pm.peers.v06Peers() {
		_ = writeRaw(p, pqsidecar.SidecarMsg, enc)
	}
}

// maxCertifiedFetch bounds how far above the head a certified block is fetched directly.
const maxCertifiedFetch = 16

// fetchCertified asks p at once for the block that info names (a QC or a vote of it travels
// ahead of the block) when it is not held and lies just above the head: header and body
// through the block fetcher, which parks a v0.6 block and asks for its sidecar. Without it the
// block arrives only with the next announcement, a round late (live 5150).
func (pm *ProtocolManager) fetchCertified(p *peer, info *types.BlockInfo) {
	if pm.blockFetcher == nil || info == nil || info.Number == nil || !info.Number.IsUint64() {
		return
	}
	n := info.Number.Uint64()
	head := pm.blockchain.CurrentBlock()
	if head == nil || n <= head.Number.Uint64() || n > head.Number.Uint64()+maxCertifiedFetch || pm.blockchain.HasBlock(info.Hash, n) {
		return
	}
	if g := pm.gossip; g != nil {
		g.mu.Lock()
		first := g.lastFetch != info.Hash
		g.lastFetch = info.Hash
		g.mu.Unlock()
		if first { // once per block: every vote of it asks, the fetcher keeps one fetch
			log.Info("Fetching a certified block not held", "number", n, "hash", info.Hash, "peer", p.id)
		}
	}
	// dated back so the fetcher asks now instead of waiting for more announcements
	_ = pm.blockFetcher.Notify(p.id, info.Hash, n, time.Now().Add(-time.Second), p.RequestOneHeader, p.RequestBodies)
}

// highestCerts is the engine's highest QC and TC; nil without an XDPoS engine.
func (pm *ProtocolManager) highestCerts() (*types.QuorumCert, *types.TimeoutCert) {
	if pm.gossip == nil {
		return nil, nil
	}
	return pm.gossip.own()
}
