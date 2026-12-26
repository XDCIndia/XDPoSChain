// Copyright (c) 2026 XDC Network
// Post-quantum WP v0.6 on the eth wire: eth/110 and eth/111 (reference xOneSH/xOneRS
// crates/xone-net/src/eth/codes.rs, xOneSH/xOneGo pkg/p2p/xdc and pkg/sync/sidecars.go).
//
// Both versions use the eth/100 code layout of the fleet (0x08 to 0x0a are the pooled
// transaction messages, drained here) with eth/66 request ids on the request and response
// messages, and add 0xe5 (sidecar chunks) and 0xe6 to 0xe8 (epoch proofs). eth/111 adds
// 0xe9 to 0xeb (announce-and-fetch votes, drained here) and 0xec (sidecar request).

package eth

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/pqsidecar"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/p2p"
	"github.com/XinFinOrg/XDPoSChain/rlp"
)

const (
	maxHeldV06Blocks  = 64               // blocks parked until their sidecar settles
	sidecarWait       = 10 * time.Second // full sync wait for the sidecars of one batch
	sidecarAskPeers   = 3                // eth/111 peers asked for one sidecar
	sidecarAskPerWait = 32               // sidecars asked per wait (the 32-header batch cap)
)

// pqWire reports whether the session is on eth/110 or eth/111 (not xdc164 or xdc165,
// which are numbered above them).
func (p *peer) pqWire() bool { return p.version == xdc110 || p.version == xdc111 }

// isReqIDCode reports the request and response codes that carry an eth/66 request id on
// eth/110 and eth/111.
func isReqIDCode(code uint64) bool {
	switch code {
	case GetBlockHeadersMsg, BlockHeadersMsg, GetBlockBodiesMsg, BlockBodiesMsg,
		GetNodeDataMsg, NodeDataMsg, GetReceiptsMsg, ReceiptsMsg:
		return true
	}
	return false
}

// sendReq sends a request or response; on eth/110 and eth/111 it is wrapped as
// [requestId, data]: a response echoes the id of the request being handled, a request
// takes the next id of the session.
func (p *peer) sendReq(code uint64, data interface{}) error {
	if !p.pqWire() {
		return p2p.Send(p.rw, code, data)
	}
	id := p.reqID
	switch code {
	case GetBlockHeadersMsg, GetBlockBodiesMsg, GetNodeDataMsg, GetReceiptsMsg:
		id = p.nextReqID.Add(1)
	}
	return p2p.Send(p.rw, code, []interface{}{id, data})
}

// unwrapReqID strips the request id of an eth/110 or eth/111 request or response and keeps
// it for the answer; the message then decodes as on xdc100.
func (p *peer) unwrapReqID(msg *p2p.Msg) error {
	raw, err := io.ReadAll(io.LimitReader(msg.Payload, int64(msg.Size)))
	if err != nil {
		return err
	}
	content, rest, err := rlp.SplitList(raw)
	if err == nil && len(rest) != 0 {
		err = fmt.Errorf("trailing bytes after the message")
	}
	var id uint64
	if err == nil {
		id, content, err = rlp.SplitUint64(content)
	}
	if err == nil {
		var tail []byte
		if _, _, tail, err = rlp.Split(content); err == nil && len(tail) != 0 {
			err = fmt.Errorf("more than one item after the request id")
		}
	}
	if err != nil {
		return errResp(ErrDecode, "msg %v: request id: %v", msg.Code, err)
	}
	p.reqID = id
	msg.Payload, msg.Size = bytes.NewReader(content), uint32(len(content))
	return nil
}

// v06Peers returns the peers on eth/111, which serve 0xec requests.
func (ps *peerSet) v06Peers() []*peer {
	ps.lock.RLock()
	defer ps.lock.RUnlock()
	list := make([]*peer, 0, len(ps.peers))
	for _, p := range ps.peers {
		if p.version == xdc111 {
			list = append(list, p)
		}
	}
	return list
}

// heldV06 holds blocks that arrived before their sidecar.
type heldV06 struct {
	mu     sync.Mutex
	blocks map[common.Hash]heldBlock
}

type heldBlock struct {
	peer  string
	block *types.Block
	at    time.Time
	asked time.Time // the last sidecar request for it
}

// setupSidecars wires the store into the protocol manager. It is called once, before Start.
func (pm *ProtocolManager) setupSidecars(src *pqsidecar.Source) {
	pm.sidecars = src
	pm.held = &heldV06{blocks: map[common.Hash]heldBlock{}}
	pm.gossip = newPQGossip()
	pm.attest = newPQAttester()
	if x, ok := pm.blockchain.Engine().(*XDPoS.XDPoS); ok && x.EngineV2 != nil {
		pm.gossip.own = x.EngineV2.HighestCerts
	}
	pm.blockFetcher.SetSidecarParking(pm.parkV06Block)
	pm.downloader.SetSidecarWaiter(pm.awaitSidecars)
}

// highestKnown is the highest block number known from peers, for the retention rule.
func (pm *ProtocolManager) highestKnown() uint64 {
	hi := pm.peers.HighestTipNumber()
	if pm.downloader != nil {
		hi = max(hi, pm.downloader.Progress().HighestBlock)
	}
	if head := pm.blockchain.CurrentBlock(); head != nil {
		hi = max(hi, head.Number.Uint64())
	}
	return hi
}

// sidecarPruneLoop applies the retention window as the head moves.
func (pm *ProtocolManager) sidecarPruneLoop() {
	ch := make(chan core.ChainHeadEvent, 16)
	sub := pm.blockchain.SubscribeChainHeadEvent(ch)
	defer sub.Unsubscribe()
	last := ^uint64(0)
	for {
		select {
		case ev := <-ch:
			if ev.Block == nil {
				continue
			}
			if e := pm.sidecars.Epoch(ev.Block.NumberU64()); e != last {
				last = e
				if n := pm.sidecars.Store.Prune(e); n > 0 {
					log.Debug("Pruned v0.6 sidecars", "epoch", e, "dropped", n)
				}
			}
		case <-sub.Err():
			return
		case <-pm.quitSync:
			return
		}
	}
}

// handleV06Msg handles the codes of eth/110 and eth/111 that xdc100 does not have. handled
// is false for every other code, which handleMsg decodes as on xdc100.
func (pm *ProtocolManager) handleV06Msg(p *peer, msg p2p.Msg) (handled bool, err error) {
	if c := pqsidecar.MaxMsgSize(uint(p.version), msg.Code); c > 0 && msg.Size > uint32(c) {
		return true, errResp(ErrMsgTooLarge, "code %#x: %v > %v", msg.Code, msg.Size, c)
	}
	switch {
	case msg.Code == OrderTxMsg || msg.Code == LendingTxMsg || msg.Code == 0x0a:
		// NewPooledTransactionHashes, GetPooledTransactions and PooledTransactions of the
		// eth/100 layout: not served here (transactions still arrive as 0x02).
		return true, nil
	case msg.Code == NewPooledTransactionHashesMsg || msg.Code == GetPooledTransactionsMsg:
		return true, nil // 0xe3 and 0xe4 are unused on this layout
	case msg.Code == pqsidecar.SidecarMsg:
		return true, pm.handleSidecarFrame(p, msg)
	case msg.Code >= pqsidecar.NewEpochProof && msg.Code <= pqsidecar.EpochProofMsg:
		return true, pm.handleEpochProof(p, msg)
	case p.version == xdc111 && msg.Code >= pqsidecar.VoteAnnounceMsg && msg.Code <= pqsidecar.VoteBodyMsg:
		// Announced votes and timeouts are fetched; this node still floods full bodies.
		return true, pm.handleVoteGossip(p, msg)
	case p.version == xdc111 && msg.Code == pqsidecar.GetSidecarMsg:
		return true, pm.serveSidecar(p, msg)
	}
	return false, nil
}

func readBody(msg p2p.Msg) ([]byte, error) {
	return io.ReadAll(io.LimitReader(msg.Payload, int64(msg.Size)))
}

// handleSidecarFrame stores one 0xe5 chunk; a TC sidecar or a certificate answer goes to the
// certificates by hash. A malformed frame ends the session; a frame the store refuses
// for a budget or a duplicate does not.
func (pm *ProtocolManager) handleSidecarFrame(p *peer, msg p2p.Msg) error {
	body, err := readBody(msg)
	if err != nil {
		return err
	}
	if pqsidecar.IsTCSidecar(body) || pqsidecar.IsCertResponse(body) {
		return pm.handleCertMsg(p, body)
	}
	if pm.sidecars == nil {
		return nil
	}
	f, err := pqsidecar.DecodeFrame(body)
	if err != nil {
		return errResp(ErrDecode, "sidecar frame: %v", err)
	}
	if pqsidecar.IsAttestation(f.Payload) {
		pm.onAttestation(p, f, body)
		return nil
	}
	complete, err := pm.sidecars.Store.Insert(p.id, f.Epoch, f.Block, f.Scheme, f.Index, f.Count, f.Payload)
	if errors.Is(err, pqsidecar.ErrStoreFull) || errors.Is(err, pqsidecar.ErrBudgetExceeded) {
		// A full store of settled sidecars must not wedge import: drop the oldest and retry.
		if pm.sidecars.Store.EvictOldestSettled(f.Block, len(f.Payload)) > 0 {
			complete, err = pm.sidecars.Store.Insert(p.id, f.Epoch, f.Block, f.Scheme, f.Index, f.Count, f.Payload)
		}
	}
	if err != nil {
		p.Log().Trace("Sidecar chunk refused", "epoch", f.Epoch, "block", f.Block, "err", err)
		return nil
	}
	if complete {
		pm.resumeV06Block(f.Block)
	}
	return nil
}

// handleEpochProof checks the shape of 0xe6 to 0xe8 and answers a 0xe7 with the empty
// answer: this node keeps no epoch proofs.
func (pm *ProtocolManager) handleEpochProof(p *peer, msg p2p.Msg) error {
	body, err := readBody(msg)
	if err != nil {
		return err
	}
	m, err := pqsidecar.DecodeEpochProofMessage(msg.Code, body)
	if err != nil {
		return errResp(ErrDecode, "epoch proof: %v", err)
	}
	if m.Code == pqsidecar.GetEpochProof {
		ans := &pqsidecar.EpochProofMessage{Code: pqsidecar.EpochProofMsg, RequestID: m.RequestID}
		return p.rw.WriteMsg(p2p.Msg{Code: pqsidecar.EpochProofMsg, Size: uint32(len(ans.Encode())), Payload: bytes.NewReader(ans.Encode())})
	}
	return nil
}

func writeRaw(p *peer, code uint64, body []byte) error {
	return p.rw.WriteMsg(p2p.Msg{Code: code, Size: uint32(len(body)), Payload: bytes.NewReader(body)})
}

// serveSidecar answers a 0xec request with the 0xe5 chunks of a settled sidecar.
func (pm *ProtocolManager) serveSidecar(p *peer, msg p2p.Msg) error {
	body, err := readBody(msg)
	if err != nil {
		return err
	}
	if pqsidecar.IsCertRequest(body) {
		return pm.serveCert(p, body)
	}
	req, err := pqsidecar.DecodeGetSidecar(body)
	if err != nil {
		return errResp(ErrDecode, "sidecar request: %v", err)
	}
	if pm.sidecars == nil {
		return nil
	}
	scheme, chunks, ok := pm.sidecars.Store.Chunks(req.Epoch, req.Block)
	if !ok {
		return nil
	}
	for i, c := range chunks {
		f := &pqsidecar.Frame{Epoch: req.Epoch, Block: req.Block, Scheme: scheme, Index: uint16(i), Count: uint16(len(chunks)), Payload: c}
		enc, err := f.Encode()
		if err != nil {
			return nil
		}
		if err := writeRaw(p, pqsidecar.SidecarMsg, enc); err != nil {
			return err
		}
	}
	return nil
}

// requestSidecar asks up to sidecarAskPeers eth/111 peers, from first, for the sidecar of h.
func (pm *ProtocolManager) requestSidecar(first string, h *types.Header) {
	req := (&pqsidecar.GetSidecar{Epoch: pm.sidecars.Epoch(h.Number.Uint64()), Block: h.Hash()}).Encode()
	asked := 0
	if p := pm.peers.Peer(first); p != nil && p.version == xdc111 {
		if writeRaw(p, pqsidecar.GetSidecarMsg, req) == nil {
			asked++
		}
	}
	for _, p := range pm.peers.v06Peers() {
		if asked >= sidecarAskPeers {
			break
		}
		if p.id != first && writeRaw(p, pqsidecar.GetSidecarMsg, req) == nil {
			asked++
		}
	}
}

// parkV06Block keeps a propagated v0.6 block whose sidecar is not held and asks for the
// sidecar; the block is imported again once its sidecar settles (resumeV06Block).
func (pm *ProtocolManager) parkV06Block(peer string, block *types.Block) {
	if pm.sidecars == nil {
		return
	}
	pm.held.mu.Lock()
	if len(pm.held.blocks) >= maxHeldV06Blocks {
		var oldest common.Hash
		var at time.Time
		for h, b := range pm.held.blocks {
			if at.IsZero() || b.at.Before(at) {
				oldest, at = h, b.at
			}
		}
		delete(pm.held.blocks, oldest)
	}
	now := time.Now()
	pm.held.blocks[block.Hash()] = heldBlock{peer: peer, block: block, at: now, asked: now}
	pm.held.mu.Unlock()
	log.Info("Parked v0.6 block until its sidecar settles", "number", block.Number(), "hash", block.Hash(), "peer", peer)
	pm.requestSidecar(peer, block.Header())
	// the sidecar may have completed while the block was being checked
	pm.resumeV06Block(block.Hash())
}

// resumeV06Block re-imports a parked block once its sidecar settles against its header.
func (pm *ProtocolManager) resumeV06Block(hash common.Hash) {
	pm.held.mu.Lock()
	b, ok := pm.held.blocks[hash]
	pm.held.mu.Unlock()
	if !ok {
		return
	}
	if _, ok := pm.sidecars.Sidecar(b.block.Header()); !ok {
		return
	}
	pm.held.mu.Lock()
	delete(pm.held.blocks, hash)
	pm.held.mu.Unlock()
	log.Info("Resumed v0.6 block with its sidecar", "number", b.block.Number(), "hash", hash, "waited", common.PrettyDuration(time.Since(b.at)))
	pm.blockFetcher.Enqueue(b.peer, b.block)
}

// awaitSidecars is the full-sync wait before a batch is imported: the sidecars of its v0.6
// blocks are asked for and waited for, except those of blocks outside the retention window.
// A sidecar that does not arrive makes the import fail with consensus.ErrSidecarMissing,
// which blames no peer; the next sync cycle asks again.
func (pm *ProtocolManager) awaitSidecars(headers []*types.Header) {
	if pm.sidecars == nil {
		return
	}
	var lacking []*types.Header
	for _, h := range headers {
		if pm.sidecars.Lacks(h) {
			lacking = append(lacking, h)
			if len(lacking) == sidecarAskPerWait {
				break
			}
		}
	}
	if len(lacking) == 0 {
		return
	}
	for _, h := range lacking {
		pm.requestSidecar("", h)
	}
	deadline := time.NewTimer(sidecarWait)
	defer deadline.Stop()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for len(lacking) > 0 {
		select {
		case <-tick.C:
			for len(lacking) > 0 && !pm.sidecars.Lacks(lacking[0]) {
				lacking = lacking[1:]
			}
		case <-deadline.C:
			log.Debug("v0.6 sidecars not received", "missing", len(lacking), "first", lacking[0].Number)
			return
		case <-pm.quitSync:
			return
		}
	}
}

// sendBlockSidecar sends the sidecar of the v0.6 block h to p before the block itself (the
// own sidecar of a mined block, or the settled one of a relayed block); nothing for another
// block or a session below eth/110.
func (pm *ProtocolManager) sendBlockSidecar(p *peer, h *types.Header) {
	if pm.sidecars == nil || !p.pqWire() || len(h.Extra) == 0 || h.Extra[0] != types.ExtraV3Version {
		return
	}
	if _, ok := pm.sidecars.Sidecar(h); !ok { // settles the own sidecar against its header
		return
	}
	epoch, hash := pm.sidecars.Epoch(h.Number.Uint64()), h.Hash()
	scheme, chunks, ok := pm.sidecars.Store.Chunks(epoch, hash)
	if !ok {
		return
	}
	for i, c := range chunks {
		enc, err := (&pqsidecar.Frame{Epoch: epoch, Block: hash, Scheme: scheme, Index: uint16(i), Count: uint16(len(chunks)), Payload: c}).Encode()
		if err != nil || writeRaw(p, pqsidecar.SidecarMsg, enc) != nil {
			return
		}
	}
}

// heldRetry is how long a parked v0.6 block waits for an answer before its sidecar is asked of
// every eth/111 peer again.
const heldRetry = time.Second

// retryHeldSidecars asks every eth/111 peer again for the sidecar of each block parked for
// longer than heldRetry without it. Live 5150: a block parked behind an unanswered request
// waited for the downloader, ~11 s, and its successor's leader missed its round.
func (pm *ProtocolManager) retryHeldSidecars(now time.Time) {
	var ask []*types.Header
	pm.held.mu.Lock()
	for h, b := range pm.held.blocks {
		if now.Sub(b.asked) >= heldRetry {
			b.asked = now
			pm.held.blocks[h] = b
			ask = append(ask, b.block.Header())
		}
	}
	pm.held.mu.Unlock()
	for _, h := range ask {
		if _, ok := pm.sidecars.Sidecar(h); ok {
			pm.resumeV06Block(h.Hash())
			continue
		}
		log.Info("Asking all peers again for a parked v0.6 block's sidecar", "number", h.Number, "hash", h.Hash())
		req := (&pqsidecar.GetSidecar{Epoch: pm.sidecars.Epoch(h.Number.Uint64()), Block: h.Hash()}).Encode()
		for _, p := range pm.peers.v06Peers() {
			_ = writeRaw(p, pqsidecar.GetSidecarMsg, req)
		}
	}
}

// heldRetryLoop runs retryHeldSidecars while the protocol manager runs.
func (pm *ProtocolManager) heldRetryLoop() {
	t := time.NewTicker(heldRetry / 2)
	defer t.Stop()
	for {
		select {
		case now := <-t.C:
			pm.retryHeldSidecars(now)
		case <-pm.quitSync:
			return
		}
	}
}
