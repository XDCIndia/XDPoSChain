// Copyright (c) 2026 XDC Network

package eth

import (
	"math/big"
	"sync"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/lru"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/pqsidecar"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/crypto/pqsig"
	"github.com/XinFinOrg/XDPoSChain/log"
)

// Option B epoch attestation (xOneRS pq_epoch_prover.rs). When the head enters
// the epoch after E, a validator with a post-quantum key signs the digest of
// epoch E and sends it in one 0xe5 chunk to every post-quantum peer; every node
// relays the valid ones it receives. Only xOneRS proves. The chunk is not put
// in the sidecar store: its block hash only spreads the attestations of one
// epoch over distinct slots, as in the reference.

const (
	pqAttestFresh   = 10 * time.Minute // a head older than this is a sync, not a live epoch end
	pqAttestEarly   = 128              // attestations kept for an epoch this node has not completed
	pqAttestRecent  = 4                // epoch contexts kept
	pqAttestSeenMax = 4096
)

type epochAttest struct {
	digest common.Hash
	leaves []core.PQLeaf
	hashes []common.Hash
}

type earlyAttest struct {
	from string
	body []byte
	a    *pqsidecar.Attestation
}

type pqAttester struct {
	mu       sync.Mutex
	ctx      *lru.Cache[uint64, *epochAttest]
	seen     *lru.Cache[common.Hash, struct{}] // bodies originated or relayed
	attested uint64                            // highest epoch originated, plus one
	early    []earlyAttest
}

func newPQAttester() *pqAttester {
	return &pqAttester{
		ctx:  lru.NewCache[uint64, *epochAttest](pqAttestRecent),
		seen: lru.NewCache[common.Hash, struct{}](pqAttestSeenMax),
	}
}

func (pm *ProtocolManager) attestLoop() {
	ch := make(chan core.ChainHeadEvent, 16)
	sub := pm.blockchain.SubscribeChainHeadEvent(ch)
	defer sub.Unsubscribe()
	for {
		select {
		case ev := <-ch:
			if ev.Block != nil {
				pm.onAttestHead(ev.Block.Header())
			}
		case <-sub.Err():
			return
		case <-pm.quitSync:
			return
		}
	}
}

func (pm *ProtocolManager) onAttestHead(head *types.Header) {
	epochLen := pm.sidecars.EpochLen
	if epochLen == 0 || head.Number.Uint64() < epochLen {
		return
	}
	done := head.Number.Uint64()/epochLen - 1 // the newest completed epoch
	pm.releaseEarly(done)
	if time.Since(time.Unix(int64(head.Time), 0)) > pqAttestFresh {
		return
	}
	pm.attest.mu.Lock()
	skip := done+1 <= pm.attest.attested
	pm.attest.mu.Unlock()
	if !skip {
		pm.originate(done)
	}
}

// epochContext reads the digest and key leaves of completed epoch e once. ok is
// false when the epoch is not complete here, the state of its last block is
// gone, the registry committed no key root for it, or the key set does not
// match that root.
func (pm *ProtocolManager) epochContext(e uint64) (*epochAttest, bool) {
	a := pm.attest
	if c, ok := a.ctx.Get(e); ok {
		return c, true
	}
	epochLen := pm.sidecars.EpochLen
	start, end := e*epochLen, (e+1)*epochLen-1
	head := pm.blockchain.CurrentBlock()
	if head == nil || head.Number.Uint64() <= end {
		return nil, false
	}
	last := pm.blockchain.GetHeaderByNumber(end)
	if last == nil {
		return nil, false
	}
	st, err := pm.blockchain.StateAt(last.Root)
	if err != nil {
		log.Debug("Epoch attestation: state of the last block is gone", "epoch", e, "err", err)
		return nil, false
	}
	leaves, keysRoot, computed, ok := core.PQEpochKeys(st, e)
	if !ok || keysRoot == (common.Hash{}) || keysRoot != computed {
		return nil, false
	}
	hashes := make([]common.Hash, 0, epochLen)
	bitmaps := make([][pqsidecar.BitmapBytes]byte, 0, epochLen)
	v06 := pm.blockchain.Config().IsPQV06Sidecar(new(big.Int).SetUint64(start))
	for n := start; n <= end; n++ {
		h := last
		if n != end {
			if h = pm.blockchain.GetHeaderByNumber(n); h == nil {
				return nil, false
			}
		}
		hashes = append(hashes, h.Hash())
		var bm [pqsidecar.BitmapBytes]byte // a header without Extra v3 counts as all zero
		if x, err := types.DecodeExtraV3(h.Extra); err == nil {
			bm = x.QuorumCert.Bitmap
		}
		bitmaps = append(bitmaps, bm)
	}
	hr := pqsidecar.HeadersRoot(hashes)
	var pih *common.Hash
	if v06 {
		if h, ok := pqsidecar.PublicInputsHash(e, last.Hash(), hr, keysRoot, bitmaps); ok {
			pih = &h
		}
	}
	c := &epochAttest{
		digest: pqsidecar.AttestationDigest(e, epochLen, last.Hash(), hr, keysRoot, pih),
		leaves: leaves, hashes: hashes,
	}
	a.ctx.Add(e, c)
	return c, true
}

// originate signs and sends this validator's attestation of epoch e.
func (pm *ProtocolManager) originate(e uint64) {
	x, ok := pm.blockchain.Engine().(*XDPoS.XDPoS)
	if !ok || x.EngineV2 == nil {
		return
	}
	signer, pk, sign, ok := x.EngineV2.PQAttestSigner()
	if !ok {
		return
	}
	c, ok := pm.epochContext(e)
	if !ok {
		return
	}
	seat := -1
	for i, l := range c.leaves {
		if l.Candidate == signer {
			seat = i
			if l.Scheme != 0x0002 || l.PKHash != crypto.Keccak256Hash(pk) {
				return // the registered key is not the loaded ML-DSA-65 key
			}
			break
		}
	}
	if seat < 0 {
		return
	}
	sig, err := sign(c.digest[:])
	if err != nil || !pqsig.MLDSA65Verify(pk, sig, c.digest[:]) {
		log.Warn("Option B PQ epoch attestation not signed", "epoch", e, "err", err)
		return
	}
	a := &pqsidecar.Attestation{Epoch: e, Candidate: signer, Scheme: 0x0002, Signature: sig}
	body, err := (&pqsidecar.Frame{Epoch: e, Block: c.hashes[seat%len(c.hashes)], Scheme: a.Scheme, Index: 0, Count: 1, Payload: a.Encode()}).Encode()
	if err != nil {
		log.Warn("Option B PQ epoch attestation not framed", "epoch", e, "err", err)
		return
	}
	pm.attest.mu.Lock()
	pm.attest.attested = e + 1
	pm.attest.mu.Unlock()
	pm.attest.seen.Add(crypto.Keccak256Hash(body), struct{}{})
	n := pm.sendAttestation("", body)
	log.Info("originated Option B PQ epoch attestation over 0xe5", "epoch", e, "candidate", signer, "peers", n)
}

// sendAttestation sends body to every post-quantum peer but except.
func (pm *ProtocolManager) sendAttestation(except string, body []byte) int {
	pm.peers.lock.RLock()
	list := make([]*peer, 0, len(pm.peers.peers))
	for _, p := range pm.peers.peers {
		if p.id != except && p.pqWire() {
			list = append(list, p)
		}
	}
	pm.peers.lock.RUnlock()
	n := 0
	for _, p := range list {
		if err := writeRaw(p, pqsidecar.SidecarMsg, body); err != nil {
			p.Log().Debug("epoch attestation send failed", "err", err)
			continue
		}
		n++
	}
	return n
}

// onAttestation takes an attestation chunk of peer p: it is relayed once, to the
// other peers, only when its signature verifies for the epoch it names. One for
// the epoch that ends next waits for this node's own head.
func (pm *ProtocolManager) onAttestation(p *peer, f *pqsidecar.Frame, body []byte) {
	a, err := pqsidecar.DecodeAttestation(f.Payload)
	if err != nil || f.Index != 0 || f.Count != 1 || a.Epoch != f.Epoch || a.Scheme != f.Scheme {
		return
	}
	if pm.attest.seen.Contains(crypto.Keccak256Hash(body)) {
		return
	}
	head := pm.blockchain.CurrentBlock()
	epochLen := pm.sidecars.EpochLen
	if head == nil || epochLen == 0 || head.Number.Uint64()/epochLen == 0 {
		return
	}
	switch done := head.Number.Uint64()/epochLen - 1; {
	case a.Epoch > done+1 || a.Epoch+8 < done:
		return
	case a.Epoch == done+1:
		pm.attest.mu.Lock()
		if len(pm.attest.early) < pqAttestEarly {
			pm.attest.early = append(pm.attest.early, earlyAttest{p.id, body, a})
		}
		pm.attest.mu.Unlock()
		return
	}
	pm.checkAndRelay(p.id, body, a)
}

func (pm *ProtocolManager) checkAndRelay(from string, body []byte, a *pqsidecar.Attestation) {
	c, ok := pm.epochContext(a.Epoch)
	if !ok {
		return
	}
	for _, l := range c.leaves {
		if l.Candidate == a.Candidate && l.Scheme == a.Scheme {
			if pqsig.Verify(a.Scheme, l.PK, c.digest[:], a.Signature) != pqsig.StatusOK {
				log.Debug("epoch attestation refused: bad signature", "epoch", a.Epoch, "candidate", a.Candidate)
				return
			}
			d := crypto.Keccak256Hash(body)
			if pm.attest.seen.Contains(d) {
				return
			}
			pm.attest.seen.Add(d, struct{}{})
			pm.sendAttestation(from, body)
			return
		}
	}
}

// releaseEarly checks the waiting attestations of epochs now complete.
func (pm *ProtocolManager) releaseEarly(done uint64) {
	pm.attest.mu.Lock()
	var ready []earlyAttest
	keep := pm.attest.early[:0]
	for _, w := range pm.attest.early {
		if w.a.Epoch <= done {
			ready = append(ready, w)
		} else {
			keep = append(keep, w)
		}
	}
	pm.attest.early = keep
	pm.attest.mu.Unlock()
	for _, w := range ready {
		pm.checkAndRelay(w.from, w.body, w.a)
	}
}
