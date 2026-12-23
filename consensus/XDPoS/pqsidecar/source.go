// Copyright (c) 2026 XDC Network

package pqsidecar

import (
	"github.com/XinFinOrg/XDPoSChain/core/types"
)

// Source is what the engine reads from the store: the sidecar of a v0.6 header, settled
// against the header's commitment, and the full-sync retention rule.
type Source struct {
	Store    *Store
	EpochLen uint64        // blocks per epoch: the store key of block n is n / EpochLen
	Highest  func() uint64 // the highest block number known from peers; nil or 0: none
}

// Epoch is the store epoch of block number n.
func (s *Source) Epoch(n uint64) uint64 {
	if s.EpochLen == 0 {
		return 0
	}
	return n / s.EpochLen
}

// Matches is the structural check of a sidecar against the commitment of h: block hash,
// signature count against the bitmap, SigsRoot and the Validator seal hash.
func Matches(h *types.Header) func(uint16, []byte) bool {
	x, err := types.DecodeExtraV3(h.Extra)
	hash := h.Hash()
	return func(_ uint16, raw []byte) bool {
		if err != nil {
			return false
		}
		p, err := Decode(raw)
		return err == nil && p.Check(hash, x.QuorumCert.Bitmap.Count(), x.QuorumCert.SigsRoot, h.Validator) == nil
	}
}

// Sidecar returns the sidecar of h: a settled one, or the complete variant that matches h,
// which is then settled (kept alone and written to the database).
func (s *Source) Sidecar(h *types.Header) (*Payload, bool) {
	epoch, hash := s.Epoch(h.Number.Uint64()), h.Hash()
	raw, ok := s.Store.Settled(epoch, hash)
	if !ok {
		if matched, _ := s.Store.Settle(epoch, hash, Matches(h)); !matched {
			return nil, false
		}
		if raw, ok = s.Store.Settled(epoch, hash); !ok {
			return nil, false
		}
	}
	p, err := Decode(raw)
	return p, err == nil
}

// Lacks reports that h is a v0.6 header whose sidecar is not held and that full sync must
// wait for: not a block outside the retention window.
func (s *Source) Lacks(h *types.Header) bool {
	if len(h.Extra) == 0 || h.Extra[0] != types.ExtraV3Version || s.PrunedHistorical(h.Number.Uint64()) {
		return false
	}
	_, ok := s.Sidecar(h)
	return !ok
}

// PrunedHistorical is PrunedHistorical with the highest peer head and the store retention.
func (s *Source) PrunedHistorical(number uint64) bool {
	if s.Highest == nil {
		return false
	}
	return PrunedHistorical(number, s.Highest(), s.EpochLen, s.Store.Retention())
}
