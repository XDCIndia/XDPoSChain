// Copyright (c) 2026 XDC Network

package pqsidecar

import (
	"bytes"
	"encoding/binary"
	"errors"
	"sync"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
	"github.com/XinFinOrg/XDPoSChain/log"
)

// Store errors.
var (
	ErrDuplicateChunk = errors.New("sidecar: duplicate chunk")
	ErrConflict       = errors.New("sidecar: chunk conflicts with the stored entry")
	ErrStoreFull      = errors.New("sidecar: store is full")
	ErrBudgetExceeded = errors.New("sidecar: byte budget exceeded")
)

// StoreOptions configures a Store. A zero field takes the default; budgets above the package
// constants are lowered to them.
type StoreOptions struct {
	RetentionEpochs                    uint64 // 0: DefaultRetentionEpochs
	MaxEntries, MaxBytes, MaxPeerBytes int    // 0: MaxEntries, MaxStoreBytes, MaxPeerBytes
	// DB keeps the settled sidecars across restarts; nil: memory only.
	DB ethdb.KeyValueStore
}

type storedChunk struct {
	payload []byte
	from    string // "": local or settled
	have    bool
}

// variant is one unverified view of a sidecar: chunks that agree on scheme and count.
type variant struct {
	scheme, count uint16
	chunks        [MaxChunks]storedChunk
	held          int
	opener        string
}

func (v *variant) complete() bool { return v.held == int(v.count) }

func (v *variant) accepts(scheme, count, index uint16, payload []byte) bool {
	c := &v.chunks[index]
	return v.scheme == scheme && v.count == count && (!c.have || bytes.Equal(c.payload, payload))
}

func (v *variant) joined() []byte {
	n := 0
	for i := range v.chunks {
		n += len(v.chunks[i].payload)
	}
	out := make([]byte, 0, n)
	for i := range v.chunks {
		out = append(out, v.chunks[i].payload...)
	}
	return out
}

// entry holds the competing variants of one (epoch, block). The first writer does not lock a
// key: a disagreeing chunk opens another variant until a check settles the key.
type entry struct {
	variants []variant
	settled  bool // the one variant left matched its header (and is on disk)
}

// done is the index of the one complete variant, or -1 when none or several are complete.
func (e *entry) done() int {
	found := -1
	for i := range e.variants {
		if e.variants[i].complete() {
			if found >= 0 {
				return -1
			}
			found = i
		}
	}
	return found
}

type key struct {
	epoch uint64
	hash  common.Hash
}

func (a key) less(b key) bool {
	return a.epoch < b.epoch || (a.epoch == b.epoch && bytes.Compare(a.hash[:], b.hash[:]) < 0)
}

// Store is the bounded sidecar store keyed by (epoch, block hash): at most 16,384 entries and
// 32 MiB, at most 4 MiB of unsettled chunks per peer, and a 10-epoch retention window. Settled
// sidecars are mirrored to the database and reloaded by NewStore. It is safe for concurrent use.
type Store struct {
	mu                          sync.Mutex
	entries                     map[key]*entry
	retention                   uint64
	maxEntries, maxBytes, maxPB int
	total                       int
	peerBytes                   map[string]int
	db                          ethdb.KeyValueStore
}

// dbPrefix + epoch (8 bytes big endian) + block hash -> scheme (2) || count (1) ||
// (u32 length || chunk)*.
var dbPrefix = []byte("pqv06-sidecar-")

func dbKey(k key) []byte {
	out := make([]byte, 0, len(dbPrefix)+8+common.HashLength)
	out = append(out, dbPrefix...)
	out = binary.BigEndian.AppendUint64(out, k.epoch)
	return append(out, k.hash[:]...)
}

// NewStore returns a store holding the settled sidecars the database keeps.
func NewStore(o StoreOptions) *Store {
	pick := func(v, def int) int {
		if v <= 0 || v > def {
			return def
		}
		return v
	}
	s := &Store{
		entries:    map[key]*entry{},
		retention:  o.RetentionEpochs,
		maxEntries: pick(o.MaxEntries, MaxEntries),
		maxBytes:   pick(o.MaxBytes, MaxStoreBytes),
		maxPB:      pick(o.MaxPeerBytes, MaxPeerBytes),
		peerBytes:  map[string]int{},
		db:         o.DB,
	}
	if s.retention == 0 {
		s.retention = DefaultRetentionEpochs
	}
	s.load()
	return s
}

func (s *Store) load() {
	if s.db == nil {
		return
	}
	it := s.db.NewIterator(dbPrefix, nil)
	defer it.Release()
	var bad [][]byte
	for it.Next() {
		k, v, ok := decodeDBEntry(it.Key(), it.Value())
		n := 0
		if ok {
			for i := range v.chunks {
				n += len(v.chunks[i].payload)
			}
		}
		if !ok || len(s.entries) >= s.maxEntries || s.total+n > s.maxBytes {
			bad = append(bad, bytes.Clone(it.Key()))
			continue
		}
		s.entries[k] = &entry{variants: []variant{v}, settled: true}
		s.total += n
	}
	for _, k := range bad {
		_ = s.db.Delete(k)
	}
	if len(s.entries) > 0 {
		log.Info("Loaded settled v0.6 sidecars", "entries", len(s.entries), "bytes", s.total, "dropped", len(bad))
	}
}

func encodeDBEntry(v *variant) []byte {
	out := binary.BigEndian.AppendUint16(nil, v.scheme)
	out = append(out, byte(v.count))
	for i := 0; i < int(v.count); i++ {
		out = binary.BigEndian.AppendUint32(out, uint32(len(v.chunks[i].payload)))
		out = append(out, v.chunks[i].payload...)
	}
	return out
}

func decodeDBEntry(k, val []byte) (key, variant, bool) {
	var v variant
	if len(k) != len(dbPrefix)+8+common.HashLength || len(val) < 3 {
		return key{}, v, false
	}
	kk := key{epoch: binary.BigEndian.Uint64(k[len(dbPrefix):])}
	copy(kk.hash[:], k[len(dbPrefix)+8:])
	v.scheme, v.count = binary.BigEndian.Uint16(val), uint16(val[2])
	if v.scheme == 0 || v.count == 0 || v.count > MaxChunks {
		return key{}, v, false
	}
	val = val[3:]
	for i := 0; i < int(v.count); i++ {
		if len(val) < 4 {
			return key{}, v, false
		}
		n := int(binary.BigEndian.Uint32(val))
		if n == 0 || n > MaxChunkBytes || len(val) < 4+n {
			return key{}, v, false
		}
		v.chunks[i] = storedChunk{payload: bytes.Clone(val[4 : 4+n]), have: true}
		val = val[4+n:]
	}
	v.held = int(v.count)
	return kk, v, len(val) == 0
}

// Insert stores one chunk. from "": a local sidecar. complete: every chunk of one variant is
// held. The payload is copied once, after every check and budget held.
func (s *Store) Insert(from string, epoch uint64, block common.Hash, scheme, index, count uint16, payload []byte) (complete bool, err error) {
	if err := checkFrame(frameVersion, scheme, index, count, len(payload)); err != nil {
		return false, err
	}
	k := key{epoch, block}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Targets: every variant that accepts the chunk and lacks its index, or a new variant
	// when none accepts it.
	var targets []int
	e := s.entries[k]
	if e != nil {
		if e.settled {
			return false, ErrDuplicateChunk
		}
		accepted := false
		for i := range e.variants {
			v := &e.variants[i]
			if v.accepts(scheme, count, index, payload) {
				accepted = true
				if !v.chunks[index].have {
					targets = append(targets, i)
				}
			}
		}
		if accepted && len(targets) == 0 {
			return false, ErrDuplicateChunk
		}
		if !accepted {
			opened := false
			for i := range e.variants {
				opened = opened || (from != "" && e.variants[i].opener == from)
			}
			if len(e.variants) >= MaxVariants || opened {
				return false, ErrConflict
			}
		}
	} else if len(s.entries) >= s.maxEntries {
		return false, ErrStoreFull
	}
	added := len(payload) * max(len(targets), 1)
	if s.total+added > s.maxBytes {
		return false, ErrBudgetExceeded
	}
	if from != "" && s.peerBytes[from]+added > s.maxPB {
		return false, ErrBudgetExceeded
	}
	if e == nil {
		e = &entry{}
		s.entries[k] = e
	}
	if len(targets) == 0 {
		e.variants = append(e.variants, variant{scheme: scheme, count: count, opener: from})
		targets = append(targets, len(e.variants)-1)
	}
	data := bytes.Clone(payload)
	for _, i := range targets {
		v := &e.variants[i]
		v.chunks[index] = storedChunk{payload: data, from: from, have: true}
		v.held++
		complete = complete || v.complete()
	}
	s.total += added
	if from != "" {
		s.peerBytes[from] += added
	}
	return complete, nil
}

// Get returns the joined payload of a settled sidecar, or of the one complete variant of an
// unsettled key (Settle judges it against the header).
func (s *Store) Get(epoch uint64, block common.Hash) (payload []byte, scheme uint16, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.entries[key{epoch, block}]
	if e == nil {
		return nil, 0, false
	}
	i := e.done()
	if i < 0 {
		return nil, 0, false
	}
	return e.variants[i].joined(), e.variants[i].scheme, true
}

// Settled returns the joined payload of a sidecar that matched its header.
func (s *Store) Settled(epoch uint64, block common.Hash) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.entries[key{epoch, block}]
	if e == nil || !e.settled {
		return nil, false
	}
	return e.variants[0].joined(), true
}

// Chunks returns the chunks of a settled sidecar in index order, to serve them frame by frame.
// The slices are shared with the store and must not be modified.
func (s *Store) Chunks(epoch uint64, block common.Hash) (scheme uint16, chunks [][]byte, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.entries[key{epoch, block}]
	if e == nil || !e.settled {
		return 0, nil, false
	}
	v := &e.variants[0]
	chunks = make([][]byte, v.count)
	for j := range chunks {
		chunks[j] = v.chunks[j].payload
	}
	return v.scheme, chunks, true
}

// Settle judges the complete variants of (epoch, block): the first that matches accepts is kept
// alone, stops counting against its peers and is written to the database; the others are
// dropped with their budgets. When none matches, every complete variant is dropped. judged is
// false when no variant is complete. matches runs under the store lock.
func (s *Store) Settle(epoch uint64, block common.Hash, matches func(scheme uint16, payload []byte) bool) (matched, judged bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key{epoch, block}
	e := s.entries[k]
	if e == nil {
		return false, false
	}
	if e.settled {
		return true, true
	}
	good := -1
	for i := range e.variants {
		v := &e.variants[i]
		if !v.complete() {
			continue
		}
		judged = true
		if matches(v.scheme, v.joined()) {
			good = i
			break
		}
	}
	if !judged {
		return false, false
	}
	kept := e.variants[:0:0]
	for i := range e.variants {
		v := &e.variants[i]
		if (good >= 0 && i == good) || (good < 0 && !v.complete()) {
			kept = append(kept, *v)
			continue
		}
		s.release(v)
	}
	if good >= 0 {
		// A variant that matches the header commitment is a chain artifact, not peer gossip:
		// release its per-peer charge and keep it charged to the store until pruned.
		v := &kept[0]
		for j := range v.chunks {
			if c := &v.chunks[j]; c.have && c.from != "" {
				s.chargePeer(c.from, -len(c.payload))
				c.from = ""
			}
		}
		v.opener = ""
		e.settled = true
		if s.db != nil {
			if err := s.db.Put(dbKey(k), encodeDBEntry(v)); err != nil {
				log.Warn("Failed to store v0.6 sidecar", "epoch", epoch, "block", block, "err", err)
			}
		}
	}
	e.variants = kept
	if len(kept) == 0 {
		delete(s.entries, k)
	}
	return good >= 0, true
}

func (s *Store) chargePeer(p string, n int) {
	if v := s.peerBytes[p] + n; v > 0 {
		s.peerBytes[p] = v
	} else {
		delete(s.peerBytes, p)
	}
}

// release returns the budgets a variant charged.
func (s *Store) release(v *variant) {
	for j := range v.chunks {
		c := &v.chunks[j]
		if !c.have {
			continue
		}
		s.total = max(s.total-len(c.payload), 0)
		if c.from != "" {
			s.chargePeer(c.from, -len(c.payload))
		}
	}
}

func (s *Store) drop(k key, e *entry) {
	for i := range e.variants {
		s.release(&e.variants[i])
	}
	delete(s.entries, k)
	if e.settled && s.db != nil {
		_ = s.db.Delete(dbKey(k))
	}
}

// EvictOldestSettled drops the oldest settled sidecars other than keep until one more entry
// of need bytes fits, so a backlog cannot wedge import at the tip. It returns the number
// dropped.
// ponytail: linear scan over at most MaxEntries keys per eviction; an ordered index if
// profiles show it.
func (s *Store) EvictOldestSettled(keep common.Hash, need int) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for len(s.entries) >= s.maxEntries || s.total+need > s.maxBytes {
		var best key
		found := false
		for k, e := range s.entries {
			if e.settled && k.hash != keep && (!found || k.less(best)) {
				best, found = k, true
			}
		}
		if !found {
			break
		}
		s.drop(best, s.entries[best])
		n++
	}
	return n
}

// Prune drops the sidecars older than currentEpoch-retention or beyond currentEpoch+1, and
// returns how many.
func (s *Store) Prune(currentEpoch uint64) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	floor := uint64(0)
	if currentEpoch > s.retention {
		floor = currentEpoch - s.retention
	}
	n := 0
	for k, e := range s.entries {
		if k.epoch >= floor && k.epoch <= currentEpoch+1 {
			continue
		}
		s.drop(k, e)
		n++
	}
	return n
}

// Retention is the retention window in epochs.
func (s *Store) Retention() uint64 { return s.retention }

// Stats is a snapshot of the store.
type Stats struct {
	Entries   int // keys held
	Settled   int // keys whose sidecar matched its header
	Bytes     int // payload bytes charged to the store budget
	PeerBytes int // payload bytes charged to peers (chunks of unsettled sidecars)
}

// Stats returns a snapshot of the store.
func (s *Store) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Stats{Entries: len(s.entries), Bytes: s.total}
	for _, e := range s.entries {
		if e.settled {
			st.Settled++
		}
	}
	for _, n := range s.peerBytes {
		st.PeerBytes += n
	}
	return st
}
