// Copyright (c) 2026 XDC Network
// The anti-double-signing safety record of a post-quantum validator: written and synced
// before a vote, timeout or seal is signed, kept across restarts. File format and rules of
// xOneSH/xOneGo pkg/signer/record.go and pkg/node/producer/signer.go (reference
// crates/xone-node/src/services/safety_file.rs).

package engine_v2

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/crypto"
)

var (
	// ErrSafetyRecordCorrupt is a record file that exists and holds no valid frame. It is
	// never read as empty.
	ErrSafetyRecordCorrupt = errors.New("safety record corrupt")
	// ErrEquivocation is a signature the safety record forbids.
	ErrEquivocation = errors.New("the safety record forbids this signature")
)

const (
	recordSlot = 1024
	safetyLen  = 4*8 + 32
)

type safetyKind int

const (
	safetySeal safetyKind = iota
	safetyVote
	safetyTimeout
)

// safetyState is the record content: the highest voted round, the highest timeout round
// and the digest of its message, the highest sealed round and its block number.
type safetyState struct {
	vote, timeout, sealRound, sealNumber uint64
	timeoutDigest                        common.Hash
}

func (s *safetyState) encode() []byte {
	b := make([]byte, 0, safetyLen)
	for _, v := range []uint64{s.vote, s.timeout, s.sealRound, s.sealNumber} {
		b = binary.BigEndian.AppendUint64(b, v)
	}
	return append(b, s.timeoutDigest[:]...)
}

func (s *safetyState) decode(rec []byte) {
	for i, v := range []*uint64{&s.vote, &s.timeout, &s.sealRound, &s.sealNumber} {
		*v = binary.BigEndian.Uint64(rec[8*i:])
	}
	copy(s.timeoutDigest[:], rec[32:])
}

// decide is the anti-equivocation rule: a vote or seal of a round at or below a signed one
// is refused; a timeout of a round below the highest timed out round is refused, and any
// digest of that round signs (an own timeout repeated is no double sign).
func (s safetyState) decide(kind safetyKind, round, number uint64, d common.Hash) (safetyState, error) {
	switch kind {
	case safetySeal:
		if round <= s.sealRound && s.sealNumber != 0 {
			return s, fmt.Errorf("%w: seal of round %d, sealed round %d", ErrEquivocation, round, s.sealRound)
		}
		s.sealRound, s.sealNumber = round, number
	case safetyVote:
		if round <= s.vote {
			return s, fmt.Errorf("%w: vote of round %d, voted round %d", ErrEquivocation, round, s.vote)
		}
		s.vote = round
	case safetyTimeout:
		if round < s.timeout {
			return s, fmt.Errorf("%w: timeout of round %d, timed out round %d", ErrEquivocation, round, s.timeout)
		}
		s.timeout, s.timeoutDigest = round, d
	}
	return s, nil
}

// SafetyRecord is the record on one file: two slots of 1,024 bytes, each a frame
// `seq u64 | intent_len u16 | intent | record_len u16 | record | keccak256 of the preceding
// bytes` (little endian). A write goes to the slot that does not hold the newest frame and is
// synced before the signature is made, so a torn write damages only that slot. The file is
// held by an exclusive lock: a second process is refused.
type SafetyRecord struct {
	mu   sync.Mutex
	f    *os.File
	seq  uint64
	slot int
	s    safetyState
}

// OpenSafetyRecord opens (on a first start creates) the record at path, takes its lock and
// loads the newest frame.
func OpenSafetyRecord(path string) (*SafetyRecord, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*SafetyRecord, error) {
		f.Close()
		return nil, fmt.Errorf("safety record %s: %w", path, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fail(fmt.Errorf("held by another process: %w", err))
	}
	st, err := f.Stat()
	if err != nil {
		return fail(err)
	}
	if st.Size() == 0 {
		if err := f.Truncate(2 * recordSlot); err != nil {
			return fail(err)
		}
		if err := f.Sync(); err != nil {
			return fail(err)
		}
	}
	buf := make([]byte, 2*recordSlot)
	if _, err := f.ReadAt(buf, 0); err != nil {
		return fail(fmt.Errorf("%w: %v", ErrSafetyRecordCorrupt, err))
	}
	r := &SafetyRecord{f: f, slot: 1}
	best := -1
	for i := 0; i < 2; i++ {
		seq, rec, ok := parseFrame(buf[i*recordSlot : (i+1)*recordSlot])
		if ok && (best < 0 || seq > r.seq) {
			if len(rec) != safetyLen {
				return fail(fmt.Errorf("%w: record of %d bytes", ErrSafetyRecordCorrupt, len(rec)))
			}
			best, r.seq, r.slot = i, seq, i
			r.s.decode(rec)
		}
	}
	if best < 0 && bytes.Count(buf, []byte{0}) != len(buf) {
		return fail(ErrSafetyRecordCorrupt)
	}
	return r, nil
}

// Close releases the lock and the file.
func (r *SafetyRecord) Close() error { return r.f.Close() }

// Floor returns the highest voted round and the highest timeout round on record.
func (r *SafetyRecord) Floor() (vote, timeout uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.s.vote, r.s.timeout
}

// RaiseFloor persists a restore floor before any signing (a key moved from another
// validator): no vote, timeout or seal at round n or below signs afterwards. It never lowers
// what the record holds.
func (r *SafetyRecord) RaiseFloor(n uint64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	next := r.s
	next.vote = max(next.vote, n)
	if next.timeout <= n {
		next.timeout, next.timeoutDigest = n+1, common.Hash{}
	}
	if next.sealRound < n || next.sealNumber == 0 {
		next.sealRound, next.sealNumber = max(next.sealRound, n), max(next.sealNumber, 1)
	}
	if next == r.s {
		return nil
	}
	if err := r.persist(next.encode()); err != nil {
		return fmt.Errorf("safety record: %w", err)
	}
	r.s = next
	return nil
}

// Sealed returns the highest sealed round on record.
func (r *SafetyRecord) Sealed() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.s.sealRound
}

// Sign decides the signature of kind at round (and block number for a seal) and, when it is
// allowed and changes the record, writes and syncs the new record. Only then may the caller
// sign.
func (r *SafetyRecord) Sign(kind safetyKind, round, number uint64, d common.Hash) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	next, err := r.s.decide(kind, round, number, d)
	if err != nil || next == r.s {
		return err
	}
	if err := r.persist(next.encode()); err != nil {
		return fmt.Errorf("safety record: %w", err)
	}
	r.s = next
	return nil
}

func (r *SafetyRecord) persist(record []byte) error {
	seq, slot := r.seq+1, 1-r.slot
	f := make([]byte, 0, recordSlot)
	f = binary.LittleEndian.AppendUint64(f, seq)
	f = binary.LittleEndian.AppendUint16(f, 0) // no intent
	f = binary.LittleEndian.AppendUint16(f, uint16(len(record)))
	f = append(f, record...)
	f = append(f, crypto.Keccak256(f)...)
	f = f[:recordSlot]
	if _, err := r.f.WriteAt(f, int64(slot*recordSlot)); err != nil {
		return err
	}
	if err := r.f.Sync(); err != nil {
		return err
	}
	r.seq, r.slot = seq, slot
	return nil
}

func parseFrame(s []byte) (seq uint64, record []byte, ok bool) {
	seq = binary.LittleEndian.Uint64(s)
	at := 10 + int(binary.LittleEndian.Uint16(s[8:]))
	if at+2 > len(s) {
		return 0, nil, false
	}
	end := at + 2 + int(binary.LittleEndian.Uint16(s[at:]))
	if end+32 > len(s) || !bytes.Equal(crypto.Keccak256(s[:end]), s[end:end+32]) {
		return 0, nil, false
	}
	return seq, bytes.Clone(s[at+2 : end]), true
}
