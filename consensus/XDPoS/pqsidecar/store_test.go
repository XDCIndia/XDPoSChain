package pqsidecar

import (
	"bytes"
	"errors"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/ethdb/memorydb"
)

func blockHash(n byte) common.Hash { return repeat(n) }

func TestStoreReassemblesAndRefusesDuplicatesAndConflicts(t *testing.T) {
	s := NewStore(StoreOptions{})
	a, b := fill(1, 100), fill(2, 50)
	if done, err := s.Insert("p1", 5, blockHash(1), 6, 1, 2, b); err != nil || done {
		t.Fatalf("chunk 1: %v %v", done, err)
	}
	if _, _, ok := s.Get(5, blockHash(1)); ok {
		t.Fatal("incomplete sidecar served")
	}
	if done, err := s.Insert("p1", 5, blockHash(1), 6, 0, 2, a); err != nil || !done {
		t.Fatalf("chunk 0: %v %v", done, err)
	}
	got, scheme, ok := s.Get(5, blockHash(1))
	if !ok || scheme != 6 || !bytes.Equal(got, append(bytes.Clone(a), b...)) {
		t.Fatal("joined payload differs")
	}
	if _, err := s.Insert("p2", 5, blockHash(1), 6, 0, 2, a); !errors.Is(err, ErrDuplicateChunk) {
		t.Fatalf("duplicate: %v", err)
	}
	// p1 opened the first variant, so it cannot open a second one
	if _, err := s.Insert("p1", 5, blockHash(1), 6, 0, 2, fill(9, 100)); !errors.Is(err, ErrConflict) {
		t.Fatalf("second variant of the same peer: %v", err)
	}
	// chunk rules
	for _, c := range []struct {
		scheme, index, count uint16
		n                    int
	}{{0, 0, 1, 1}, {6, 1, 1, 1}, {6, 0, 0, 1}, {6, 0, 9, 1}, {6, 0, 1, 0}, {6, 0, 1, MaxChunkBytes + 1}} {
		if _, err := s.Insert("p3", 6, blockHash(2), c.scheme, c.index, c.count, make([]byte, c.n)); err == nil {
			t.Fatalf("chunk %+v accepted", c)
		}
	}
}

// The first writer does not lock a key: other peers open variants (up to MaxVariants), and
// Settle keeps the variant that matches the header and frees the others.
func TestStoreFirstWriterDoesNotLockAKey(t *testing.T) {
	s := NewStore(StoreOptions{})
	good := fill(7, 64)
	for i, p := range []string{"forger1", "forger2", "forger3"} {
		if _, err := s.Insert(p, 3, blockHash(3), 6, 0, 1, fill(uint64(i), 64)); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, ok := s.Get(3, blockHash(3)); ok {
		t.Fatal("a disputed key is served")
	}
	if _, err := s.Insert("honest", 3, blockHash(3), 6, 0, 1, good); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Insert("late", 3, blockHash(3), 6, 0, 1, fill(99, 64)); !errors.Is(err, ErrConflict) {
		t.Fatalf("fifth variant: %v", err)
	}
	matched, judged := s.Settle(3, blockHash(3), func(_ uint16, p []byte) bool { return bytes.Equal(p, good) })
	if !matched || !judged {
		t.Fatalf("settle: %v %v", matched, judged)
	}
	got, ok := s.Settled(3, blockHash(3))
	if !ok || !bytes.Equal(got, good) {
		t.Fatal("settled payload differs")
	}
	if st := s.Stats(); st.PeerBytes != 0 || st.Bytes != 64 || st.Settled != 1 {
		t.Fatalf("budgets after settle: %+v", st)
	}
	// nothing matches: every complete variant is dropped
	if _, err := s.Insert("x", 4, blockHash(4), 6, 0, 1, fill(1, 10)); err != nil {
		t.Fatal(err)
	}
	if matched, judged := s.Settle(4, blockHash(4), func(uint16, []byte) bool { return false }); matched || !judged {
		t.Fatal("unmatched settle")
	}
	if st := s.Stats(); st.Entries != 1 || st.PeerBytes != 0 {
		t.Fatalf("after unmatched settle: %+v", st)
	}
}

func TestStoreBudgets(t *testing.T) {
	s := NewStore(StoreOptions{MaxEntries: 2, MaxBytes: 300, MaxPeerBytes: 150})
	if _, err := s.Insert("p", 1, blockHash(1), 6, 0, 1, make([]byte, 100)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Insert("p", 1, blockHash(2), 6, 0, 1, make([]byte, 100)); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("per-peer budget: %v", err)
	}
	if _, err := s.Insert("q", 1, blockHash(2), 6, 0, 1, make([]byte, 100)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Insert("r", 1, blockHash(3), 6, 0, 1, make([]byte, 10)); !errors.Is(err, ErrStoreFull) {
		t.Fatalf("entry cap: %v", err)
	}
	if _, err := s.Insert("r", 1, blockHash(2), 6, 0, 2, make([]byte, 101)); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("store budget: %v", err)
	}
	// settled entries make room for the tip; unsettled ones are never evicted
	s.Settle(1, blockHash(1), func(uint16, []byte) bool { return true })
	if n := s.EvictOldestSettled(blockHash(9), 10); n != 1 {
		t.Fatalf("evicted %d", n)
	}
	if st := s.Stats(); st.Entries != 1 || st.Bytes != 100 || st.PeerBytes != 100 {
		t.Fatalf("after eviction: %+v", st)
	}
	if n := s.EvictOldestSettled(blockHash(9), 1000); n != 0 {
		t.Fatalf("unsettled entry evicted: %d", n)
	}
	// the package caps hold over larger options
	if d := NewStore(StoreOptions{MaxEntries: 1 << 30, MaxBytes: 1 << 40, MaxPeerBytes: 1 << 40}); d.maxEntries != MaxEntries || d.maxBytes != MaxStoreBytes || d.maxPB != MaxPeerBytes {
		t.Fatal("options above the package caps")
	}
}

// The ten-epoch window: Prune(c) keeps epochs c-10 to c+1, and is idempotent.
func TestStoreRetentionBoundary(t *testing.T) {
	db := memorydb.New()
	s := NewStore(StoreOptions{DB: db})
	for e := uint64(0); e <= 25; e++ {
		if _, err := s.Insert("", e, blockHash(byte(e)), 6, 0, 1, fill(e, 8)); err != nil {
			t.Fatal(err)
		}
		s.Settle(e, blockHash(byte(e)), func(uint16, []byte) bool { return true })
	}
	if n := s.Prune(20); n != 26-12 {
		t.Fatalf("pruned %d", n)
	}
	for e := uint64(0); e <= 25; e++ {
		_, ok := s.Settled(e, blockHash(byte(e)))
		if want := e >= 10 && e <= 21; ok != want {
			t.Fatalf("epoch %d kept %v, want %v", e, ok, want)
		}
	}
	if n := s.Prune(20); n != 0 {
		t.Fatalf("second prune dropped %d", n)
	}
	// the database follows the store
	if got := NewStore(StoreOptions{DB: db}).Stats(); got.Entries != 12 || got.Settled != 12 {
		t.Fatalf("reloaded %+v", got)
	}
}

// Settled sidecars survive a restart; unsettled chunks do not.
func TestStorePersistsSettledSidecars(t *testing.T) {
	db := memorydb.New()
	s := NewStore(StoreOptions{DB: db})
	big := fill(3, MaxChunkBytes+5)
	if _, err := s.Insert("p", 9, blockHash(1), 6, 0, 2, big[:MaxChunkBytes]); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Insert("p", 9, blockHash(1), 6, 1, 2, big[MaxChunkBytes:]); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Insert("p", 9, blockHash(2), 6, 0, 1, fill(4, 10)); err != nil {
		t.Fatal(err)
	}
	s.Settle(9, blockHash(1), func(_ uint16, p []byte) bool { return bytes.Equal(p, big) })

	r := NewStore(StoreOptions{DB: db})
	got, ok := r.Settled(9, blockHash(1))
	if !ok || !bytes.Equal(got, big) {
		t.Fatal("settled sidecar lost across restart")
	}
	scheme, chunks, ok := r.Chunks(9, blockHash(1))
	if !ok || scheme != 6 || len(chunks) != 2 || len(chunks[0]) != MaxChunkBytes {
		t.Fatal("chunks lost across restart")
	}
	if _, _, ok := r.Get(9, blockHash(2)); ok {
		t.Fatal("unsettled sidecar reloaded")
	}
	if st := r.Stats(); st.Bytes != len(big) || st.PeerBytes != 0 {
		t.Fatalf("reloaded budgets %+v", st)
	}
	// a damaged record is dropped, not loaded
	if err := db.Put(dbKey(key{10, blockHash(5)}), []byte{0, 6, 1, 0, 0, 0, 9, 1}); err != nil {
		t.Fatal(err)
	}
	if st := NewStore(StoreOptions{DB: db}).Stats(); st.Entries != 1 {
		t.Fatalf("damaged record loaded: %+v", st)
	}
	if ok, _ := db.Has(dbKey(key{10, blockHash(5)})); ok {
		t.Fatal("damaged record kept")
	}
}

// TestPrunedHistoricalBoundary checks the ten-epoch window at N-1, N and N+1 for the epoch
// lengths of chain 5150 (90) and QNet 5051 (900).
func TestPrunedHistoricalBoundary(t *testing.T) {
	for _, epoch := range []uint64{90, 900} {
		head := 30*epoch + 7 // head in epoch 30: epochs 20 and later are inside the window
		first := 20 * epoch  // first block of the window
		for _, c := range []struct {
			number, highest uint64
			want            bool
		}{
			{first - 1, head, true},
			{first, head, false},
			{first + 1, head, false},
			{head, head, false},
			{head + 1, head, false},
			{0, head, true},
			{first - 1, 0, false},               // no known peer head
			{epoch - 1, 10*epoch + 5, false},    // head in epoch 10: nothing pruned yet
			{epoch - 1, 11*epoch + 5, true},     // head in epoch 11: epoch 0 is out
			{epoch, 11*epoch + 5, false},        // epoch 1 is the window's first
			{11*epoch - 1, 11 * epoch, false},   // the block before the head
			{11*epoch + 1, 12*epoch - 1, false}, // inside the head epoch
		} {
			if got := PrunedHistorical(c.number, c.highest, epoch, DefaultRetentionEpochs); got != c.want {
				t.Errorf("epoch %d: PrunedHistorical(%d, %d) = %v, want %v", epoch, c.number, c.highest, got, c.want)
			}
		}
	}
	if PrunedHistorical(1, 1<<40, 0, 10) {
		t.Error("zero epoch length prunes")
	}
}
