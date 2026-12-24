// Copyright (c) 2026 XDC Network

package engine_v2

import (
	"bytes"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
)

// The safety record refuses a second vote of a round, survives a reopen (restart) and
// raises the engine's voted-round floor; a timeout of the same round signs again, a lower
// one does not; a second process cannot hold the record; a damaged record is refused.
func TestSafetyRecordNoDoubleSignAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "safety.rec")
	x, chain, _ := ownKeyEngine(t, true, nil)
	r, err := OpenSafetyRecord(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSafetyRecord(path); err == nil {
		t.Fatal("a second holder of the record was not refused")
	}
	x.SetSafetyRecord(r)
	bi := &types.BlockInfo{Hash: common.Hash{1}, Number: big.NewInt(2701), Round: 7}
	if _, err := x.signVoteHybrid(chain, bi, 2250); err != nil {
		t.Fatal(err)
	}
	other := &types.BlockInfo{Hash: common.Hash{2}, Number: big.NewInt(2701), Round: 7}
	if _, err := x.signVoteHybrid(chain, other, 2250); !errors.Is(err, ErrEquivocation) {
		t.Fatalf("second vote of round 7: %v", err)
	}
	if _, err := x.signTimeoutHybrid(chain, 9, 2250); err != nil {
		t.Fatal(err)
	}
	if _, err := x.signTimeoutHybrid(chain, 9, 2250); err != nil {
		t.Fatalf("own timeout of the same round again: %v", err)
	}
	r.Close()

	// restart: a new engine with the reopened record
	x2, chain2, _ := ownKeyEngine(t, true, nil)
	x2.signer, x2.signFn, x2.pqSigner = x.signer, x.signFn, x.pqSigner
	r2, err := OpenSafetyRecord(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r2.Close()
	x2.SetSafetyRecord(r2)
	if x2.highestVotedRound != 7 {
		t.Fatalf("voted-round floor %d after restart, want 7", x2.highestVotedRound)
	}
	if _, err := x2.signVoteHybrid(chain2, other, 2250); !errors.Is(err, ErrEquivocation) {
		t.Fatalf("vote of round 7 after restart: %v", err)
	}
	if _, err := x2.signTimeoutHybrid(chain2, 8, 2250); !errors.Is(err, ErrEquivocation) {
		t.Fatalf("timeout of round 8 below the timed out round 9: %v", err)
	}
	next := &types.BlockInfo{Hash: common.Hash{3}, Number: big.NewInt(2702), Round: 8}
	if _, err := x2.signVoteHybrid(chain2, next, 2250); err != nil {
		t.Fatalf("vote of round 8: %v", err)
	}

	bad := filepath.Join(t.TempDir(), "bad.rec")
	if err := os.WriteFile(bad, bytes.Repeat([]byte{1}, 2*recordSlot), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSafetyRecord(bad); err == nil {
		t.Fatal("a damaged record was opened")
	}
}

// A seal is recorded by round: a second seal of a sealed round is refused.
func TestSafetyRecordSeal(t *testing.T) {
	r, err := OpenSafetyRecord(filepath.Join(t.TempDir(), "s.rec"))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if err := r.Sign(safetySeal, 10, 100, common.Hash{}); err != nil {
		t.Fatal(err)
	}
	if err := r.Sign(safetySeal, 10, 100, common.Hash{1}); !errors.Is(err, ErrEquivocation) {
		t.Fatalf("second seal of round 10: %v", err)
	}
	if err := r.Sign(safetySeal, 11, 101, common.Hash{}); err != nil {
		t.Fatal(err)
	}
}

// A seeded floor (--safety.min-round N): a fresh record refuses round N and below for votes,
// timeouts and seals and signs N+1; a restart keeps the floor; a lower seed does not lower it.
func TestSafetyRecordMinRoundFloor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "floor.rec")
	r, err := OpenSafetyRecord(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.RaiseFloor(100); err != nil {
		t.Fatal(err)
	}
	for _, k := range []safetyKind{safetyVote, safetyTimeout, safetySeal} {
		for _, round := range []uint64{99, 100} {
			if err := r.Sign(k, round, 1, common.Hash{}); !errors.Is(err, ErrEquivocation) {
				t.Fatalf("kind %d round %d under the floor 100: %v", k, round, err)
			}
		}
	}
	r.Close()
	r, err = OpenSafetyRecord(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if err := r.RaiseFloor(50); err != nil {
		t.Fatal(err)
	}
	if vote, timeout := r.Floor(); vote != 100 || timeout != 101 {
		t.Fatalf("floor after restart and a lower seed: vote %d timeout %d", vote, timeout)
	}
	for _, k := range []safetyKind{safetyVote, safetyTimeout, safetySeal} {
		if err := r.Sign(k, 100, 1, common.Hash{}); !errors.Is(err, ErrEquivocation) {
			t.Fatalf("kind %d round 100 after restart: %v", k, err)
		}
		if err := r.Sign(k, 101, 1, common.Hash{}); err != nil {
			t.Fatalf("kind %d round 101: %v", k, err)
		}
	}
}
