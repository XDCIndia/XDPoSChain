package miner

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/eth/downloader"
	"github.com/XinFinOrg/XDPoSChain/event"
)

// The miner stops for the first sync only: a sync the downloader starts later, for a block or
// two behind a peer, does not stop it (live 5150: "Mining aborted due to sync" on every head).
func TestMinerSyncAbortOnlyOnFirstSync(t *testing.T) {
	mux := new(event.TypeMux)
	m := &Miner{mux: mux, worker: &worker{}, canStart: 1}
	go m.update()
	time.Sleep(50 * time.Millisecond)
	mux.Post(downloader.StartEvent{})
	mux.Post(downloader.DoneEvent{})
	time.Sleep(50 * time.Millisecond)
	atomic.StoreInt32(&m.mining, 1) // mining after the first sync
	mux.Post(downloader.StartEvent{})
	time.Sleep(50 * time.Millisecond)
	if !m.Mining() {
		t.Fatal("a later sync stopped the miner")
	}
	if atomic.LoadInt32(&m.canStart) != 1 {
		t.Fatal("a later sync blocked the miner from starting")
	}
}
