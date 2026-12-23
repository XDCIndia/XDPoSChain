package core

import (
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/params"
)

func newPQV05State(t *testing.T) *state.StateDB {
	t.Helper()
	st, err := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// The embedded runtimes are the reference bytes (xOneGo pqstages TestRegistryUpgrade).
func TestPQRegistryRuntimes(t *testing.T) {
	for _, c := range []struct {
		v2      bool
		genesis common.Hash
		size    int
		keccak  string
	}{
		{false, common.Hash{}, 18938, ""},
		{true, pqHistoricalQNet5051Genesis, 19102, "0xeca256fd298e5f67bf718b914477cc3bb6e9a6acb440ed768e69a9bce928e263"},
		{true, common.HexToHash("0xbddb7438e232de08906bc99f7cc3812dbe24b7ac7f718c9b4132d46a759ed127"), 22267, "0xbe312cedfc41afc81ac6a5f9ec5103663f338fb2f95f24d1a327021ba3c3ef7e"},
		{true, common.HexToHash("0x49c4c4928a2cda5bb846c4e12b36f916812b5d81bc6247a75f8a7f5baebcb294"), 22267, "0xbe312cedfc41afc81ac6a5f9ec5103663f338fb2f95f24d1a327021ba3c3ef7e"},
	} {
		code := pqRegistryCode(c.v2, c.genesis)
		if len(code) != c.size || (c.keccak != "" && crypto.Keccak256Hash(code).Hex() != c.keccak) {
			t.Errorf("v2=%v genesis %x: %d bytes, hash %x", c.v2, c.genesis, len(code), crypto.Keccak256Hash(code))
		}
	}
}

// At pqRegistryV2UpgradeBlock (N) and only there the v0.6 runtime replaces the
// registry code, keeping storage, balance and nonce, on both networks.
func TestPQRegistryUpgradeBoundaries(t *testing.T) {
	for _, n := range pqV06Nets {
		t.Run(n.id, func(t *testing.T) {
			cfg := setupPQV06(t, n.id)
			for _, b := range []uint64{n.pq - 1, n.pq, n.pq + 1} {
				st := newPQV05State(t)
				old := []byte{0x60, 0x00}
				st.SetCode(PQV05RegistryAddress, old)
				st.SetNonce(PQV05RegistryAddress, 1, 0)
				st.AddBalance(PQV05RegistryAddress, big.NewInt(42), 0)
				st.SetState(PQV05RegistryAddress, common.BigToHash(big.NewInt(77)), common.HexToHash("0x1234"))
				ctx := vm.BlockContext{BlockNumber: new(big.Int).SetUint64(b), GetHash: func(uint64) common.Hash { return n.hash }}
				ApplyPQRegistryUpgrade(vm.NewEVM(ctx, st, nil, cfg, vm.Config{}))
				code := st.GetCode(PQV05RegistryAddress)
				if b == n.pq {
					if len(code) != 22267 {
						t.Fatalf("block %d: %d bytes", b, len(code))
					}
				} else if string(code) != string(old) {
					t.Fatalf("block %d: code changed", b)
				}
				if st.GetNonce(PQV05RegistryAddress) != 1 || st.GetBalance(PQV05RegistryAddress).Uint64() != 42 ||
					st.GetState(PQV05RegistryAddress, common.BigToHash(big.NewInt(77))) != common.HexToHash("0x1234") {
					t.Fatalf("block %d: account changed", b)
				}
			}
		})
	}
	// v1 at pqRegistryUpgradeBlock when the rows differ; the legacy v2 only on the pre-reset 5051.
	cfg := setupPQV06(t, "5150")
	cfg.PQRegistryUpgradeBlock = big.NewInt(500)
	for _, c := range []struct {
		number  int64
		genesis common.Hash
		size    int
	}{{500, common.Hash{}, 18938}, {540, pqHistoricalQNet5051Genesis, 19102}} {
		st := newPQV05State(t)
		ctx := vm.BlockContext{BlockNumber: big.NewInt(c.number), GetHash: func(uint64) common.Hash { return c.genesis }}
		ApplyPQRegistryUpgrade(vm.NewEVM(ctx, st, nil, cfg, vm.Config{}))
		if got := len(st.GetCode(PQV05RegistryAddress)); got != c.size {
			t.Errorf("block %d: %d bytes, want %d", c.number, got, c.size)
		}
	}
}

// PQV05GapCommit reproduces slots 7 and 8 of the live QNet 5051 gap blocks
// (xOneGo pqstages testdata/live5051.json) on the storage the chain had there.
func TestPQV05GapCommitLive5051(t *testing.T) {
	raw, err := os.ReadFile("testdata/pqv06/live5051-gapcommit.json")
	if err != nil {
		t.Fatal(err)
	}
	var l struct {
		Gaps []struct {
			Number uint64 `json:"number"`
			Reads  []struct {
				Address common.Address `json:"address"`
				Slot    common.Hash    `json:"slot"`
				Value   common.Hash    `json:"value"`
			} `json:"reads"`
			LiveRoot   common.Hash `json:"liveRoot"`
			LiveLatest uint64      `json:"liveLatest"`
		} `json:"gapBlocks"`
	}
	if err := json.Unmarshal(raw, &l); err != nil {
		t.Fatal(err)
	}
	if len(l.Gaps) == 0 {
		t.Fatal("no gap blocks")
	}
	cfg := setupPQV06(t, "5051")
	for _, g := range l.Gaps {
		st := newPQV05State(t)
		for _, r := range g.Reads {
			st.SetNonce(r.Address, 1, 0)
			st.SetState(r.Address, r.Slot, r.Value)
		}
		number := new(big.Int).SetUint64(g.Number)
		if n := PQV05GapCommit(cfg, number, st); n != 2 {
			t.Fatalf("block %d: %d writes", g.Number, n)
		}
		e := g.Number/900 + 1
		root := st.GetState(PQV05RegistryAddress, pqWord(pqU64Word(e), pqV05SlotKeysRoot))
		latest := st.GetState(PQV05RegistryAddress, pqU64Word(pqV05SlotLatestCommitted))
		if root != g.LiveRoot || latest != pqU64Word(g.LiveLatest) {
			t.Fatalf("block %d: root %x latest %x, live %x %d", g.Number, root, latest, g.LiveRoot, g.LiveLatest)
		}
		// A re-run of the same block is a no-op; N-1 and N+1 are no gap blocks.
		if PQV05GapCommit(cfg, number, st) != 0 {
			t.Fatalf("block %d committed twice", g.Number)
		}
		for _, b := range []uint64{g.Number - 1, g.Number + 1} {
			if PQV05GapCommit(cfg, new(big.Int).SetUint64(b), st) != 0 {
				t.Fatalf("block %d committed", b)
			}
		}
	}
}

// Before Stage 1 (N-1) nothing is committed; at Stage 1 an empty candidate set
// commits the padding root at the registry's gap block.
func TestPQV05GapCommitStage1Boundary(t *testing.T) {
	cfg := params.TestChainConfig.Clone()
	cfg.PQV05Stage1Block = big.NewInt(450)
	for _, c := range []struct {
		stage1 int64
		writes int
	}{{451, 0}, {450, 2}, {449, 2}} {
		cfg.PQV05Stage1Block = big.NewInt(c.stage1)
		st := newPQV05State(t)
		if got := PQV05GapCommit(cfg, big.NewInt(450), st); got != c.writes {
			t.Errorf("stage1 %d: %d writes, want %d", c.stage1, got, c.writes)
		}
	}
	if pqKeysRoot(nil) == (common.Hash{}) || pqKeysRoot([]pqKeyLeaf{{schemeID: 0}}) != (common.Hash{}) {
		t.Fatal("keys root refusals")
	}
}

// The ECDSA freeze refuses types 0x00-0x04 from pqEcdsaFreezeBlock (N-1 / N /
// N+1), but lets the sign transaction of an 0x88 candidate through.
func TestPQECDSAFreezeBoundaries(t *testing.T) {
	key, _ := crypto.GenerateKey()
	from := crypto.PubkeyToAddress(key.PublicKey)
	for _, n := range pqV06Nets {
		t.Run(n.id, func(t *testing.T) {
			cfg := setupPQV06(t, n.id)
			st := newPQV05State(t)
			plain := types.NewTx(&types.LegacyTx{To: &common.Address{1}, Gas: 21000})
			sign := types.NewTx(&types.LegacyTx{To: &common.BlockSignersBinary, Gas: 21000})
			for _, b := range []uint64{n.fz - 1, n.fz, n.fz + 1} {
				err := PQRefusesClassical(cfg, new(big.Int).SetUint64(b), st, plain, from)
				if frozen := b >= n.fz; frozen != errors.Is(err, ErrTxTypeNotSupported) {
					t.Fatalf("block %d: %v", b, err)
				}
			}
			// The pool freezes from Stage 3 alone.
			for _, b := range []uint64{n.restricted - 1, n.restricted, n.restricted + 1} {
				err := PQPoolECDSAFrozen(cfg, new(big.Int).SetUint64(b), st, plain, from)
				if frozen := b >= n.restricted; frozen != (err != nil) {
					t.Fatalf("pool at %d: %v", b, err)
				}
				if PQECDSAFrozen(cfg, new(big.Int).SetUint64(b), st, plain, from) != nil {
					t.Fatalf("block rule frozen at Stage 3 block %d", b)
				}
			}
			at := new(big.Int).SetUint64(n.fz)
			if PQECDSAFrozen(cfg, at, st, sign, from) == nil {
				t.Fatal("sign tx of a non-candidate passed")
			}
			st.SetState(common.MasternodeVotingSMCBinary, pqCandidateOwnerSlot(from), common.BytesToHash([]byte{0xee}))
			if err := PQECDSAFrozen(cfg, at, st, sign, from); err != nil {
				t.Fatalf("candidate sign tx: %v", err)
			}
			if PQECDSAFrozen(cfg, at, st, plain, from) == nil {
				t.Fatal("candidate plain tx passed")
			}
		})
	}
}
