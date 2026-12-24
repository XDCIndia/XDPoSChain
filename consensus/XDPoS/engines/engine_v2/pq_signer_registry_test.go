// Copyright (c) 2026 XDC Network
// Tests of the checks of the node's own PQ key against the registry (#2303).

package engine_v2

import (
	"context"
	"log/slog"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/accounts"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/rlp"
)

// ownKeyEngine is the 5051 engine with signer set to a fresh ECDSA key, a PQ signer
// when withPQ is set, and, in chain, the gap block 2,250 of registry epoch 3 with the
// given registered key for the signer in each role (none when registered is nil).
func ownKeyEngine(t *testing.T, withPQ bool, registered []byte) (x *XDPoS_v2, chain *pqChain, signer common.Address) {
	t.Helper()
	ecAddr, ecSign, pqPK, pqSign := makeHybridSigners(t)
	x = new5051Engine(t)
	x.signer, x.signFn = ecAddr, ecSign
	if withPQ {
		x.pqSigner = &pqSignerState{fn: pqSign, pk: pqPK}
	}
	if registered == nil {
		registered = pqPK
	}
	gapHeader := &types.Header{Number: big.NewInt(2250)}
	for _, role := range []uint64{pqRoleSeal, pqRoleVote, pqRoleTimeout} {
		entries := []pqSealKeyEntry{{Addr: ecAddr, Key: registered}}
		enc, _ := rlp.EncodeToBytes(entries)
		if err := x.db.Put(pqRoleKeysKey(role, gapHeader.Hash()), enc); err != nil {
			t.Fatal(err)
		}
	}
	return x, newPQChain(gapHeader), ecAddr
}

// A loaded key that is not the registered key must not sign: seal, vote and timeout.
func TestPQRegistryMismatchOwnKeyNotSigned(t *testing.T) {
	_, otherPK, _ := makeHybridSignersPK(t)
	x, chain, _ := ownKeyEngine(t, true, otherPK)

	for _, role := range []uint64{pqRoleSeal, pqRoleVote, pqRoleTimeout} {
		hybrid, err := x.pqSignMode(chain, role, 2250, 3, false)
		if err == nil || hybrid || !strings.Contains(err.Error(), "not the registered "+pqRoleNames[role]+" key") {
			t.Fatalf("%s: got hybrid=%v err=%v, want a mismatch error", pqRoleNames[role], hybrid, err)
		}
	}
	if sig, err := x.signTimeoutHybrid(chain, 5, 2250); err == nil {
		t.Fatalf("timeout signed with an unregistered key: %d B", len(sig))
	}
	bi := &types.BlockInfo{Hash: common.Hash{1}, Number: big.NewInt(2701), Round: 5}
	if sig, err := x.signVoteHybrid(chain, bi, 2250); err == nil {
		t.Fatalf("vote signed with an unregistered key: %d B", len(sig))
	}
}

// With no PQ signer, a signer with a registered key gets an error, not a 65 B
// signature that peers refuse. A signer with no registered key still signs classically.
func TestPQRegistryNoPQSignerNeverClassicalForRegistered(t *testing.T) {
	_, somePK, _ := makeHybridSignersPK(t)
	x, chain, _ := ownKeyEngine(t, false, somePK)

	sig, err := x.signTimeoutHybrid(chain, 5, 2250)
	if err == nil || !strings.Contains(err.Error(), "--pq.keyfile") {
		t.Fatalf("registered signer without PQ signer: sig %d B, err %v, want an error naming --pq.keyfile", len(sig), err)
	}
	bi := &types.BlockInfo{Hash: common.Hash{1}, Number: big.NewInt(2701), Round: 5}
	if sig, err := x.signVoteHybrid(chain, bi, 2250); err == nil || !strings.Contains(err.Error(), "--pq.keyfile") {
		t.Fatalf("vote: sig %d B, err %v", len(sig), err)
	}

	// Not registered: peers accept a classical signature, so it is sent.
	x.signer = common.Address{0xaa}
	x.signFn = func(_ accounts.Account, hash []byte) ([]byte, error) { return make([]byte, 65), nil }
	sig, err = x.signTimeoutHybrid(chain, 5, 2250)
	if err != nil || len(sig) != 65 {
		t.Fatalf("unregistered signer: sig %d B err %v, want 65 B and no error", len(sig), err)
	}
}

// With the registered key loaded, a hybrid signature is produced for each role.
func TestPQRegistryMatchingKeySigns(t *testing.T) {
	x, chain, _ := ownKeyEngine(t, true, nil)
	for _, role := range []uint64{pqRoleSeal, pqRoleVote, pqRoleTimeout} {
		if hybrid, err := x.pqSignMode(chain, role, 2250, 3, false); err != nil || !hybrid {
			t.Fatalf("%s: hybrid=%v err=%v", pqRoleNames[role], hybrid, err)
		}
	}
	sig, err := x.signTimeoutHybrid(chain, 5, 2250)
	if err != nil || len(sig) != hybridSealSize {
		t.Fatalf("timeout: %d B, err %v, want %d B", len(sig), err, hybridSealSize)
	}
}

// Keys of a signer in the registry with three different keys (one per role) are
// checked per role: the loaded key matches only the role it is registered for.
func TestPQRegistryPerRoleKeys(t *testing.T) {
	x, chain, ecAddr := ownKeyEngine(t, true, nil)
	_, otherPK, _ := makeHybridSignersPK(t)
	gap := chain.byNum[2250]
	enc, _ := rlp.EncodeToBytes([]pqSealKeyEntry{{Addr: ecAddr, Key: otherPK}})
	if err := x.db.Put(pqRoleKeysKey(pqRoleVote, gap.Hash()), enc); err != nil {
		t.Fatal(err)
	}
	if _, err := x.pqSignMode(chain, pqRoleSeal, 2250, 3, false); err != nil {
		t.Fatalf("seal key matches: %v", err)
	}
	if _, err := x.pqSignMode(chain, pqRoleVote, 2250, 3, false); err == nil {
		t.Fatal("vote key differs from the loaded key, want an error")
	}
	if _, err := x.pqSignMode(chain, pqRoleTimeout, 2250, 3, false); err != nil {
		t.Fatalf("timeout key matches: %v", err)
	}
}

// reportChain adds a chain head to pqChain.
type reportChain struct {
	*pqChain
	head *types.Header
}

func (c reportChain) CurrentHeader() *types.Header { return c.head }

// The report names the state of each role in the current epoch.
func TestPQRegistryMismatchReport(t *testing.T) {
	f := load5051Fixture(t)
	for _, tc := range []struct {
		name        string
		withMatch   bool
		wantState   string
		wantNoEntry bool
	}{
		{"match", true, PQKeyMatch, false},
		{"mismatch", false, PQKeyMismatch, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var registered []byte
			if !tc.withMatch {
				_, registered, _ = makeHybridSignersPK(t)
			}
			x, chain, signer := ownKeyEngine(t, true, registered)
			chain.byNum[2700] = f.headers[2700]
			chain.byHash[f.headers[2700].Hash()] = f.headers[2700]
			report, err := x.PQSignerRegistryReport(reportChain{chain, f.headers[2700]}, signer)
			if err != nil {
				t.Fatal(err)
			}
			if len(report) != 3 {
				t.Fatalf("report has %d roles, want 3: %v", len(report), report)
			}
			for _, r := range report {
				if r.State != tc.wantState || r.Epoch != 3 {
					t.Errorf("role %s: state %q epoch %d, want %q 3", r.Role, r.State, r.Epoch, tc.wantState)
				}
			}
		})
	}
}

// warnRecord keeps warnings logged through the default logger.
type warnRecord struct {
	mu   sync.Mutex
	msgs []string
}

func (h *warnRecord) Enabled(context.Context, slog.Level) bool { return true }
func (h *warnRecord) WithGroup(string) slog.Handler            { return h }
func (h *warnRecord) WithAttrs([]slog.Attr) slog.Handler       { return h }
func (h *warnRecord) Handle(_ context.Context, r slog.Record) error {
	if r.Level == slog.LevelWarn {
		h.mu.Lock()
		h.msgs = append(h.msgs, r.Message)
		h.mu.Unlock()
	}
	return nil
}

// A node with a signer that is not in the masternode list says so at warn level, at most
// once a minute per reason.
func TestPQSendWarningRateLimited(t *testing.T) {
	rec := new(warnRecord)
	prev := log.Root()
	log.SetDefault(log.NewLogger(rec))
	t.Cleanup(func() { log.SetDefault(prev) })

	x := new5051Engine(t)
	signer := common.Address{1}
	now := time.Unix(1_000_000, 0)
	if !x.warnNotSending("vote", signer, "signer is not in the masternode list of this epoch", now) {
		t.Fatal("first warning not logged")
	}
	for i := 1; i < 60; i++ {
		if x.warnNotSending("timeout", signer, "signer is not in the masternode list of this epoch", now.Add(time.Duration(i)*time.Second)) {
			t.Fatalf("warning repeated after %d s", i)
		}
	}
	if !x.warnNotSending("vote", signer, "signer is not in the masternode list of this epoch", now.Add(61*time.Second)) {
		t.Fatal("no warning after a minute")
	}
	// Another reason is its own line.
	if !x.warnNotSending("vote", signer, "masternode has no PQ signer loaded", now.Add(62*time.Second)) {
		t.Fatal("second reason not logged")
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.msgs) != 3 {
		t.Fatalf("got %d warn lines, want 3: %v", len(rec.msgs), rec.msgs)
	}
}

// makeHybridSignersPK returns an unrelated ML-DSA-65 public key.
func makeHybridSignersPK(t *testing.T) (common.Address, []byte, PqSignerFn) {
	t.Helper()
	addr, _, pk, fn := makeHybridSigners(t)
	return addr, pk, fn
}

// The proposer seal is checked the same way: the live header 2,700 opens a hybrid epoch.
func TestPQRegistrySealOwnKey(t *testing.T) {
	f := load5051Fixture(t)
	h := types.CopyHeader(f.headers[2700])
	h.Validator = nil

	_, otherPK, _ := makeHybridSignersPK(t)
	x, chain, _ := ownKeyEngine(t, true, otherPK)
	if sig, err := x.signHybridSeal(chain, h); err == nil || !strings.Contains(err.Error(), "not the registered seal key") {
		t.Fatalf("seal with an unregistered key: %d B, err %v", len(sig), err)
	}
	x, chain, _ = ownKeyEngine(t, false, otherPK)
	if sig, err := x.signHybridSeal(chain, h); err == nil || !strings.Contains(err.Error(), "--pq.keyfile") {
		t.Fatalf("seal without a PQ signer: %d B, err %v", len(sig), err)
	}
	x, chain, _ = ownKeyEngine(t, true, nil)
	sig, err := x.signHybridSeal(chain, h)
	if err != nil || len(sig) != hybridSealSize {
		t.Fatalf("seal with the registered key: %d B, err %v", len(sig), err)
	}
}

// In post-quantum Stage 4 a signer with no registered key refuses to sign a vote or a
// timeout: a classical 65 B signature is never counted there.
func TestPQStage4UnregisteredRefusesToSign(t *testing.T) {
	x, chain, _ := ownKeyEngine(t, true, nil)
	x.chainConfig.PQV05Stage4Block = big.NewInt(0)
	x.signer = common.Address{0xaa}
	x.signFn = func(_ accounts.Account, hash []byte) ([]byte, error) { return make([]byte, 65), nil }
	if sig, err := x.signTimeoutHybrid(chain, 5, 2250); err == nil {
		t.Fatalf("Stage 4 timeout signed by an unregistered signer: %d B", len(sig))
	}
	bi := &types.BlockInfo{Hash: common.Hash{1}, Number: big.NewInt(2701), Round: 5}
	if sig, err := x.signVoteHybrid(chain, bi, 2250); err == nil {
		t.Fatalf("Stage 4 vote signed by an unregistered signer: %d B", len(sig))
	}
	// the registered signer still signs in Stage 4
	x2, chain2, _ := ownKeyEngine(t, true, nil)
	x2.chainConfig.PQV05Stage4Block = big.NewInt(0)
	if sig, err := x2.signTimeoutHybrid(chain2, 5, 2250); err != nil || len(sig) != hybridSealSize {
		t.Fatalf("Stage 4 registered timeout: %d B, %v", len(sig), err)
	}
}
