package eth

import (
	"crypto/rand"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/accounts/pqkeystore"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/engines/engine_v2"
	"github.com/XinFinOrg/XDPoSChain/crypto/pqsig"
	"github.com/XinFinOrg/XDPoSChain/eth/ethconfig"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// A node that is started to mine on a chain with pqConsensusBlock and has no
// --pq.keyfile must not start: the error names the flag.
func TestMinePQChainNeedsKeyfile(t *testing.T) {
	pqChain := &params.ChainConfig{PQConsensusBlock: big.NewInt(2700)}

	err := requirePQKeyFile(pqChain, "")
	if err == nil {
		t.Fatal("no error for a PQ chain without --pq.keyfile")
	}
	if !errors.Is(err, ErrPQSigner) || !strings.Contains(err.Error(), "--pq.keyfile") {
		t.Fatalf("error %q must wrap ErrPQSigner and name --pq.keyfile", err)
	}
	if err := requirePQKeyFile(pqChain, "keyfile.json"); err != nil {
		t.Fatalf("a key file is set: %v", err)
	}
	// Chains without pqConsensusBlock do not need a key file.
	if err := requirePQKeyFile(&params.ChainConfig{}, ""); err != nil {
		t.Fatalf("classical chain: %v", err)
	}
	if err := requirePQKeyFile(nil, ""); err != nil {
		t.Fatalf("no chain config: %v", err)
	}
}

type fakePQReporter struct {
	report []engine_v2.PQRoleKeyStatus
	err    error
}

func (f fakePQReporter) PQSignerRegistryReport(consensus.ChainReader, common.Address) ([]engine_v2.PQRoleKeyStatus, error) {
	return f.report, f.err
}

// A loaded key that differs from the registered key of any role stops the node from
// mining and names the roles. A role with no registered key, and an unreadable
// registry, do not.
func TestPQRegistryMismatchRefusesToMine(t *testing.T) {
	role := func(name, state string) engine_v2.PQRoleKeyStatus {
		return engine_v2.PQRoleKeyStatus{Role: name, Epoch: 3, State: state}
	}
	signer := common.Address{1}

	mismatch := fakePQReporter{report: []engine_v2.PQRoleKeyStatus{
		role("seal", engine_v2.PQKeyMatch), role("vote", engine_v2.PQKeyMismatch), role("timeout", engine_v2.PQKeyMismatch),
	}}
	err := checkPQRegistry(mismatch, nil, signer)
	if err == nil || !errors.Is(err, ErrPQSigner) || !strings.Contains(err.Error(), "vote, timeout") || strings.Contains(err.Error(), "seal") {
		t.Fatalf("mismatch of vote and timeout: %v", err)
	}

	for name, ok := range map[string]fakePQReporter{
		"all match":    {report: []engine_v2.PQRoleKeyStatus{role("seal", engine_v2.PQKeyMatch), role("vote", engine_v2.PQKeyMatch), role("timeout", engine_v2.PQKeyMatch)}},
		"unregistered": {report: []engine_v2.PQRoleKeyStatus{role("seal", engine_v2.PQKeyUnregistered)}},
		"classical":    {},
		"unreadable":   {err: errors.New("no state")},
	} {
		if err := checkPQRegistry(ok, nil, signer); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// writePQKeyFile writes a light xone-pq-1 keystore with a fresh ML-DSA-65 key.
func writePQKeyFile(t *testing.T, password string) string {
	t.Helper()
	var seed [pqsig.MLDSA65SeedSize]byte
	if _, err := rand.Read(seed[:]); err != nil {
		t.Fatal(err)
	}
	pk := pqsig.MLDSA65KeyFromSeed(seed)
	enc, err := pqkeystore.Encrypt(0x0002, seed[:], pk, password, true)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "pq.json")
	if err := os.WriteFile(path, enc, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// setPQSigner fails, and leaves no PQ signer behind, for a missing password (an empty
// password is never tried), a missing file and a wrong password; a good file loads.
func TestSetPQSignerFailsClosed(t *testing.T) {
	e := &Ethereum{}
	signer := common.HexToAddress("0x01")
	file := writePQKeyFile(t, "right")

	for name, c := range map[string]struct{ file, password, want string }{
		"empty password": {file, "", "--pq.password is required"},
		"missing file":   {filepath.Join(t.TempDir(), "none.json"), "right", "pq keyfile"},
		"wrong password": {file, "wrong", "decrypt"},
	} {
		v2 := &engine_v2.XDPoS_v2{}
		err := e.setPQSigner(v2, signer, c.file, c.password)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want an error containing %q, got %v", name, c.want, err)
		}
	}

	v2 := &engine_v2.XDPoS_v2{}
	if err := e.setPQSigner(v2, signer, file, "right"); err != nil {
		t.Fatalf("good key file: %v", err)
	}
}

// The startup line names the --safety.min-round floor and the highest rounds the record held
// when loaded; the floor is then in force, and a restart shows it as loaded.
func TestSafetyFloorStartupLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pq-safety.rec")
	r, line, err := openSafetyRecord(path, 500)
	if err != nil {
		t.Fatal(err)
	}
	if want := "safety floor: min-round=500, loaded voted=0, timeout=0, seal=0"; line != want {
		t.Fatalf("line %q, want %q", line, want)
	}
	r.Close()
	r, line, err = openSafetyRecord(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if want := "safety floor: min-round=0, loaded voted=500, timeout=501, seal=500"; line != want {
		t.Fatalf("after restart: line %q, want %q", line, want)
	}
}

// The PQ signer and the safety record are loaded without any chain or sync state (live 5150:
// a node that started behind the head never reached them), once: a second call (StartStaking
// after the startup load) neither reloads the key nor reopens the locked record.
func TestPreparePQSignerWithoutSync(t *testing.T) {
	v2 := &engine_v2.XDPoS_v2{}
	e := &Ethereum{
		config:     &ethconfig.Config{PQKeyFile: writePQKeyFile(t, "right"), PQPassword: "right", SafetyMinRound: 7},
		engine:     &XDPoS.XDPoS{EngineV2: v2},
		etherbase:  common.HexToAddress("0x01"),
		safetyPath: filepath.Join(t.TempDir(), "pq-safety.rec"),
	}
	cfg := &params.ChainConfig{PQConsensusBlock: big.NewInt(630)}
	for i := 0; i < 2; i++ {
		if err := e.preparePQSigner(cfg); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	if !e.pqReady || e.safety == nil {
		t.Fatal("the PQ signer or the safety record is not loaded")
	}
	defer e.safety.Close()
	if vote, _ := e.safety.Floor(); vote != 7 {
		t.Fatalf("the --safety.min-round floor is %d, want 7", vote)
	}
	// a follower (no --pq.keyfile) loads nothing and does not fail
	f := &Ethereum{config: &ethconfig.Config{}, engine: &XDPoS.XDPoS{EngineV2: &engine_v2.XDPoS_v2{}}}
	if err := f.preparePQSigner(cfg); err != nil || f.safety != nil {
		t.Fatalf("follower: %v", err)
	}
}
