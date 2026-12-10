// Copyright (c) 2026 XDC Network
// Tests of the pq-register helpers: fee cap, chain ID guard, gas limit, receipt wait,
// the skip of registered roles and the dry run.
package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/accounts/pqkeystore"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto/pqsig"
	"github.com/urfave/cli/v2"
)

func TestPQCheckChainID(t *testing.T) {
	if err := pqCheckChainID(big.NewInt(5051), 5051); err != nil {
		t.Fatalf("5051: %v", err)
	}
	if err := pqCheckChainID(big.NewInt(50), 5051); err == nil || !strings.Contains(err.Error(), "chain ID 50") {
		t.Fatalf("chain 50 against 5051: %v", err)
	}
	if err := pqCheckChainID(big.NewInt(51), 51); err != nil {
		t.Fatalf("configured chain: %v", err)
	}
	if err := pqCheckChainID(nil, 5051); err == nil {
		t.Fatal("nil chain ID accepted")
	}
}

func TestPQParseFeeCap(t *testing.T) {
	for in, want := range map[string]string{
		"1":                    "1000000000000000000",
		"0.5":                  "500000000000000000",
		" 2.25 ":               "2250000000000000000",
		"0.000000000000000001": "1",
	} {
		got, err := pqParseFeeCap(in)
		if err != nil || got.String() != want {
			t.Errorf("%q: have %v, %v, want %s", in, got, err, want)
		}
	}
	for _, in := range []string{"", "0", "-1", "abc", "1e", "0.0000000000000000001"} {
		if _, err := pqParseFeeCap(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestPQCheckFeeCap(t *testing.T) {
	oneXDC, _ := pqParseFeeCap("1")
	gwei := big.NewInt(1e9)
	// 7.5 M gas at 625 gwei is 4.69 XDC: over the default cap of 1 XDC.
	err := pqCheckFeeCap(new(big.Int).Mul(big.NewInt(625), gwei), 7_500_000, oneXDC)
	if err == nil || !strings.Contains(err.Error(), "--fee-cap") || !strings.Contains(err.Error(), "4.6875") {
		t.Fatalf("625 gwei: %v", err)
	}
	// At 100 gwei it is 0.75 XDC.
	if err := pqCheckFeeCap(new(big.Int).Mul(big.NewInt(100), gwei), 7_500_000, oneXDC); err != nil {
		t.Fatalf("100 gwei: %v", err)
	}
	// The cap itself is allowed.
	if err := pqCheckFeeCap(big.NewInt(1e18/1000), 1000, oneXDC); err != nil {
		t.Fatalf("fee equal to the cap: %v", err)
	}
	if err := pqCheckFeeCap(big.NewInt(1e18/1000+1), 1000, oneXDC); err == nil {
		t.Fatal("fee over the cap by 1 wei per gas accepted")
	}
}

func TestPQGasLimit(t *testing.T) {
	for _, c := range []struct{ est, override, want uint64 }{
		{7_100_000, 0, 8_875_000}, // estimate plus 25 %
		{100_000, 0, pqGasFloor},  // never below the floor
		{0, 0, pqGasFloor},
		{7_100_000, 9_000_000, 9_000_000}, // --gas-limit wins
	} {
		if got := pqGasLimit(c.est, c.override); got != c.want {
			t.Errorf("pqGasLimit(%d, %d) = %d, want %d", c.est, c.override, got, c.want)
		}
	}
	if pqGasFloor < 270_000 {
		t.Fatalf("gas floor %d is below 270,000", pqGasFloor)
	}
}

var errNoReceipt = errors.New("not found")

// receiptClient answers TransactionReceipt only; every other method panics (nil embed).
type receiptClient struct {
	pqRegistryClient
	mu     sync.Mutex
	calls  int
	notYet int // calls that fail before the receipt exists
}

func (c *receiptClient) TransactionReceipt(ctx context.Context, h common.Hash) (*types.Receipt, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	if c.calls <= c.notYet {
		return nil, errNoReceipt
	}
	return &types.Receipt{Status: types.ReceiptStatusSuccessful, BlockNumber: big.NewInt(7)}, nil
}

func TestWaitMinedPollsAndReturns(t *testing.T) {
	c := &receiptClient{notYet: 3}
	r, err := waitMined(context.Background(), c, common.Hash{1}, time.Millisecond, time.Second)
	if err != nil || r.BlockNumber.Uint64() != 7 {
		t.Fatalf("receipt %v, err %v", r, err)
	}
	if c.calls != 4 {
		t.Fatalf("%d polls, want 4", c.calls)
	}
}

// A dropped transaction never gets a receipt: the wait ends at the timeout, and between
// polls it sleeps, so it does not spin on the RPC.
func TestWaitMinedTimesOutWithoutSpinning(t *testing.T) {
	c := &receiptClient{notYet: 1 << 30}
	start := time.Now()
	_, err := waitMined(context.Background(), c, common.Hash{2}, 20*time.Millisecond, 130*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "no receipt") || !strings.Contains(err.Error(), common.Hash{2}.Hex()) {
		t.Fatalf("want a no-receipt error naming the transaction, got %v", err)
	}
	if d := time.Since(start); d < 100*time.Millisecond || d > 2*time.Second {
		t.Fatalf("waited %s, want about 130 ms", d)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.calls < 3 || c.calls > 10 {
		t.Fatalf("%d polls in 130 ms at a 20 ms interval, want about 7", c.calls)
	}
}

func TestWaitMinedStopsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c := &receiptClient{notYet: 1 << 30}
	if _, err := waitMined(ctx, c, common.Hash{3}, time.Millisecond, time.Hour); err == nil {
		t.Fatal("cancelled context: no error")
	}
}

// storageClient serves StorageAt from a map; a missing slot is zero.
type storageClient struct {
	pqRegistryClient
	slots map[common.Hash]common.Hash
}

func (c *storageClient) StorageAt(_ context.Context, _ common.Address, key common.Hash, _ *big.Int) ([]byte, error) {
	v := c.slots[key]
	return v[:], nil
}

func TestPQRoleState(t *testing.T) {
	validator := common.HexToAddress("0xe212c5f178dbb510e2cdf41335e3e4ae7f3da00e")
	pk := make([]byte, pqsig.MLDSA65PublicKeySize)
	rand.Read(pk)
	other := make([]byte, len(pk))
	rand.Read(other)

	put := func(c *storageClient, k uint64, key []byte, header common.Hash) {
		base := pqRegRecordSlot(validator, pqRegRoleVote, k)
		c.slots[base] = header
		for i := 0; i < len(key)/32; i++ {
			c.slots[pqSlotInc(base, int64(i+1))] = pqRegKeyChunk(key, i)
		}
	}
	open := pqRegHeaderValue(pqRegAlgMLDSA65, 3)
	closed := func() common.Hash { // valid_to = 5
		h := open
		h[31] = 5
		return h
	}()

	for name, c := range map[string]struct {
		setup   func(*storageClient)
		want    bool
		wantErr string
	}{
		"empty":                 {func(*storageClient) {}, false, ""},
		"open record, this":     {func(c *storageClient) { put(c, 0, pk, open) }, true, ""},
		"open record, other":    {func(c *storageClient) { put(c, 0, other, open) }, false, "use rotate"},
		"closed record, this":   {func(c *storageClient) { put(c, 0, pk, closed) }, false, ""},
		"closed, then open":     {func(c *storageClient) { put(c, 0, other, closed); put(c, 1, pk, open) }, true, ""},
		"closed, open, other":   {func(c *storageClient) { put(c, 0, pk, closed); put(c, 1, other, open) }, false, "use rotate"},
		"key differs in a tail": {func(c *storageClient) { k := append([]byte(nil), pk...); k[len(k)-1] ^= 1; put(c, 0, k, open) }, false, "use rotate"},
	} {
		sc := &storageClient{slots: map[common.Hash]common.Hash{}}
		c.setup(sc)
		got, err := pqRoleState(context.Background(), sc, validator, pqRegRoleVote, pk)
		if got != c.want || (err == nil) != (c.wantErr == "") || (err != nil && !strings.Contains(err.Error(), c.wantErr)) {
			t.Errorf("%s: have %v, %v; want %v, %q", name, got, err, c.want, c.wantErr)
		}
	}
}

// rpcStub is a JSON-RPC endpoint with an empty registry. It counts the methods called.
type rpcStub struct {
	chainID      int64
	gasPrice     int64
	gas          uint64
	failEstimate bool
	mu           sync.Mutex
	calls        map[string]int
}

func (s *rpcStub) count(method string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[method]
}

func (s *rpcStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	json.NewDecoder(r.Body).Decode(&req)
	s.mu.Lock()
	s.calls[req.Method]++
	s.mu.Unlock()
	var result any
	switch req.Method {
	case "eth_chainId":
		result = "0x" + big.NewInt(s.chainID).Text(16)
	case "eth_getTransactionCount":
		result = "0x5"
	case "eth_gasPrice":
		result = "0x" + big.NewInt(s.gasPrice).Text(16)
	case "eth_call": // targetEpoch() = 3
		result = "0x" + strings.Repeat("0", 63) + "3"
	case "eth_getStorageAt":
		result = "0x" + strings.Repeat("0", 64)
	case "eth_estimateGas":
		if s.failEstimate {
			json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID,
				"error": map[string]any{"code": 3, "message": "execution reverted"}})
			return
		}
		result = "0x" + new(big.Int).SetUint64(s.gas).Text(16)
	default:
		json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID,
			"error": map[string]any{"code": -32601, "message": "unexpected " + req.Method}})
		return
	}
	json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
}

// runPQRegister runs the pq-register command against rpc with a fresh PQ key.
func runPQRegister(t *testing.T, rpc string, extra ...string) error {
	t.Helper()
	dir := t.TempDir()
	var seed [pqsig.MLDSA65SeedSize]byte
	rand.Read(seed[:])
	pk := pqsig.MLDSA65KeyFromSeed(seed)
	enc, err := pqkeystore.Encrypt(0x0002, seed[:], pk, "pw", true)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(dir, "pq.json")
	passFile := filepath.Join(dir, "pw.txt")
	if err := os.WriteFile(keyFile, enc, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(passFile, []byte("pw\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	app := &cli.App{Commands: []*cli.Command{pqRegistrySubcommands[0]}, Writer: os.Stderr, ErrWriter: os.Stderr}
	args := []string{"app", "pq-register", "--validator", "0xe212c5f178dbb510e2cdf41335e3e4ae7f3da00e",
		"--rpc", rpc, "--pq.keyfile", keyFile, "--password", passFile, "--datadir", dir}
	return app.Run(append(args, extra...))
}

func TestPQRegisterDryRunSendsNothing(t *testing.T) {
	stub := &rpcStub{chainID: 5051, gasPrice: 1e9, gas: 7_100_000, calls: map[string]int{}}
	srv := httptest.NewServer(stub)
	defer srv.Close()

	if err := runPQRegister(t, srv.URL, "--dry-run"); err != nil {
		t.Fatalf("dry run: %v", err)
	}
	if n := stub.count("eth_estimateGas"); n != 3 {
		t.Errorf("eth_estimateGas called %d times, want 3 (one per role)", n)
	}
	if n := stub.count("eth_sendRawTransaction"); n != 0 {
		t.Errorf("a dry run sent %d transactions", n)
	}
}

func TestPQRegisterRefusesWrongChainBeforeAnything(t *testing.T) {
	stub := &rpcStub{chainID: 50, gasPrice: 1e9, gas: 7_100_000, calls: map[string]int{}}
	srv := httptest.NewServer(stub)
	defer srv.Close()

	err := runPQRegister(t, srv.URL, "--dry-run")
	if err == nil || !strings.Contains(err.Error(), "chain ID 50") {
		t.Fatalf("chain 50: %v", err)
	}
	if n := stub.count("eth_estimateGas") + stub.count("eth_call") + stub.count("eth_sendRawTransaction"); n != 0 {
		t.Errorf("%d calls after the chain ID mismatch", n)
	}
	// --chain-id moves the expectation.
	if err := runPQRegister(t, srv.URL, "--dry-run", "--chain-id", "50"); err != nil {
		t.Fatalf("--chain-id 50: %v", err)
	}
}

func TestPQRegisterFeeCapRefusesBeforeSending(t *testing.T) {
	// 8,875,000 gas at 625 gwei is 5.5 XDC: over the default cap of 1 XDC.
	stub := &rpcStub{chainID: 5051, gasPrice: 625e9, gas: 7_100_000, calls: map[string]int{}}
	srv := httptest.NewServer(stub)
	defer srv.Close()

	err := runPQRegister(t, srv.URL, "--dry-run")
	if err == nil || !strings.Contains(err.Error(), "--fee-cap") {
		t.Fatalf("default cap: %v", err)
	}
	if err := runPQRegister(t, srv.URL, "--dry-run", "--fee-cap", "6"); err != nil {
		t.Fatalf("--fee-cap 6: %v", err)
	}
	if err := runPQRegister(t, srv.URL, "--dry-run", "--fee-cap", "zero"); err == nil {
		t.Fatal("--fee-cap zero accepted")
	}
	if n := stub.count("eth_sendRawTransaction"); n != 0 {
		t.Errorf("%d transactions sent", n)
	}
}

func TestPQRegisterEstimateFailureNeedsGasLimit(t *testing.T) {
	stub := &rpcStub{chainID: 5051, gasPrice: 1e9, failEstimate: true, calls: map[string]int{}}
	srv := httptest.NewServer(stub)
	defer srv.Close()

	// A failed estimate is not papered over with a blind gas limit.
	err := runPQRegister(t, srv.URL, "--dry-run")
	if err == nil || !strings.Contains(err.Error(), "--gas-limit") {
		t.Fatalf("failed estimate: %v", err)
	}
	if err := runPQRegister(t, srv.URL, "--dry-run", "--gas-limit", "9000000"); err != nil {
		t.Fatalf("--gas-limit: %v", err)
	}
}
