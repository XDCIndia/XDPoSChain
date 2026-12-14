// Copyright (c) 2026 XDC Network

package core

import (
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// The vectors of core/types/testdata/pq_tx_node_0x50.json (xOneSH/xOneRS
// conformance/vectors/pq-tx/node-0x50.json). The pinned gas numbers are the
// ones xOneRS asserts for the same bytes in
// crates/xone-executor/tests/pq_node_vectors.rs.
type pqFlowVectors struct {
	Accounts map[string]struct {
		Address        string `json:"address"`
		MldsaPublicKey string `json:"mldsaPublicKey"`
	} `json:"accounts"`
	Txs map[string]struct {
		Raw string `json:"raw"`
	} `json:"txs"`
}

func loadPQFlowVectors(t *testing.T) pqFlowVectors {
	t.Helper()
	blob, err := os.ReadFile("types/testdata/pq_tx_node_0x50.json")
	if err != nil {
		t.Fatal(err)
	}
	var v pqFlowVectors
	if err := json.Unmarshal(blob, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// pqTestConfig is chain 5051 with Prague from 0 and pqTxBlock at 5, as the
// xOneRS devnet_5051 spec; amsterdam adds Osaka and Amsterdam from 0.
func pqTestConfig(chainID int64, amsterdam bool) *params.ChainConfig {
	c := params.TestChainConfig.Clone()
	c.ChainID = big.NewInt(chainID)
	c.PragueBlock = big.NewInt(0)
	c.PQBlock = big.NewInt(1)
	c.PQTxBlock = big.NewInt(5)
	c.OsakaBlock, c.AmsterdamBlock = nil, nil
	if amsterdam {
		c.OsakaBlock = big.NewInt(0)
		c.AmsterdamBlock = big.NewInt(0)
	}
	return c
}

type pqWorld struct {
	t      *testing.T
	config *params.ChainConfig
	state  *state.StateDB
	v      pqFlowVectors
}

func newPQWorld(t *testing.T, config *params.ChainConfig) *pqWorld {
	t.Helper()
	statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	if err != nil {
		t.Fatal(err)
	}
	v := loadPQFlowVectors(t)
	bal := new(big.Int).Exp(big.NewInt(10), big.NewInt(24), nil)
	for _, a := range v.Accounts {
		statedb.SetBalance(common.HexToAddress(a.Address), bal, 0)
	}
	statedb.Finalise(true)
	return &pqWorld{t: t, config: config, state: statedb, v: v}
}

func (w *pqWorld) tx(label string) *types.Transaction {
	w.t.Helper()
	var tx types.Transaction
	if err := tx.UnmarshalBinary(common.FromHex(w.v.Txs[label].Raw)); err != nil {
		w.t.Fatalf("%s: %v", label, err)
	}
	return &tx
}

// run applies label at block number on a copy of the world and returns the
// receipt gas and the state after it, or the error that makes the block
// invalid.
func (w *pqWorld) run(label string, number int64) (uint64, *state.StateDB, error) {
	statedb := w.state.Copy()
	header := &types.Header{Number: big.NewInt(number), Difficulty: new(big.Int), GasLimit: 30_000_000, BaseFee: big.NewInt(1), Time: uint64(number)}
	author := common.Address{}
	evm := vm.NewEVM(NewEVMBlockContext(header, nil, &author), statedb, nil, w.config, vm.Config{})
	tx := w.tx(label)
	msg, err := TransactionToMessage(tx, types.MakeSigner(w.config, header.Number), nil, header.Number, header.BaseFee, w.config)
	if err != nil {
		return 0, nil, err
	}
	res, err := ApplyMessage(evm, msg, new(GasPool).AddGas(header.GasLimit), common.Address{})
	if err != nil {
		return 0, nil, err
	}
	statedb.Finalise(true)
	return res.UsedGas, statedb, nil
}

func (w *pqWorld) owner(key []byte, s *state.StateDB) common.Address {
	return common.BytesToAddress(s.GetState(PQRegistryAddress, PQOwnerSlot(key)).Bytes())
}

func pqWant(t *testing.T, label string, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("%s: error %v, want %q", label, err, want)
	}
}

// pqFlow is the xOneRS flow: registration, mode 1, each refused case and the
// front-run copy. regGas is nil where the 2,000,000 gas limit is short.
func pqFlow(t *testing.T, config *params.ChainConfig, regGas *uint64, hybridGas uint64) {
	w := newPQWorld(t, config)
	alice := common.HexToAddress(w.v.Accounts["alice"].Address)
	alicePK := common.FromHex(w.v.Accounts["alice"].MldsaPublicKey)
	const p = 5

	if _, _, err := w.run("alice-register-n0", p-1); !errors.Is(err, ErrTxTypeNotSupported) {
		t.Fatalf("before pqTxBlock: %v", err)
	}
	gas, after, err := w.run("alice-register-n0", p)
	if regGas == nil {
		pqWant(t, "register", err, "intrinsic gas too low")
		// the same bytes on the Prague devnet leave the same registry
		dev := newPQWorld(t, pqTestConfig(5051, false))
		_, after, err = dev.run("alice-register-n0", p)
	} else if err == nil && gas != *regGas {
		t.Fatalf("register gas %d, want %d", gas, *regGas)
	}
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if got := w.owner(alicePK, after); got != alice {
		t.Fatalf("owner of alice's key is %s", got)
	}
	if e := ReadPQEntry(alice, func(h common.Hash) common.Hash { return after.GetState(PQRegistryAddress, h) }); e == nil || e.PQAlg != 0x0002 || string(e.Key) != string(alicePK) {
		t.Fatal("alice's registry entry does not read back")
	}
	if after.GetNonce(PQRegistryAddress) != 1 {
		t.Fatal("registry account nonce is not 1")
	}
	w.state = after

	gas, after, err = w.run("alice-hybrid-n1", p+1)
	if err != nil || gas != hybridGas {
		t.Fatalf("mode 1: gas %d, %v, want %d", gas, err, hybridGas)
	}
	if _, _, err := w.run("neg-resigned-replay", p+1); err != nil {
		t.Fatalf("re-signed twin alone: %v", err)
	}
	w.state = after
	const n = p + 2
	_, _, err = w.run("neg-wrong-domain", n)
	pqWant(t, "neg-wrong-domain", err, "not hybrid")
	_, _, err = w.run("neg-key-taken", n)
	pqWant(t, "neg-key-taken", err, "registered to another")
	_, _, err = w.run("neg-mode1-unregistered", n)
	pqWant(t, "neg-mode1-unregistered", err, "not hybrid")
	_, _, err = w.run("neg-pq-wrong-key", n)
	pqWant(t, "neg-pq-wrong-key", err, "does not verify")
	_, _, err = w.run("neg-resigned-replay", n)
	pqWant(t, "neg-resigned-replay", err, "nonce too low")
	_, _, err = w.run("neg-high-s", n)
	if !errors.Is(err, types.ErrPQTxSignature) {
		t.Fatalf("neg-high-s: %v", err)
	}
	_, _, err = w.run("neg-wrong-chain", n)
	if !errors.Is(err, types.ErrInvalidChainId) {
		t.Fatalf("neg-wrong-chain: %v", err)
	}
	gas, _, err = w.run("alice-hybrid-n2", n)
	if err != nil || gas != hybridGas {
		t.Fatalf("mode 1 nonce 2: gas %d, %v, want %d", gas, err, hybridGas)
	}

	// Bob's copy of alice's pending registration: her PQ signature binds her.
	w = newPQWorld(t, config)
	_, _, err = w.run("neg-key-taken", p)
	pqWant(t, "front-run copy", err, "does not verify")
}

// TestPQTxFlowPragueDevnet pins the gas xOneRS asserts on its Prague devnet
// spec: 1,514,906 for the registration and 221,202 for a mode 1 transfer.
func TestPQTxFlowPragueDevnet(t *testing.T) {
	reg := uint64(1_514_906)
	pqFlow(t, pqTestConfig(5051, false), &reg, 221_202)
}

// TestPQTxFlowAmsterdam: under Amsterdam the 63 registry words cost 12,100
// regular and 97,920 state gas each, so the vector's 2,000,000 gas limit is
// short (an invalid block); mode 1 costs 221,202 as in xOneRS.
func TestPQTxFlowAmsterdam(t *testing.T) {
	pqFlow(t, pqTestConfig(5051, true), nil, 221_202)
}

// TestPQTxRefusedOnChains50And51 refuses type 0x50 on XDC mainnet and
// Apothem even with a pqTxBlock row.
func TestPQTxRefusedOnChains50And51(t *testing.T) {
	for _, id := range []int64{50, 51} {
		w := newPQWorld(t, pqTestConfig(id, false))
		if _, _, err := w.run("alice-register-n0", 5); !errors.Is(err, ErrTxTypeNotSupported) {
			t.Fatalf("chain %d: %v", id, err)
		}
	}
}

// TestPQRefusesClassicalFromHybridAccount: once alice is registered, her
// classical transactions are invalid, and her classical 0x89 sign
// transaction too unless she is a 0x88 candidate.
func TestPQRefusesClassicalFromHybridAccount(t *testing.T) {
	config := pqTestConfig(5051, false)
	config.TIPSigningBlock = big.NewInt(0)
	w := newPQWorld(t, config)
	alice := common.HexToAddress(w.v.Accounts["alice"].Address)
	const n = 7
	legacy, sign := w.tx("neg-legacy-after-register"), w.tx("neg-legacy-to-0x89")
	if routeTransaction(config, big.NewInt(n), sign) != routeSign {
		t.Fatal("neg-legacy-to-0x89 does not take the sign route")
	}
	for _, tx := range []*types.Transaction{legacy, sign} {
		if err := PQRefusesClassical(config, big.NewInt(n), w.state, tx, alice); err != nil {
			t.Fatalf("classical alice refused: %v", err)
		}
	}
	_, after, err := w.run("alice-register-n0", 5)
	if err != nil {
		t.Fatal(err)
	}
	for _, tx := range []*types.Transaction{legacy, sign} {
		if err := PQRefusesClassical(config, big.NewInt(n), after, tx, alice); !errors.Is(err, ErrTxTypeNotSupported) {
			t.Fatalf("hybrid alice type %d: %v", tx.Type(), err)
		}
		if err := PQRefusesClassical(config, big.NewInt(4), after, tx, alice); err != nil {
			t.Fatalf("before pqTxBlock: %v", err)
		}
	}
	after.SetState(common.MasternodeVotingSMCBinary, pqCandidateOwnerSlot(alice), common.BytesToHash([]byte{0xee}))
	if err := PQRefusesClassical(config, big.NewInt(n), after, sign, alice); err != nil {
		t.Fatalf("candidate sign tx: %v", err)
	}
	if err := PQRefusesClassical(config, big.NewInt(n), after, legacy, alice); err == nil {
		t.Fatal("candidate plain classical tx accepted")
	}
	if err := PQRefusesClassical(config, big.NewInt(n), after, w.tx("alice-hybrid-n1"), alice); err != nil {
		t.Fatalf("type 0x50 refused: %v", err)
	}
}

