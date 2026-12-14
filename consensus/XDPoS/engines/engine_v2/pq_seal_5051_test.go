// Copyright (c) 2026 XDC Network
// XDC QNet 5051 hybrid seal and role-key registry (#2270).

package engine_v2

import (
	"encoding/json"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/rlp"
)

// genesis5051 is block 0 of chain 5051 (docs/xdc/pq-5051-format.md).
var genesis5051 = common.HexToHash("0xcffb1130d4226cb6864ae75ad61e6990a8266bd2051127dc426fa620cf5303e6")

// fixture5051 is testdata/qnet5051_seal.json: live headers 2,699, 2,700,
// 2,701 and 3,000 and the 746 registry slots (its "source" says where from),
// plus the live headers of testdata/qnet5051_qc.json (#2271).
type fixture5051 struct {
	headers  map[uint64]*types.Header
	registry map[common.Hash]common.Hash
}

func load5051Fixture(t *testing.T) fixture5051 {
	t.Helper()
	var (
		headers  []json.RawMessage
		registry map[string]string
	)
	for _, name := range []string{"testdata/qnet5051_seal.json", "testdata/qnet5051_qc.json"} {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		var raw struct {
			Headers  []json.RawMessage `json:"headers"`
			Registry map[string]string `json:"registry"`
		}
		if err := json.Unmarshal(data, &raw); err != nil {
			t.Fatal(err)
		}
		headers = append(headers, raw.Headers...)
		if raw.Registry != nil {
			registry = raw.Registry
		}
	}
	f := fixture5051{headers: map[uint64]*types.Header{}, registry: map[common.Hash]common.Hash{}}
	for _, r := range headers {
		var h types.Header
		var want struct {
			Hash common.Hash `json:"hash"`
		}
		if err := json.Unmarshal(r, &h); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(r, &want); err != nil {
			t.Fatal(err)
		}
		if h.Hash() != want.Hash {
			t.Fatalf("block %d hash: have %x want %x", h.Number, h.Hash(), want.Hash)
		}
		f.headers[h.Number.Uint64()] = &h
	}
	for k, v := range registry {
		f.registry[common.HexToHash(k)] = common.HexToHash(v)
	}
	return f
}

func (f fixture5051) sload(slot common.Hash) common.Hash { return f.registry[slot] }

// new5051Engine is a V2 engine with the published 5051 genesis config.
func new5051Engine(t *testing.T) *XDPoS_v2 {
	t.Helper()
	data, err := os.ReadFile("testdata/qnet5051-genesis.json")
	if err != nil {
		t.Fatal(err)
	}
	var g struct {
		Config *params.ChainConfig `json:"config"`
	}
	if err := json.Unmarshal(data, &g); err != nil {
		t.Fatal(err)
	}
	x := newIsolated(g.Config, rawdb.NewMemoryDatabase(), nil, nil)
	h := genesis5051
	x.genesis.Store(&h)
	return x
}

// masternodes5051 are the 4 masternodes of epoch switch 2,700.
func masternodes5051(f fixture5051) []common.Address {
	return common.ExtractAddressFromBytes(f.headers[2700].Validators)
}

// sealKeys reads the Seal keys of the live masternodes in registry epoch index.
func sealKeys(t *testing.T, f fixture5051, index uint64) map[common.Address][]byte {
	keys := map[common.Address][]byte{}
	for _, mn := range masternodes5051(f) {
		if st, _, key := pqActiveKey(f.sload, mn, pqRoleSeal, index); st == pqKeyActive {
			keys[mn] = key
		}
	}
	return keys
}

// TestRegistry5051LiveKeys reads the 12 live role keys: 4 masternodes x
// (Seal, Vote, Timeout), ML-DSA-65, 1,952 B, valid from epoch 3. SignTx is
// empty, and epoch 2 has no key.
func TestRegistry5051LiveKeys(t *testing.T) {
	f := load5051Fixture(t)
	if f.sload(common.Hash{}) != common.BigToHash(big.NewInt(900)) || f.sload(common.BigToHash(big.NewInt(1))) != common.BigToHash(big.NewInt(450)) {
		t.Fatal("registry slots 0 and 1: want 900 and 450")
	}
	mns := masternodes5051(f)
	if len(mns) != 4 {
		t.Fatalf("masternodes at 2700: have %d want 4", len(mns))
	}
	n := 0
	for _, mn := range mns {
		for _, role := range []uint64{pqRoleSeal, pqRoleVote, pqRoleTimeout} {
			st, alg, key := pqActiveKey(f.sload, mn, role, 3)
			if st != pqKeyActive || alg != 2 || len(key) != 1952 {
				t.Fatalf("%s role %d epoch 3: state %d alg %d key %d B, want active, 2, 1952", mn, role, st, alg, len(key))
			}
			n++
			if st, _, _ := pqActiveKey(f.sload, mn, role, 2); st != pqKeyUnregistered {
				t.Fatalf("%s role %d epoch 2: state %d, want unregistered", mn, role, st)
			}
		}
		if st, _, _ := pqActiveKey(f.sload, mn, pqRoleSignTx, 3); st != pqKeyUnregistered {
			t.Fatalf("%s SignTx: state %d, want unregistered", mn, st)
		}
	}
	if n != 12 {
		t.Fatalf("keys: have %d want 12", n)
	}
	// Spec section 4.3: the Seal record of 0xe212…a00e, and section 2.4: the
	// Seal key of 0xD3D9…E928 hashes to 660e6215adabe53c….
	slot := pqRecordSlot(common.HexToAddress("0xe212c5f178dbb510e2cdf41335e3e4ae7f3da00e"), pqRoleSeal, 0)
	if slot != common.HexToHash("0x422cf208dc34103c06fb565103f31b24921821fd585bdae8c78f475c39a12738") {
		t.Fatalf("record slot: have %x", slot)
	}
	_, _, key := pqActiveKey(f.sload, common.HexToAddress("0xD3D9bb00ACEA28df04634a5dfe3bF22B7dAeE928"), pqRoleSeal, 3)
	if h := crypto.Keccak256Hash(key).Hex(); !strings.HasPrefix(h, "0x660e6215adabe53c") {
		t.Fatalf("seal key hash: have %s", h)
	}
}

// TestRegistryRotation covers the two-record and valid_to rules (section
// 4.1). 5051 never rotated a key, so the records are built from the live
// Seal record of 0xD3D9…E928 with only the epochs changed.
func TestRegistryRotation(t *testing.T) {
	f := load5051Fixture(t)
	mn := common.HexToAddress("0xD3D9bb00ACEA28df04634a5dfe3bF22B7dAeE928")
	_, _, live := pqActiveKey(f.sload, mn, pqRoleSeal, 3)
	head := func(from, to uint64) common.Hash {
		var h common.Hash
		h[15] = 2
		new(big.Int).SetUint64(from).FillBytes(h[16:24])
		new(big.Int).SetUint64(to).FillBytes(h[24:32])
		return h
	}
	set := func(s map[common.Hash]common.Hash, k uint64, from, to uint64, key []byte) {
		base := pqRecordSlot(mn, pqRoleSeal, k)
		s[base] = head(from, to)
		for i := 0; i < 61; i++ {
			var w common.Hash
			copy(w[:], key[min(32*i, len(key)):min(32*i+32, len(key))])
			s[common.BigToHash(new(big.Int).Add(base.Big(), big.NewInt(int64(1+i))))] = w
		}
	}
	other := append([]byte{}, live...)
	other[0] ^= 1
	s := map[common.Hash]common.Hash{}
	set(s, 0, 3, 10, live)
	set(s, 1, 8, 0, other)
	sload := func(k common.Hash) common.Hash { return s[k] }
	for _, c := range []struct {
		epoch uint64
		st    pqKeyState
		key   []byte
	}{{2, pqKeyUnregistered, nil}, {7, pqKeyActive, live}, {8, pqKeyActive, other}, {12, pqKeyActive, other}} {
		st, _, key := pqActiveKey(sload, mn, pqRoleSeal, c.epoch)
		if st != c.st || string(key) != string(c.key) {
			t.Fatalf("epoch %d: state %d, want %d (or wrong key)", c.epoch, st, c.st)
		}
	}
	set(s, 1, 8, 9, other)
	if st, _, _ := pqActiveKey(sload, mn, pqRoleSeal, 12); st != pqKeyRevoked {
		t.Fatalf("both ended: state %d, want revoked", st)
	}
}

// TestHybridSeal5051 checks the live seals: 2,699 is classical; 2,700,
// 2,701 and 3,000 are hybrid and pass; a flipped bit in either half, a wrong
// or missing key and a classical seal from a registered signer fail.
func TestHybridSeal5051(t *testing.T) {
	f := load5051Fixture(t)
	x := new5051Engine(t)
	keys := sealKeys(t, f, 3)

	h2699 := f.headers[2699]
	if _, _, hybrid := x.pqSealEpoch(1800); hybrid {
		t.Fatal("epoch of switch 1800 is hybrid, want classical")
	}
	digest, sig, err := x.sealSignature(h2699)
	if err != nil || len(sig) != 65 || digest != sigHash(h2699) {
		t.Fatalf("2699 seal: %v", err)
	}
	if who, err := x.Author(h2699); err != nil || who != h2699.Coinbase {
		t.Fatalf("2699 author: %v %v", who, err)
	}
	if gap, index, hybrid := x.pqSealEpoch(2700); !hybrid || gap != 2250 || index != 3 {
		t.Fatalf("switch 2700: gap %d index %d hybrid %v, want 2250 3 true", gap, index, hybrid)
	}

	if got := sigHash(f.headers[2700]); got != common.HexToHash("0x2158e8c9583fc9e78fc42c4cf0e7ade5a0c2cfbab84e44e5a90688972b6c9056") {
		t.Fatalf("2700 seal hash: have %x", got)
	}
	for _, n := range []uint64{2700, 2701, 3000} {
		h := f.headers[n]
		if len(h.Validator) != 3374 {
			t.Fatalf("%d: seal %d B", n, len(h.Validator))
		}
		msg := x.sealMessage(h)
		if len(msg) != 116 {
			t.Fatalf("%d: M' is %d B, want 116", n, len(msg))
		}
		who, err := hybridSigner("seal", h.Validator, sigHash(h), msg, keys)
		if err != nil || who != h.Coinbase {
			t.Fatalf("%d: signer %s err %v, want %s", n, who, err, h.Coinbase)
		}
		if who, err := x.Author(h); err != nil || who != h.Coinbase {
			t.Fatalf("%d author: %v %v", n, who, err)
		}
		for _, bit := range []int{0, 40, 64*8 + 7, 65 * 8, 1000 * 8, 3373*8 + 7} {
			bad := append([]byte{}, h.Validator...)
			bad[bit/8] ^= 1 << (bit % 8)
			if who, err := hybridSigner("seal", bad, sigHash(h), msg, keys); err == nil && who == h.Coinbase {
				t.Fatalf("%d: bit %d flipped, seal accepted", n, bit)
			}
		}
		wrong := map[common.Address][]byte{}
		for a := range keys {
			for b, k := range keys {
				if b != a {
					wrong[a] = k
				}
			}
		}
		if _, err := hybridSigner("seal", h.Validator, sigHash(h), msg, wrong); err == nil {
			t.Fatalf("%d: another validator's key accepted", n)
		}
		if _, err := hybridSigner("seal", h.Validator, sigHash(h), msg, map[common.Address][]byte{}); err == nil {
			t.Fatalf("%d: signer without key accepted", n)
		}
		if _, err := hybridSigner("seal", h.Validator, sigHash(h), msg, map[common.Address][]byte{h.Coinbase: nil}); err == nil {
			t.Fatalf("%d: revoked key accepted", n)
		}
		if _, err := hybridSigner("seal", h.Validator[:3373], sigHash(h), msg, keys); err == nil {
			t.Fatalf("%d: 3,373 B seal accepted", n)
		}
		// The (r, n-s, v^1) twin of the ECDSA half recovers the same signer: refused as high-S.
		twin := append([]byte{}, h.Validator...)
		new(big.Int).Sub(crypto.S256().Params().N, new(big.Int).SetBytes(twin[32:64])).FillBytes(twin[32:64])
		twin[64] ^= 1
		if _, err := hybridSigner("seal", twin, sigHash(h), msg, keys); err == nil || !strings.Contains(err.Error(), "high S") {
			t.Fatalf("%d: high-S twin of the ECDSA half: have %v, want a high-S error", n, err)
		}
		// The ECDSA half alone, as a classical seal, does not pass for a registered signer.
		if who, err := hybridSigner("seal", h.Validator[:65], sigHash(h), msg, keys); err == nil && who == h.Coinbase {
			t.Fatalf("%d: 65 B seal from a registered signer accepted", n)
		}
	}
	// Block 2,699's classical seal is by a masternode that has a Seal key in
	// epoch 3: in a hybrid epoch that seal is refused.
	if _, err := hybridSigner("seal", h2699.Validator, sigHash(h2699), x.sealMessage(h2699), keys); err == nil {
		t.Fatal("classical seal of a registered signer accepted in a hybrid epoch")
	}
	// The key is not yet valid in epoch 2: no keys, so the hybrid seal fails.
	h := f.headers[2700]
	if _, err := hybridSigner("seal", h.Validator, sigHash(h), x.sealMessage(h), sealKeys(t, f, 2)); err == nil {
		t.Fatal("2700 with epoch-2 keys accepted")
	}
}

// pqGapChain serves the gap header 2,250 only.
type pqGapChain struct {
	consensus.ChainReader
	gap *types.Header
}

func (c pqGapChain) GetHeaderByNumber(n uint64) *types.Header {
	if n == c.gap.Number.Uint64() {
		return c.gap
	}
	return nil
}

// TestHybridSealVerifyPQSeal5051 runs VerifyPQSeal on the live epoch switch
// 2,700 with the keys stored the way Finalize stores them at gap 2,250, and
// fails closed when they are missing.
func TestHybridSealVerifyPQSeal5051(t *testing.T) {
	f := load5051Fixture(t)
	x := new5051Engine(t)
	gap := &types.Header{Number: big.NewInt(2250)}
	chain := pqGapChain{gap: gap}
	h := f.headers[2700]
	if err := x.VerifyPQSeal(chain, h); err == nil || !strings.Contains(err.Error(), "not stored") {
		t.Fatalf("missing keys: have %v, want a not-stored error", err)
	}
	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	for k, v := range f.registry {
		statedb.SetState(pqRoleRegistry, k, v)
	}
	enc, _ := rlp.EncodeToBytes(readPQRoleKeys(statedb, masternodes5051(f), pqRoleSeal, 3, pqAlgMLDSA65))
	if err := x.db.Put(pqRoleKeysKey(pqRoleSeal, gap.Hash()), enc); err != nil {
		t.Fatal(err)
	}
	if err := x.VerifyPQSeal(chain, h); err != nil {
		t.Fatalf("2700: %v", err)
	}
	bad := types.CopyHeader(h)
	bad.Validator[2000] ^= 1
	if err := x.VerifyPQSeal(chain, bad); err == nil {
		t.Fatal("2700 with a forged ML-DSA half accepted")
	}
	// 2,699 is before pqConsensusBlock: nothing to check here.
	if err := x.VerifyPQSeal(chain, f.headers[2699]); err != nil {
		t.Fatalf("2699: %v", err)
	}
}

// TestHybridSealMainnetUnchanged pins chains without pqConsensusBlock: a
// 3,374 B seal is refused with today's error, Author fails as before, and
// VerifyPQSeal reads nothing.
func TestHybridSealMainnetUnchanged(t *testing.T) {
	f := load5051Fixture(t)
	for name, cfg := range map[string]*params.ChainConfig{"mainnet": params.XDCMainnetChainConfig, "testnet": params.TestnetChainConfig} {
		if cfg.PQConsensusBlock != nil {
			t.Fatalf("%s sets pqConsensusBlock", name)
		}
		x := newIsolated(cfg, rawdb.NewMemoryDatabase(), nil, nil)
		h := types.CopyHeader(f.headers[3000])
		h.Number = big.NewInt(100_000_000)
		if _, _, err := x.sealSignature(h); err == nil || err.Error() != "invalid validator signature length 3374, want 65" {
			t.Fatalf("%s: have %v", name, err)
		}
		if _, err := x.Author(h); err == nil {
			t.Fatalf("%s: Author of a 3374 B seal succeeded", name)
		}
		if err := x.VerifyPQSeal(nil, h); err != nil {
			t.Fatalf("%s: VerifyPQSeal: %v", name, err)
		}
	}
}
