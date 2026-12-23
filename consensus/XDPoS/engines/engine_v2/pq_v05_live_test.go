// Copyright (c) 2026 XDC Network

package engine_v2

import (
	"encoding/json"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/hexutil"
	xdposutils "github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/crypto/pqsig"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/rlp"
)

// v05Live is one QNet 5051 (epoch-900 genesis) Stage 4 block, its epoch's
// masternodes and the PQRegistry (0x...009b) slots the key reader reads at
// the epoch's gap block. PQV05_LIVE=1 refetches it from the public RPC.
type v05Live struct {
	Genesis     common.Hash                 `json:"genesis"`
	Header      *types.Header               `json:"header"`
	Gap         uint64                      `json:"gap"`
	Masternodes []common.Address            `json:"masternodes"`
	Storage     map[common.Hash]common.Hash `json:"storage"`
}

const (
	v05LiveBlock = 10149 // Stage 4 (8100), QC gap 8550, epoch 10
	v05LiveGap   = 8550
)

func loadV05Live(t *testing.T) *v05Live {
	t.Helper()
	path := filepath.Join("testdata", "qnet5051-v05-stage4.json")
	if os.Getenv("PQV05_LIVE") == "1" {
		live, err := fetchV05Live()
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.MarshalIndent(live, "", " ")
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		return live
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	live := new(v05Live)
	if err := json.Unmarshal(raw, live); err != nil {
		t.Fatal(err)
	}
	return live
}

func fetchV05Live() (*v05Live, error) {
	client := &http.Client{Timeout: 40 * time.Second}
	header, err := rpcHeader(client, 5051, v05LiveBlock)
	if err != nil {
		return nil, err
	}
	var mn struct{ Masternodes []common.Address }
	if err := rpcCall(client, 5051, "XDPoS_getMasternodesByNumber", []any{hexutil.EncodeUint64(v05LiveBlock)}, &mn); err != nil {
		return nil, err
	}
	live := &v05Live{
		Genesis: common.HexToHash("0x49c4c4928a2cda5bb846c4e12b36f916812b5d81bc6247a75f8a7f5baebcb294"),
		Header:  header, Gap: v05LiveGap, Masternodes: mn.Masternodes, Storage: map[common.Hash]common.Hash{},
	}
	var rerr error
	sload := func(slot common.Hash) common.Hash {
		if v, ok := live.Storage[slot]; ok {
			return v
		}
		var (
			v   common.Hash
			err error
		)
		for try := 0; try < 5; try++ { // the public RPC allows about three requests a second
			time.Sleep(time.Duration(350*(try+1)) * time.Millisecond)
			if err = rpcCall(client, 5051, "eth_getStorageAt", []any{pqV05Registry, slot, hexutil.EncodeUint64(v05LiveGap)}, &v); err == nil {
				break
			}
		}
		if err != nil && rerr == nil {
			rerr = err
		}
		live.Storage[slot] = v
		return v
	}
	readPQV05Keys(sload, mn.Masternodes, (v05LiveGap+450)/900, pqsig.AlgMLDSA65)
	return live, rerr
}

// TestV05LiveStage4 checks a live Stage 4 block of QNet 5051 against keys
// read from the PQRegistry: the hybrid seal, and the QC by the PQ halves
// alone (pure), with its signers among the masternodes.
func TestV05LiveStage4(t *testing.T) {
	live := loadV05Live(t)
	sload := func(slot common.Hash) common.Hash { return live.Storage[slot] }
	index := (live.Gap + 450) / 900
	entries := readPQV05Keys(sload, live.Masternodes, index, pqsig.AlgMLDSA65)
	keys := map[common.Address][]byte{}
	for _, e := range entries {
		if len(e.Key) != pqsig.MLDSA65PublicKeySize {
			t.Fatalf("%s: key of %d bytes", e.Addr, len(e.Key))
		}
		keys[e.Addr] = e.Key
	}
	if len(keys) != len(live.Masternodes) || len(keys) == 0 {
		t.Fatalf("%d keys for %d masternodes", len(keys), len(live.Masternodes))
	}

	cfg := &params.ChainConfig{ChainID: big.NewInt(5051), PQConsensusBlock: big.NewInt(6300)}
	cfg.PQV05Stage1Block, cfg.PQV05Stage4Block = big.NewInt(5400), big.NewInt(8100)
	x := &XDPoS_v2{chainConfig: cfg, config: &params.XDPoSConfig{Epoch: 900, Gap: 450}}
	h := live.Header
	if !x.pqPureSeal(h.Number) || !x.pqPureGap(live.Gap) || x.pqPureGap(8100-450-1) {
		t.Fatal("Stage 4 predicates")
	}

	sealMsg := hybridMessage("xone/seal-v2", pqsig.AlgMLDSA65, 5051, live.Genesis, sigHash(h).Bytes())
	who, err := pqSigner("seal", h.Validator, sigHash(h), sealMsg, keys, pqsig.AlgMLDSA65, hybridSealSize, true)
	if err != nil || who != h.Coinbase {
		t.Fatalf("seal: %s %v (coinbase %s)", who, err, h.Coinbase)
	}
	if _, err := pqSigner("seal", h.Validator[:65], sigHash(h), sealMsg, nil, pqsig.AlgMLDSA65, hybridSealSize, true); err == nil {
		t.Fatal("Stage 4 accepted a classical seal")
	}

	var extra types.ExtraFields_v2
	if err := xdposutils.DecodeBytesExtraFields(h.Extra, &extra); err != nil {
		t.Fatal(err)
	}
	qc := extra.QuorumCert
	payload, _ := rlp.EncodeToBytes(&types.VoteForSign{ProposedBlockInfo: qc.ProposedBlockInfo, GapNumber: qc.GapNumber})
	voteMsg := hybridMessage("xone/vote-v2", pqsig.AlgMLDSA65, 5051, live.Genesis, payload)
	digest := types.VoteSigHash(&types.VoteForSign{ProposedBlockInfo: qc.ProposedBlockInfo, GapNumber: qc.GapNumber})
	sigs, signers, err := pqCertSigners("vote", qc.Signatures, digest, voteMsg, keys, pqsig.AlgMLDSA65, hybridSealSize, 108*hybridSealSize, true)
	if err != nil || len(sigs) != len(qc.Signatures) || float64(len(signers)) < float64(len(live.Masternodes))*0.667 {
		t.Fatalf("QC: %d signers of %d signatures: %v", len(signers), len(qc.Signatures), err)
	}
	for _, s := range signers {
		if !slices.Contains(live.Masternodes, s) {
			t.Fatalf("QC signer %s is not a masternode", s)
		}
	}
	// The PQ half alone counts too; a flipped PQ half does not.
	if _, err := pqPureSigner("vote", qc.Signatures[0][65:], voteMsg, keys, pqsig.AlgMLDSA65, hybridSealSize); err != nil {
		t.Fatal(err)
	}
	bad := append(types.Signature{}, qc.Signatures[0]...)
	bad[len(bad)-1] ^= 1
	if _, err := pqPureSigner("vote", bad, voteMsg, keys, pqsig.AlgMLDSA65, hybridSealSize); err == nil {
		t.Fatal("flipped PQ half verifies")
	}
	if got, err := pqPureShape(qc.Signatures, hybridSealSize, 108*hybridSealSize); err != nil || len(got) != len(qc.Signatures) {
		t.Fatalf("shape: %d %v", len(got), err)
	}
}

// TestV05CandidateKeyStates covers the record layout: active, pending that
// activates, retired, wrong scheme and unregistered.
func TestV05CandidateKeyStates(t *testing.T) {
	a := common.HexToAddress("0xaa")
	key := make([]byte, pqsig.MLDSA65PublicKeySize)
	key[0] = 7
	store := map[common.Hash]common.Hash{}
	sload := func(s common.Hash) common.Hash { return store[s] }
	base := pqV05Slot(a, pqV05SlotCandidateRecord)
	hdr := func(scheme uint16, activation uint64, retired bool) common.Hash {
		var h common.Hash
		h[31], h[30] = byte(scheme), byte(scheme>>8)
		new(big.Int).SetUint64(activation).FillBytes(h[22:30])
		if retired {
			h[21] = 1
		}
		return h
	}
	putBytes := func(slot common.Hash, b []byte) {
		store[slot] = common.BigToHash(big.NewInt(int64(2*len(b) + 1)))
		data := new(big.Int).SetBytes(crypto256(slot[:]))
		for i := 0; i*32 < len(b); i++ {
			store[slotPlus(data, int64(i))] = common.BytesToHash(common.RightPadBytes(b[i*32:min(len(b), i*32+32)], 32))
		}
	}
	if st, _ := pqV05CandidateKey(sload, a, 5, pqsig.AlgMLDSA65); st != pqKeyUnregistered {
		t.Fatal("empty record")
	}
	store[common.BigToHash(base)] = hdr(2, 6, false)
	store[slotPlus(base, 1)] = common.Hash{1}
	putBytes(slotPlus(base, 4), key)
	if st, _ := pqV05CandidateKey(sload, a, 5, pqsig.AlgMLDSA65); st != pqKeyUnregistered {
		t.Fatal("key before its activation epoch")
	}
	if st, k := pqV05CandidateKey(sload, a, 6, pqsig.AlgMLDSA65); st != pqKeyActive || string(k) != string(key) {
		t.Fatalf("active key: %v %d", st, len(k))
	}
	key2 := append([]byte{}, key...)
	key2[1] = 9
	store[slotPlus(base, 2)] = hdr(2, 8, false)
	store[slotPlus(base, 3)] = common.Hash{2}
	putBytes(slotPlus(base, 5), key2)
	if _, k := pqV05CandidateKey(sload, a, 7, pqsig.AlgMLDSA65); string(k) != string(key) {
		t.Fatal("pending key before its epoch")
	}
	if _, k := pqV05CandidateKey(sload, a, 8, pqsig.AlgMLDSA65); string(k) != string(key2) {
		t.Fatal("pending key at its epoch")
	}
	if st, k := pqV05CandidateKey(sload, a, 8, pqsig.AlgMLDSA87); st != pqKeyActive || len(k) != 0 {
		t.Fatal("wrong scheme must be active and empty")
	}
	store[common.BigToHash(base)] = hdr(2, 6, true)
	if st, _ := pqV05CandidateKey(sload, a, 8, pqsig.AlgMLDSA65); st != pqKeyRevoked {
		t.Fatal("retired record")
	}
}

func crypto256(b []byte) []byte { return crypto.Keccak256(b) }
