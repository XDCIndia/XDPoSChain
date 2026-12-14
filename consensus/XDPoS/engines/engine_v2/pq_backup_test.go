// Copyright (c) 2026 XDC Network
// 5058 SLH-DSA backup votes: pinned commitment vectors from xOneRS, the
// switch boundary, the registry slot of the backup, fail-closed checks, and a
// replay of live 5058 quorum certificates on both sides of the switch.

package engine_v2

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/hexutil"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/crypto/pqsig"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// backupEngine is an engine with the 5058 schedule: 900-block epochs, gap
// 450, pqConsensusBlock 2700 and pqBackupSwitchBlock switchBlock (nil: none).
func backupEngine(switchBlock *big.Int, genesis common.Hash) *XDPoS_v2 {
	x := &XDPoS_v2{
		config: &params.XDPoSConfig{Epoch: 900, Gap: 450},
		chainConfig: &params.ChainConfig{
			ChainID:             big.NewInt(5058),
			PQConsensusBlock:    big.NewInt(2700),
			PQBackupSwitchBlock: switchBlock,
		},
	}
	x.genesis.Store(&genesis)
	return x
}

// Pinned (pk, C) of xOneRS labs/pq/tests/backup_vote_key.rs and
// crates/xone-primitives/src/pq_registry.rs BACKUP_VECTORS.
var backupVectors = [][2]string{
	{"545454545454545454545454545454546c131f28da300b5bc90389790bee13eb", "8bc784ffa7637a5345e956d9cb32d6b84ce0d30143476183f76f6e222affa267"},
	{"57575757575757575757575757575757b010b91fd5394b716554aade39852213", "dd6e003474f1da7fb587b1bf98b25d92e47a33d83081f007d8a9c0168fe5cc87"},
	{"565656565656565656565656565656560c2ccf9c5240fca38ae69f9265da2da4", "c76d10fc53c4d3e4eb8ce2ffe877ab84972738278e485fd23c9d8585203f3136"},
}

func TestPQBackupCommitmentVectors(t *testing.T) {
	for _, v := range backupVectors {
		pk := common.FromHex(v[0])
		if got := pqBackupCommitment(pk); got != common.HexToHash(v[1]) {
			t.Fatalf("C(%s) = %s, want %s", v[0], got.Hex(), v[1])
		}
	}
	if pqBackupItem != 7953 || pqBackupCertCap != 858924 || pqBackupEntry != 34 {
		t.Fatalf("sizes %d %d %d", pqBackupItem, pqBackupCertCap, pqBackupEntry)
	}
}

func TestPQBackupSwitchBoundary(t *testing.T) {
	x := backupEngine(big.NewInt(5400), common.Hash{})
	cases := []struct {
		gap    uint64
		backup bool
	}{
		{2250, false}, // epoch at 2700, first hybrid epoch
		{4050, false}, // epoch at 4500: ML-DSA family
		{4950, true},  // epoch at 5400: first backup epoch
		{5850, true},  // epoch at 6300
	}
	for _, c := range cases {
		if got := x.pqBackupGap(c.gap); got != c.backup {
			t.Fatalf("gap %d: backup %v, want %v", c.gap, got, c.backup)
		}
		spec := x.roleSpec(c.gap)
		if c.backup && (spec.alg != pqsig.AlgSLHDSA128s || spec.total != 7953 || spec.certCap != 858924) {
			t.Fatalf("gap %d: spec %+v", c.gap, spec)
		}
		if !c.backup && (spec.alg != pqsig.AlgMLDSA65 || spec.total != 3374 || spec.certCap != 108*3374) {
			t.Fatalf("gap %d: spec %+v", c.gap, spec)
		}
	}
	// a switch inside an epoch takes effect from the next epoch start
	if x := backupEngine(big.NewInt(5000), common.Hash{}); x.pqBackupGap(4050) || !x.pqBackupGap(4950) {
		t.Fatal("switch 5000: want the epoch at 5400 to be the first backup epoch")
	}
	// a switch at 4500 makes the epoch at 4500 a backup epoch
	if x := backupEngine(big.NewInt(4500), common.Hash{}); !x.pqBackupGap(4050) || x.pqBackupGap(3150) {
		t.Fatal("switch 4500: want the epoch at 4500 to be the first backup epoch")
	}
	// no switch: never
	if x := backupEngine(nil, common.Hash{}); x.pqBackupGap(4950) || x.roleSpec(4950).backup {
		t.Fatal("no switch: backup family")
	}
	// the messages name PQ id 4 only in a backup epoch
	info := &types.BlockInfo{Hash: common.Hash{1}, Round: 1, Number: big.NewInt(5400)}
	if id := binary.BigEndian.Uint16(x.voteMessage(info, 4950)[16:18]); id != pqsig.AlgSLHDSA128s {
		t.Fatalf("vote M' id %d", id)
	}
	if id := binary.BigEndian.Uint16(x.timeoutMessage(1, 4050)[16:18]); id != pqsig.AlgMLDSA65 {
		t.Fatalf("timeout M' id %d", id)
	}
	// this client does not sign backup-family votes or timeouts
	if _, err := x.signVoteHybrid(nil, info, 4950); !errors.Is(err, errPQBackupSigning) {
		t.Fatalf("sign vote in a backup epoch: %v", err)
	}
	if _, err := x.signTimeoutHybrid(nil, 1, 4950); !errors.Is(err, errPQBackupSigning) {
		t.Fatalf("sign timeout in a backup epoch: %v", err)
	}
}

// backupHead is a record header word: alg << 128 | from << 64 | to.
func backupHead(alg uint16, from, to uint64) common.Hash {
	var h common.Hash
	binary.BigEndian.PutUint16(h[14:16], alg)
	binary.BigEndian.PutUint64(h[16:24], from)
	binary.BigEndian.PutUint64(h[24:32], to)
	return h
}

func TestPQBackupRegistrySlot(t *testing.T) {
	v := common.HexToAddress("0x0000000000000000000000000000000000000001")
	// keccak256(keccak256(pad32(v) || u256(1)) || u256(2))
	inner := crypto.Keccak256(common.LeftPadBytes(v[:], 32), common.LeftPadBytes([]byte{1}, 32))
	want := crypto.Keccak256Hash(inner, common.LeftPadBytes([]byte{2}, 32))
	if got := pqRecordSlot(v, pqRoleVote, pqBackupRecord); got != want {
		t.Fatalf("backup slot %s, want %s", got.Hex(), want.Hex())
	}
	c := common.HexToHash(backupVectors[0][1])
	next := common.BigToHash(new(big.Int).Add(want.Big(), big.NewInt(1)))
	for _, tc := range []struct {
		head common.Hash
		at   uint64
		ok   bool
	}{
		{backupHead(4, 3, 9), 3, true},
		{backupHead(4, 3, 9), 8, true},
		{backupHead(4, 3, 0), 100, true},
		{backupHead(4, 3, 9), 2, false}, // before its window
		{backupHead(4, 3, 9), 9, false}, // to is exclusive
		{backupHead(2, 3, 9), 5, false}, // ML-DSA is not a backup
		{backupHead(6, 3, 9), 5, false}, // stateful id refused
		{common.Hash{}, 5, false},       // none
	} {
		st := map[common.Hash]common.Hash{want: tc.head, next: c}
		got, ok := pqReadBackup(func(s common.Hash) common.Hash { return st[s] }, v, tc.at)
		if ok != tc.ok || (ok && got != c) {
			t.Fatalf("head %x at %d: %v %x", tc.head, tc.at, ok, got)
		}
	}
	// a higher bit above the 16-bit id is another id
	h := backupHead(4, 0, 0)
	h[13] = 1
	st := map[common.Hash]common.Hash{want: h, next: c}
	if _, ok := pqReadBackup(func(s common.Hash) common.Hash { return st[s] }, v, 1); ok {
		t.Fatal("accepted alg id 0x10004")
	}
	// the key-map value is u16be(4) || C, empty without a backup
	w := common.Address{2}
	es := pqBackupEntries(func(s common.Hash) common.Hash {
		return map[common.Hash]common.Hash{want: backupHead(4, 0, 0), next: c}[s]
	}, []common.Address{v, w}, 6)
	if len(es) != 2 || len(es[0].Key) != 34 || es[0].Key[0] != 0 || es[0].Key[1] != 4 || common.BytesToHash(es[0].Key[2:]) != c || len(es[1].Key) != 0 {
		t.Fatalf("entries %x", es)
	}
}

// liveBackup is a run of 5058 blocks around pqBackupSwitchBlock with the
// role-registry slots read at their gap blocks.
type liveBackup struct {
	Chain   uint64                                 `json:"chain"`
	Genesis common.Hash                            `json:"genesis"`
	Switch  uint64                                 `json:"pqBackupSwitchBlock"`
	Blocks  map[uint64]hexutil.Bytes               `json:"extraData"`
	Storage map[uint64]map[common.Hash]common.Hash `json:"registryStorage"`
	// StateAt is the block whose state the slots of a gap were read at: the
	// gap block itself, or a block 300 above the first retained one when the
	// RPC no longer serves the gap block's state.
	StateAt map[uint64]uint64 `json:"stateAt"`
}

func TestPQBackupLive5058(t *testing.T) {
	live := loadLiveBackup(t)
	x := backupEngine(new(big.Int).SetUint64(live.Switch), live.Genesis)
	var nums []uint64
	for n := range live.Blocks {
		nums = append(nums, n)
	}
	sort.Slice(nums, func(i, j int) bool { return nums[i] < nums[j] })
	sawBackup, sawPair := false, false
	for _, n := range nums {
		qc := decodeQC(t, live.Blocks[n])
		spec := x.roleSpec(qc.GapNumber)
		keys := liveVoteKeys(t, x, live, qc)
		digest := types.VoteSigHash(&types.VoteForSign{ProposedBlockInfo: qc.ProposedBlockInfo, GapNumber: qc.GapNumber})
		msg := x.voteMessage(qc.ProposedBlockInfo, qc.GapNumber)
		_, signers, err := hybridCertSignersAlg("vote", qc.Signatures, digest, msg, keys, spec.alg, spec.total, spec.certCap)
		if err != nil {
			t.Fatalf("block %d (QC of %v, gap %d): %v", n, qc.ProposedBlockInfo.Number, qc.GapNumber, err)
		}
		if len(signers) < 3 {
			t.Fatalf("block %d: %d signers", n, len(signers))
		}
		certified := qc.ProposedBlockInfo.Number.Uint64()
		if spec.backup != (certified >= live.Switch) {
			t.Fatalf("block %d: QC of %d backup %v", n, certified, spec.backup)
		}
		if !spec.backup {
			sawPair = true
			continue
		}
		sawBackup = true
		// the same certificate under the ML-DSA spec counts for nothing
		pair := x.hybridSpec()
		if _, _, err := hybridCertSignersAlg("vote", qc.Signatures, digest, msg, keys, pair.alg, pair.total, 108*pair.total); err == nil {
			t.Fatalf("block %d: backup QC accepted as ML-DSA", n)
		}
		s := qc.Signatures[0]
		// flipped SLH-DSA byte, flipped revealed key, flipped ECDSA byte
		for _, at := range []int{len(s) - 1, 65 + 5, 97 + 100, 10} {
			bad := append([]byte(nil), s...)
			bad[at] ^= 1
			if _, err := backupSigner("vote", bad, digest, msg, keys); err == nil {
				t.Fatalf("block %d: accepted a flip at %d", n, at)
			}
		}
		who, err := backupSigner("vote", s, digest, msg, keys)
		if err != nil {
			t.Fatal(err)
		}
		// a signer whose commitment differs, or which has no backup
		other := map[common.Address][]byte{who: append([]byte{0, 4}, common.FromHex(backupVectors[0][1])...)}
		if _, err := backupSigner("vote", s, digest, msg, other); err == nil || !strings.Contains(err.Error(), "commitment") {
			t.Fatalf("wrong commitment: %v", err)
		}
		if _, err := backupSigner("vote", s, digest, msg, map[common.Address][]byte{who: nil}); err == nil {
			t.Fatal("signer without a backup counted")
		}
		if _, err := backupSigner("vote", s, digest, msg, map[common.Address][]byte{}); err == nil {
			t.Fatal("unknown signer counted")
		}
		// a 3,374 B ML-DSA vote and a truncated item: wrong length
		if _, err := backupSigner("vote", s[:3374], digest, msg, keys); err == nil {
			t.Fatal("ML-DSA length counted in a backup epoch")
		}
		// the message of the ML-DSA family does not verify
		pairMsg := hybridMessage("xone/vote-v2", pqsig.AlgMLDSA65, live.Chain, live.Genesis, msg[len(msg)-(len(msg)-18-2*len("xone/vote-v2")-2-8-32):])
		if _, err := backupSigner("vote", s, digest, pairMsg, keys); err == nil {
			t.Fatal("verified over the ML-DSA M'")
		}
		// over the byte cap
		many := make([]types.Signature, 109)
		for i := range many {
			many[i] = s
		}
		if _, _, err := hybridCertSignersAlg("vote", many, digest, msg, keys, spec.alg, spec.total, spec.certCap); err == nil {
			t.Fatal("109 backup items under the cap")
		}
	}
	if !sawBackup || !sawPair {
		t.Fatalf("want QCs on both sides of the switch, backup %v pair %v", sawBackup, sawPair)
	}
}

// liveVoteKeys builds the vote key map of the QC's epoch from the fixture's
// registry slots, the way StorePQSealKeys does from the gap block's state.
func liveVoteKeys(t *testing.T, x *XDPoS_v2, live *liveBackup, qc *types.QuorumCert) map[common.Address][]byte {
	t.Helper()
	st := live.Storage[qc.GapNumber]
	if st == nil {
		t.Fatalf("no registry storage at gap %d", qc.GapNumber)
	}
	sload := func(s common.Hash) common.Hash { return st[s] }
	index, hybrid := x.pqGapEpoch(qc.GapNumber)
	if !hybrid {
		t.Fatalf("gap %d not hybrid", qc.GapNumber)
	}
	signers := liveSigners(t, x, qc)
	keys := map[common.Address][]byte{}
	if x.pqBackupIndex(index) {
		for _, e := range pqBackupEntries(sload, signers, index) {
			keys[e.Addr] = e.Key
		}
		return keys
	}
	for _, v := range signers {
		if st, alg, key := pqActiveKey(sload, v, pqRoleVote, index); st == pqKeyActive && alg == x.hybridSpec().alg {
			keys[v] = key
		}
	}
	return keys
}

// liveSigners recovers the ECDSA halves of a QC (keys nil: no PQ check).
func liveSigners(t *testing.T, x *XDPoS_v2, qc *types.QuorumCert) []common.Address {
	t.Helper()
	spec := x.roleSpec(qc.GapNumber)
	digest := types.VoteSigHash(&types.VoteForSign{ProposedBlockInfo: qc.ProposedBlockInfo, GapNumber: qc.GapNumber})
	_, signers, err := hybridCertSignersAlg("vote", qc.Signatures, digest, x.voteMessage(qc.ProposedBlockInfo, qc.GapNumber), nil, spec.alg, spec.total, spec.certCap)
	if err != nil {
		t.Fatal(err)
	}
	return signers
}

func decodeQC(t *testing.T, extra []byte) *types.QuorumCert {
	t.Helper()
	var e types.ExtraFields_v2
	if err := utils.DecodeBytesExtraFields(extra, &e); err != nil {
		t.Fatal(err)
	}
	if e.QuorumCert == nil {
		t.Fatal("no QC")
	}
	return e.QuorumCert
}

func loadLiveBackup(t *testing.T) *liveBackup {
	t.Helper()
	path := filepath.Join("testdata", "live-5058-backup-votes.json")
	if os.Getenv("PQ_LIVE") == "1" {
		live, err := fetchLiveBackup(t)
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
		t.Fatalf("read %s: %v", path, err)
	}
	var live liveBackup
	if err := json.Unmarshal(raw, &live); err != nil {
		t.Fatal(err)
	}
	return &live
}

// rpcRetry is rpcCall with a back-off on rate limits.
func rpcRetry(client *http.Client, chain uint64, method string, params []any, out any) error {
	var err error
	for i := 0; i < 8; i++ {
		if err = rpcCall(client, chain, method, params, out); err == nil {
			time.Sleep(300 * time.Millisecond)
			return nil
		}
		if strings.Contains(err.Error(), "retained history") {
			return err
		}
		time.Sleep(time.Duration(5*(i+1)) * time.Second)
	}
	return err
}

// fetchLiveBackup reads 5058 blocks 5399..5403 (the switch) and 8100..8102
// (a later backup epoch) and, at each QC's gap block (or the first retained
// block above it), every role-registry slot the key derivation reads for its
// signers.
func fetchLiveBackup(t *testing.T) (*liveBackup, error) {
	client := &http.Client{Timeout: 40 * time.Second}
	const chain = 5058
	live := &liveBackup{Chain: chain, Switch: 5400, Blocks: map[uint64]hexutil.Bytes{}, Storage: map[uint64]map[common.Hash]common.Hash{}, StateAt: map[uint64]uint64{}}
	var g types.Header
	if err := rpcRetry(client, chain, "eth_getBlockByNumber", []any{"0x0", false}, &g); err != nil {
		return nil, err
	}
	live.Genesis = g.Hash()
	x := backupEngine(big.NewInt(5400), live.Genesis)
	for _, n := range []uint64{5399, 5400, 5401, 5402, 5403, 8100, 8101, 8102} {
		var h types.Header
		if err := rpcRetry(client, chain, "eth_getBlockByNumber", []any{hexutil.EncodeUint64(n), false}, &h); err != nil {
			return nil, err
		}
		live.Blocks[n] = h.Extra
		qc := decodeQC(t, h.Extra)
		st := live.Storage[qc.GapNumber]
		if st == nil {
			st = map[common.Hash]common.Hash{}
			live.Storage[qc.GapNumber] = st
		}
		at, ok := live.StateAt[qc.GapNumber]
		if !ok {
			at = qc.GapNumber
			var probe common.Hash
			if err := rpcCall(client, chain, "eth_getStorageAt", []any{pqRoleRegistry, common.Hash{}, hexutil.EncodeUint64(at)}, &probe); err != nil {
				var first uint64
				i := strings.Index(err.Error(), "first retained ")
				if i < 0 {
					return nil, err
				}
				if _, serr := fmt.Sscanf(err.Error()[i:], "first retained %d", &first); serr != nil {
					return nil, err
				}
				at = first + 300
			}
			live.StateAt[qc.GapNumber] = at
		}
		var ferr error
		sload := func(s common.Hash) common.Hash {
			if v, ok := st[s]; ok {
				return v
			}
			var v common.Hash
			if err := rpcRetry(client, chain, "eth_getStorageAt", []any{pqRoleRegistry, s, hexutil.EncodeUint64(at)}, &v); err != nil {
				ferr = err
			}
			st[s] = v
			return v
		}
		index, _ := x.pqGapEpoch(qc.GapNumber)
		for _, v := range liveSigners(t, x, qc) {
			if x.pqBackupIndex(index) {
				pqBackupEntries(sload, []common.Address{v}, index)
			} else {
				pqActiveKey(sload, v, pqRoleVote, index)
			}
		}
		if ferr != nil {
			return nil, ferr
		}
	}
	return live, nil
}
