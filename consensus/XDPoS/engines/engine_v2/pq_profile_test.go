package engine_v2

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/lru"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/crypto/pqprofile"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// Fixtures: an ECDSA key of this test, the PQ keys of the xOneRS vectors
// (Falcon-512 from seed 0x61, leanXMSS from seed 0x50 over leaves 0..=15), and
// PQ halves signed by xOneRS crates/xone-pq-profile over the 36-byte messages
// this engine builds (testdata/profile-engine-vectors.json, see its README).

var profileTestKey, _ = crypto.ToECDSA(common.HexToHash("0x7e57000000000000000000000000000000000000000000000000000000000001").Bytes())

type profileVectorFile struct {
	FalconPK string            `json:"falconPk"`
	LeanPK   string            `json:"leanPk"`
	Sigs     map[string]string `json:"sigs"` // "<pair>/<name>" -> PQ half
}

func loadProfileVectors(t *testing.T) profileVectorFile {
	t.Helper()
	raw, err := os.ReadFile("testdata/profile-engine-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v profileVectorFile
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

const (
	profFalconPK = "097b6a7fa48aa4717b169c15687d1eed6210da861d7ff44b10963f418cc7aec1"
)

// profileEngine is an engine of a profile chain: 5052 (leanXMSS) or 5053
// (Falcon-512), epoch 900, gap 450, V2 from block 901, origin round 5, stride 3.
func profileEngine(t *testing.T, pair string, pk []byte) *XDPoS_v2 {
	t.Helper()
	chainID := int64(5053)
	key := params.PQProfileKey{Address: crypto.PubkeyToAddress(profileTestKey.PublicKey), PublicKey: pk}
	if pair == "ecdsa+leanxmss" {
		chainID = 5052
		key.Leaves = &[2]uint32{0, 15}
	}
	keys := []params.PQProfileKey{key}
	cfg := &params.ChainConfig{
		ChainID: big.NewInt(chainID),
		XDPoS:   &params.XDPoSConfig{Epoch: 900, Gap: 450, V2: &params.V2{SwitchBlock: big.NewInt(900), SwitchEpoch: 1}},
		XonePQProfileLab: &params.PQProfileLab{
			ProfileID: 1, ForkID: 0xb0b00001, Pair: pair, TimeoutForm: "roundOnly",
			LeafRule:        params.PQProfileLeafRule{Kind: "fixed", OriginRound: 5, Stride: 3},
			SwitchCommittee: "headView", RosterCheck: "setOnly", MissingInputs: "pendingNotCounted",
			KeysetVersion: 1, KeysetHash: params.ComputeProfileKeysetHash(keys), Keys: keys,
		},
	}
	x := &XDPoS_v2{config: cfg.XDPoS, chainConfig: cfg, signatures: lru.NewCache[common.Hash, common.Address](utils.InMemorySnapshots)}
	g := common.HexToHash("0x5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a")
	x.genesis.Store(&g)
	return x
}

var profVoteInfo = &types.BlockInfo{Hash: common.HexToHash("0x44"), Round: 5, Number: big.NewInt(905)}

// profileHeader is block 905, round 5, QC over block 904 round 4, gap 450.
func profileHeader(t *testing.T) *types.Header {
	t.Helper()
	extra := types.ExtraFields_v2{Round: 5, QuorumCert: &types.QuorumCert{
		ProposedBlockInfo: &types.BlockInfo{Hash: common.HexToHash("0x904"), Round: 4, Number: big.NewInt(904)}, GapNumber: 450}}
	enc, err := extra.EncodeToBytes()
	if err != nil {
		t.Fatal(err)
	}
	return &types.Header{Number: big.NewInt(905), ParentHash: common.HexToHash("0x904"), Coinbase: crypto.PubkeyToAddress(profileTestKey.PublicKey),
		Difficulty: big.NewInt(1), GasLimit: 1, Time: 1, Extra: enc}
}

// profileMessages are the messages the vectors sign: name -> scheme.
func profileMessages(t *testing.T, x *XDPoS_v2) map[string]*profileScheme {
	h := profileHeader(t)
	return map[string]*profileScheme{
		"vote5":    x.profileVote(profVoteInfo, 450),
		"vote6":    x.profileVote(&types.BlockInfo{Hash: common.HexToHash("0x45"), Round: 6, Number: big.NewInt(906)}, 450),
		"timeout5": x.profileTimeout(5, 450),
		"seal905":  x.profileSeal(h, 5, 450),
	}
}

// TestProfileDumpMessages prints the messages to sign (PROFILE_DUMP=1).
func TestProfileDumpMessages(t *testing.T) {
	if os.Getenv("PROFILE_DUMP") == "" {
		t.Skip("PROFILE_DUMP not set")
	}
	for _, pair := range []string{"ecdsa+falcon512", "ecdsa+leanxmss"} {
		x := profileEngine(t, pair, xonersPK(t, pair))
		for name, s := range profileMessages(t, x) {
			fmt.Printf("DUMP %s %s %s %s\n", pair, name, s.intent.Kind, hex.EncodeToString(s.msg[:]))
		}
	}
}

// item is ECDSA over msg[:32] then the PQ half.
func profileItem(t *testing.T, s *profileScheme, pq []byte) []byte {
	t.Helper()
	ec, err := crypto.Sign(s.msg[:32], profileTestKey)
	if err != nil {
		t.Fatal(err)
	}
	return append(ec, pq...)
}

// xonersPK is the PQ public key of the xOneRS vectors for pair.
func xonersPK(t *testing.T, pair string) []byte {
	t.Helper()
	raw, err := os.ReadFile("../../../../crypto/pqprofile/testdata/xoners-profile-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Falcon struct{ PK string } `json:"falcon512"`
		Lean   struct{ PK string } `json:"leanxmss"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if pair == "ecdsa+leanxmss" {
		return mustHex(t, v.Lean.PK)
	}
	return mustHex(t, v.Falcon.PK)
}

type profCase struct {
	pair string
	x    *XDPoS_v2
	msgs map[string]*profileScheme
	sig  func(name string) []byte
}

func profCases(t *testing.T) []profCase {
	v := loadProfileVectors(t)
	var out []profCase
	for _, c := range []struct{ pair, short, pk string }{{"ecdsa+falcon512", "falcon512", v.FalconPK}, {"ecdsa+leanxmss", "leanxmss", v.LeanPK}} {
		x := profileEngine(t, c.pair, mustHex(t, c.pk))
		short := c.short
		out = append(out, profCase{pair: c.pair, x: x, msgs: profileMessages(t, x), sig: func(name string) []byte {
			h, ok := v.Sigs[short+"/"+name]
			if !ok {
				t.Fatalf("no vector %s/%s", short, name)
			}
			return mustHex(t, h)
		}})
	}
	return out
}

func TestProfileVectorsMatchMessages(t *testing.T) {
	// The PQ halves were signed by xOneRS over the messages this engine
	// builds: if the engine's message changes, these tests fail.
	for _, c := range profCases(t) {
		for name, s := range c.msgs {
			if !pqprofile.TrailerOK(&s.msg, s.intent.Kind) {
				t.Fatalf("%s %s: bad trailer", c.pair, name)
			}
		}
	}
}

func TestProfileItemAccepts(t *testing.T) {
	want := crypto.PubkeyToAddress(profileTestKey.PublicKey)
	for _, c := range profCases(t) {
		for _, name := range []string{"vote5", "vote6", "timeout5", "seal905"} {
			who, err := c.msgs[name].item(profileItem(t, c.msgs[name], c.sig(name)))
			if err != nil || who != want {
				t.Fatalf("%s %s: got %v, %v", c.pair, name, who, err)
			}
		}
	}
}

// TestProfileFailClosed: a valid ECDSA half with an invalid or missing PQ half
// is refused for every message kind (seal, vote, timeout), whole or in a
// certificate.
func TestProfileFailClosed(t *testing.T) {
	other, _ := crypto.GenerateKey()
	for _, c := range profCases(t) {
		for _, name := range []string{"vote5", "timeout5", "seal905"} {
			s := c.msgs[name]
			good := profileItem(t, s, c.sig(name))
			flip := func(at int) []byte { b := append([]byte(nil), good...); b[at] ^= 0x01; return b }
			ecOther, _ := crypto.Sign(s.msg[:32], other)
			bad := map[string][]byte{
				"missing PQ half (65 B)":   good[:65],
				"PQ half truncated":        good[:len(good)-1],
				"extra byte":               append(append([]byte(nil), good...), 0),
				"PQ half flipped (middle)": flip(65 + (len(good)-65)/2),
				"PQ half flipped (last)":   flip(len(good) - 1),
				"PQ half of another msg":   profileItem(t, s, c.sig(map[string]string{"vote5": "vote6", "timeout5": "vote5", "seal905": "timeout5"}[name])),
				"PQ half all zero":         append(append([]byte(nil), good[:65]...), make([]byte, len(good)-65)...),
				"signer without a key row": append(ecOther, good[65:]...),
				"ECDSA half flipped":       flip(10),
			}
			for what, item := range bad {
				if who, err := s.item(item); err == nil {
					t.Fatalf("%s %s: %s accepted (signer %v)", c.pair, name, what, who)
				} else if !errors.Is(err, errProfileItem) {
					t.Fatalf("%s %s: %s: error %v is not errProfileItem", c.pair, name, what, err)
				}
				// In a certificate one refused item refuses the whole.
				if _, _, err := s.certSigners([]types.Signature{good, item}, 10); err == nil {
					t.Fatalf("%s %s: certificate with %s accepted", c.pair, name, what)
				}
			}
			if _, signers, err := s.certSigners([]types.Signature{good, good}, 10); err != nil || len(signers) != 1 {
				t.Fatalf("%s %s: duplicate item: %v %v", c.pair, name, signers, err)
			}
			if _, _, err := s.certSigners([]types.Signature{good, good}, 1); err == nil {
				t.Fatalf("%s %s: more items than the committee accepted", c.pair, name)
			}
		}
	}
}

func TestProfileLeafRule(t *testing.T) {
	for _, c := range profCases(t) {
		if c.pair != "ecdsa+leanxmss" {
			continue
		}
		// origin 5, stride 3: vote r5 leaf 1, timeout r5 leaf 2, seal r5 leaf 3, vote r6 leaf 4.
		for name, sig := range map[string]string{"vote5": "vote5@4", "vote6": "vote6@7"} {
			s := c.msgs[name]
			if _, err := s.item(profileItem(t, s, c.sig(sig))); err == nil || !strings.Contains(err.Error(), "leaf") {
				t.Fatalf("%s signed at the wrong leaf: %v", sig, err)
			}
		}
		// A leaf outside the row's range is refused.
		s := *c.msgs["vote6"]
		s.keys = append([]params.PQProfileKey(nil), s.keys...)
		s.keys[0].Leaves = &[2]uint32{0, 3}
		if _, err := s.item(profileItem(t, &s, c.sig("vote6"))); err == nil {
			t.Fatal("leaf outside the row range accepted")
		}
		// No range at all on a stateful pair is refused.
		s.keys[0].Leaves = nil
		if _, err := s.item(profileItem(t, &s, c.sig("vote6"))); err == nil {
			t.Fatal("stateful row without a range accepted")
		}
	}
}

func TestProfileHooks(t *testing.T) {
	me := crypto.PubkeyToAddress(profileTestKey.PublicKey)
	mns := []common.Address{me, {1}}
	for _, c := range profCases(t) {
		x := c.x
		vote := x.profileVote(profVoteInfo, 450)
		good := profileItem(t, vote, c.sig("vote5"))
		bad := append(append([]byte(nil), good[:65]...), make([]byte, len(good)-65)...)
		// Vote messages from peers.
		if ok, who, err := x.verifyRoleSignature(nil, pqRoleVote, 450, common.Hash{}, nil, good, mns, vote); err != nil || !ok || who != me {
			t.Fatalf("%s role vote: %v %v %v", c.pair, ok, who, err)
		}
		for _, item := range [][]byte{bad, good[:65]} {
			if ok, _, err := x.verifyRoleSignature(nil, pqRoleVote, 450, common.Hash{}, nil, item, mns, vote); err == nil || ok {
				t.Fatalf("%s role vote with bad PQ half accepted", c.pair)
			}
		}
		if ok, _, err := x.verifyRoleSignature(nil, pqRoleVote, 450, common.Hash{}, nil, good, []common.Address{{1}}, vote); err != nil || ok {
			t.Fatalf("%s role vote from a non-member: %v %v", c.pair, ok, err)
		}
		// The pool keeps the valid subset and reports the rest.
		valid, signers, _, err := x.verifyPoolSignatures(nil, pqRoleVote, 450, common.Hash{}, nil, []types.Signature{bad, good, good[:65]}, mns, vote)
		if err == nil || len(valid) != 1 || signers[0] != me {
			t.Fatalf("%s pool: %d valid, %v", c.pair, len(valid), err)
		}
		// Timeout message.
		to := x.profileTimeout(5, 450)
		if to.intent.Epoch != 0 || to.intent.Gap != 0 || to.intent.KeysetHash != (common.Hash{}) {
			t.Fatalf("%s roundOnly timeout keeps head fields", c.pair)
		}
		tgood := profileItem(t, to, c.sig("timeout5"))
		if ok, _, err := x.verifyRoleSignature(nil, pqRoleTimeout, 450, common.Hash{}, nil, tgood, mns, to); err != nil || !ok {
			t.Fatalf("%s timeout: %v", c.pair, err)
		}
		if ok, _, err := x.verifyRoleSignature(nil, pqRoleTimeout, 450, common.Hash{}, nil, tgood[:65], mns, to); err == nil || ok {
			t.Fatalf("%s timeout without PQ half accepted", c.pair)
		}
		// Seal: Author (ecrecoverWith) checks both halves from the header alone.
		h := profileHeader(t)
		seal := x.profileSeal(h, 5, 450)
		h.Validator = profileItem(t, seal, c.sig("seal905"))
		if who, err := x.ecrecoverWith(h); err != nil || who != me {
			t.Fatalf("%s seal: %v %v", c.pair, who, err)
		}
		for what, v := range map[string][]byte{"65 B": h.Validator[:65], "zero PQ half": append(append([]byte(nil), h.Validator[:65]...), make([]byte, len(h.Validator)-65)...)} {
			h2 := types.CopyHeader(h)
			h2.Validator = v
			if who, err := x.ecrecoverWith(h2); err == nil {
				t.Fatalf("%s seal with %s accepted as %v", c.pair, what, who)
			}
		}
		// The seal over another header (another time) is refused.
		h3 := types.CopyHeader(h)
		h3.Time++
		if _, err := x.ecrecoverWith(h3); err == nil {
			t.Fatalf("%s seal moved to another header accepted", c.pair)
		}
		// Block 900 (last V1) is not a profile block.
		if x.profileActive(900) || !x.profileActive(901) {
			t.Fatalf("%s profileActive boundary", c.pair)
		}
	}
	// A chain without a profile row keeps the classical path.
	x := &XDPoS_v2{config: &params.XDPoSConfig{Epoch: 900}, chainConfig: &params.ChainConfig{ChainID: big.NewInt(5054)}}
	if x.profileVote(profVoteInfo, 450) != nil || x.profileTimeout(5, 450) != nil || x.profileActive(1000) {
		t.Fatal("classical chain took the profile path")
	}
}
