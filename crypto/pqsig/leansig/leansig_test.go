package leansig

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"
)

// Plonky3 369449ef koala-bear/src/poseidon1.rs test_poseidon_width_16 / _24.
func TestPoseidon1KnownAnswers(t *testing.T) {
	s16 := make([]uint32, 16)
	for i := range s16 {
		s16[i] = uint32(i)
	}
	perm(s16)
	want16 := []uint32{610090613, 935319874, 1893335292, 796792199, 356405232, 552237741, 55134556,
		1215104204, 1823723405, 1133298033, 1780633798, 1453946561, 710069176, 1128629550,
		1917333254, 1175481618}
	s24 := make([]uint32, 24)
	for i := range s24 {
		s24[i] = uint32(i)
	}
	perm(s24)
	want24 := []uint32{511672087, 215882318, 237782537, 740528428, 712760904, 54615367, 751514671, 110231969,
		1905276435, 992525666, 918312360, 18628693, 749929200, 1916418953, 691276896,
		1112901727, 1163558623, 882867603, 673396520, 1480278156, 1402044758, 1693467175,
		1766273044, 433841551}
	for i := range want16 {
		if s16[i] != want16[i] {
			t.Fatalf("width 16: %v", s16)
		}
	}
	for i := range want24 {
		if s24[i] != want24[i] {
			t.Fatalf("width 24: %v", s24)
		}
	}
}

type row struct {
	leaf uint32
	msg  []byte
	ssz  []byte
}

type consensusRow struct {
	ChainID         uint64 `json:"chain_id"`
	Round           uint64 `json:"round"`
	ActivationRound uint64 `json:"activation_round"`
	MsgType         uint8  `json:"msg_type"`
	Hash            string `json:"hash"`
	Leaf            uint32 `json:"leaf"`
	Message         string `json:"message"`
	Signature       string `json:"signature"`
}

func unhex(t *testing.T, s string) []byte {
	b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// testdata/leansig_0017.json is xOneRS crates/xone-evm/tests/vectors/leansig_0017.json
// (sha256 9fcfc2c3...6f3aab), made by upstream leanSig c08a3bae and checked by leanSpec 657c740f.
func load(t *testing.T) ([]byte, []row, []consensusRow) {
	raw, err := os.ReadFile("testdata/leansig_0017.json")
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		PublicKey string         `json:"public_key"`
		Vectors   []consensusRow `json:"vectors"`
		Consensus []consensusRow `json:"consensus"`
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	var rows []row
	for _, v := range append(append([]consensusRow{}, d.Vectors...), d.Consensus...) {
		rows = append(rows, row{v.Leaf, unhex(t, v.Message), unhex(t, v.Signature)})
	}
	return unhex(t, d.PublicKey), rows, d.Consensus
}

func wire(leaf uint32, ssz []byte) []byte {
	return append(binary.LittleEndian.AppendUint32(nil, leaf), ssz...)
}

func TestUpstreamSignaturesVerifyOnTheXOneWire(t *testing.T) {
	pk, rows, _ := load(t)
	if len(pk) != PublicKeyLen || len(rows) != 12 {
		t.Fatalf("pk %d rows %d", len(pk), len(rows))
	}
	for _, r := range rows {
		if len(r.ssz) != SSZSignatureLen {
			t.Fatalf("ssz len %d", len(r.ssz))
		}
		sig := wire(r.leaf, r.ssz)
		if l, ok := SignatureLeaf(sig); !ok || l != r.leaf {
			t.Fatalf("leaf %d", r.leaf)
		}
		if !Verify(pk, r.msg, sig) {
			t.Fatalf("leaf %d does not verify", r.leaf)
		}
	}
}

func TestTamperedSignaturesKeysAndMessagesAreRefused(t *testing.T) {
	pk, rows, _ := load(t)
	r := rows[1]
	good := wire(r.leaf, r.ssz)
	clone := func(b []byte) []byte { return append([]byte{}, b...) }
	for _, at := range []int{0, 4 + 40, 4 + 1000, 4 + 1040, 4 + 1060, 4 + 1100, SignatureLen - 1, 100} {
		s := clone(good)
		s[at] ^= 1
		if Verify(pk, r.msg, s) {
			t.Fatalf("flipped byte %d verifies", at)
		}
	}
	if Verify(pk, r.msg, wire(r.leaf+1, r.ssz)) || Verify(pk, rows[2].msg, good) {
		t.Fatal("wrong leaf or message verifies")
	}
	badPK := clone(pk)
	badPK[0] ^= 1
	badMsg := clone(r.msg)
	badMsg[31] ^= 1
	cases := []struct {
		pk, msg, sig []byte
	}{
		{badPK, r.msg, good},
		{pk, badMsg, good},
		{pk[:51], r.msg, good},
		{append(clone(pk), 0), r.msg, good},
		{pk, r.msg[:31], good},
		{pk, append(clone(r.msg), 0), good},
		{pk, r.msg, good[:SignatureLen-1]},
		{pk, r.msg, append(clone(good), 0)},
		{pk, r.msg, r.ssz}, // the SSZ signature without the leaf prefix
	}
	for i, c := range cases {
		if Verify(c.pk, c.msg, c.sig) {
			t.Fatalf("case %d verifies", i)
		}
	}
	for _, at := range []int{0, 32, 36} { // an SSZ offset moved
		s := clone(good)
		s[4+at] += 32
		if Verify(pk, r.msg, s) {
			t.Fatalf("offset %d verifies", at)
		}
	}
	// a non-canonical field element (the prime itself) in the signature and the key
	pb := binary.LittleEndian.AppendUint32(nil, p)
	s := clone(good)
	copy(s[4+40:], pb)
	k := clone(pk)
	copy(k, pb)
	if Verify(pk, r.msg, s) || Verify(k, r.msg, good) {
		t.Fatal("non-canonical element verifies")
	}
}

func TestConsensusVectorsVerifyOnlyAtTheirV06Leaf(t *testing.T) {
	pk, _, cs := load(t)
	for _, c := range cs {
		var h [32]byte
		copy(h[:], unhex(t, c.Hash))
		m := ConsensusMessage(c.ChainID, c.MsgType, h)
		if hex.EncodeToString(m[:]) != strings.TrimPrefix(c.Message, "0x") {
			t.Fatalf("message %x", m)
		}
		sig := wire(c.Leaf, unhex(t, c.Signature))
		if !VerifyConsensus(pk, c.ChainID, c.Round, c.ActivationRound, c.MsgType, h, sig) {
			t.Fatalf("leaf %d does not verify", c.Leaf)
		}
		other := h
		other[0] ^= 1
		if VerifyConsensus(pk, c.ChainID+1, c.Round, c.ActivationRound, c.MsgType, h, sig) ||
			VerifyConsensus(pk, c.ChainID, c.Round+1, c.ActivationRound, c.MsgType, h, sig) ||
			VerifyConsensus(pk, c.ChainID, c.Round, c.ActivationRound, (c.MsgType+1)%3, h, sig) ||
			VerifyConsensus(pk, c.ChainID, c.Round, c.ActivationRound+1, c.MsgType, h, sig) ||
			VerifyConsensus(pk, c.ChainID, c.Round, c.ActivationRound, c.MsgType, other, sig) {
			t.Fatalf("leaf %d verifies a changed input", c.Leaf)
		}
	}
}

// testdata/leaf_rule_v06.tsv is xOneRS spec/pq/vectors/leaf_rule_v06.tsv, column expected_pop_reserved.
func TestConsensusLeafMatchesTheV06LeafRuleVectors(t *testing.T) {
	f, err := os.Open("testdata/leaf_rule_v06.tsv")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	n := 0
	for sc := bufio.NewScanner(f); sc.Scan(); {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		c := strings.Split(line, "\t")
		round, _ := strconv.ParseUint(c[0], 10, 64)
		act, _ := strconv.ParseUint(c[1], 10, 64)
		slot, _ := strconv.ParseUint(c[2], 10, 64)
		want, werr := strconv.ParseUint(c[4], 10, 32)
		got, ok := uint32(0), false
		if slot < 256 {
			got, ok = ConsensusLeaf(round, act, uint8(slot))
		}
		if ok != (werr == nil) || (ok && uint64(got) != want) {
			t.Fatalf("%q: got %d %v", line, got, ok)
		}
		n++
	}
	if n < 10 {
		t.Fatal("too few rows")
	}
}

func TestSizesMatchLeanSpecProdConfig(t *testing.T) {
	if 32*8*4+7*4+46*8*4+3*4 != SSZSignatureLen || SignatureLen != 2540 || (8+5)*4 != PublicKeyLen {
		t.Fatal("sizes")
	}
	for _, rc := range [][][]uint32{rc16s, rc24s} {
		for _, r := range rc {
			for _, v := range r {
				if v >= p {
					t.Fatal("round constant not canonical")
				}
			}
		}
	}
}
