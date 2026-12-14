// Copyright (c) 2026 XDC Network

package pqprofile

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"
)

type vecIntent struct {
	Kind          string `json:"kind"`
	ChainID       uint64 `json:"chainId"`
	Genesis       string `json:"genesis"`
	ForkID        uint32 `json:"forkId"`
	ProfileID     uint32 `json:"profileId"`
	Round         uint64 `json:"round"`
	Epoch         uint64 `json:"epoch"`
	Gap           uint64 `json:"gap"`
	KeysetVersion uint32 `json:"keysetVersion"`
	KeysetHash    string `json:"keysetHash"`
	Payload       string `json:"payload"`
}

type vecSig struct {
	Kind  string `json:"kind"`
	Leaf  uint32 `json:"leaf"`
	Msg36 string `json:"msg36"`
	Sig   string `json:"sig"`
}

type vecKey struct {
	PK         string   `json:"pk"`
	Leaves     []uint32 `json:"leaves"`
	PopChainID uint64   `json:"popChainId"`
	PopProfile uint32   `json:"popProfileId"`
	PopOwner   string   `json:"popOwner"`
	PopMsg36   string   `json:"popMsg36"`
	Pop        string   `json:"pop"`
	Sigs       []vecSig `json:"sigs"`
}

type vectors struct {
	Messages []struct {
		Intent      vecIntent `json:"intent"`
		RoundOnlyOf bool      `json:"roundOnlyOf"`
		Preimage    string    `json:"preimage"`
		Msg36       string    `json:"msg36"`
	} `json:"messages"`
	Falcon512 vecKey `json:"falcon512"`
	LeanXMSS  vecKey `json:"leanxmss"`
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil {
		t.Fatalf("hex %q: %v", s, err)
	}
	return b
}

func kindOf(t *testing.T, s string) Kind {
	switch s {
	case "vote":
		return KindVote
	case "timeout":
		return KindTimeout
	case "seal":
		return KindSeal
	}
	t.Fatalf("kind %q", s)
	return 0
}

func loadVectors(t *testing.T) *vectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/xoners-profile-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return &v
}

func (vi vecIntent) intent(t *testing.T) Intent {
	i := Intent{Kind: kindOf(t, vi.Kind), ChainID: vi.ChainID, ForkID: vi.ForkID, ProfileID: vi.ProfileID,
		Round: vi.Round, Epoch: vi.Epoch, Gap: vi.Gap, KeysetVersion: vi.KeysetVersion}
	copy(i.Genesis[:], unhex(t, vi.Genesis))
	copy(i.KeysetHash[:], unhex(t, vi.KeysetHash))
	copy(i.Payload[:], unhex(t, vi.Payload))
	return i
}

// The typed message matches xOneRS byte for byte, preimage and msg36.
func TestTypedMessageMatchesXOneRS(t *testing.T) {
	v := loadVectors(t)
	if len(v.Messages) < 12 {
		t.Fatalf("have %d message vectors", len(v.Messages))
	}
	for n, m := range v.Messages {
		i := m.Intent.intent(t)
		if got := hex.EncodeToString(i.Preimage()); got != m.Preimage {
			t.Fatalf("row %d preimage\n got %s\nwant %s", n, got, m.Preimage)
		}
		msg := i.Msg36()
		if got := hex.EncodeToString(msg[:]); got != m.Msg36 {
			t.Fatalf("row %d msg36 got %s want %s", n, got, m.Msg36)
		}
		if !TrailerOK(&msg, i.Kind) {
			t.Fatalf("row %d trailer", n)
		}
	}
}

// The round-only timeout form of each timeout row is the following row of the file.
func TestRoundOnlyTimeoutMatchesXOneRS(t *testing.T) {
	v := loadVectors(t)
	seen := 0
	for n, m := range v.Messages {
		if !m.RoundOnlyOf {
			continue
		}
		full := v.Messages[n-1].Intent.intent(t)
		r := full.RoundOnlyTimeout(1)
		msg := r.Msg36()
		if got := hex.EncodeToString(msg[:]); got != m.Msg36 {
			t.Fatalf("row %d round-only msg36 got %s want %s", n, got, m.Msg36)
		}
		seen++
	}
	if seen != 3 {
		t.Fatalf("round-only rows %d, want 3", seen)
	}
}

func checkPair(t *testing.T, p Pair, k vecKey) {
	pk := unhex(t, k.PK)
	for _, s := range k.Sigs {
		kind := kindOf(t, s.Kind)
		var m Msg36
		copy(m[:], unhex(t, s.Msg36))
		sig := unhex(t, s.Sig)
		leaf, carried, ok := p.Verify(pk, &m, kind, sig)
		if !ok {
			t.Fatalf("%v %s: valid xOneRS signature refused", p, s.Kind)
		}
		if carried != p.Stateful() || (p.Stateful() && leaf != s.Leaf) {
			t.Fatalf("%v %s: leaf %d carried %v, want %d", p, s.Kind, leaf, carried, s.Leaf)
		}
		// Another kind's trailer is refused before the signature.
		other := KindVote
		if kind == KindVote {
			other = KindSeal
		}
		if _, _, ok := p.Verify(pk, &m, other, sig); ok {
			t.Fatalf("%v %s verified as %v", p, s.Kind, other)
		}
		// One flipped bit anywhere in the message, signature or key is refused.
		for _, at := range []int{0, 31} {
			bad := m
			bad[at] ^= 1
			if _, _, ok := p.Verify(pk, &bad, kind, sig); ok {
				t.Fatalf("%v %s: flipped message byte %d verified", p, s.Kind, at)
			}
		}
		for _, at := range []int{1, len(sig) / 2, len(sig) - 1} {
			bad := append([]byte(nil), sig...)
			bad[at] ^= 0x10
			if _, _, ok := p.Verify(pk, &m, kind, bad); ok {
				t.Fatalf("%v %s: flipped signature byte %d verified", p, s.Kind, at)
			}
		}
		badPK := append([]byte(nil), pk...)
		badPK[len(badPK)-1] ^= 1
		if _, _, ok := p.Verify(badPK, &m, kind, sig); ok {
			t.Fatalf("%v %s: flipped key verified", p, s.Kind)
		}
		// Wrong lengths are refused.
		if _, _, ok := p.Verify(pk, &m, kind, sig[:len(sig)-1]); ok {
			t.Fatalf("%v short signature verified", p)
		}
		if _, _, ok := p.Verify(pk, &m, kind, nil); ok {
			t.Fatalf("%v empty signature verified", p)
		}
	}
	var owner [20]byte
	copy(owner[:], unhex(t, k.PopOwner))
	m := PopMsg36(k.PopChainID, k.PopProfile, owner, pk)
	if got := hex.EncodeToString(m[:]); got != k.PopMsg36 {
		t.Fatalf("%v pop msg got %s want %s", p, got, k.PopMsg36)
	}
	pop := unhex(t, k.Pop)
	if !VerifyPop(p, k.PopChainID, k.PopProfile, owner, pk, pop) {
		t.Fatalf("%v valid pop refused", p)
	}
	if VerifyPop(p, k.PopChainID+1, k.PopProfile, owner, pk, pop) || VerifyPop(p, k.PopChainID, k.PopProfile+1, owner, pk, pop) {
		t.Fatalf("%v pop for another chain or profile verified", p)
	}
	owner[0] ^= 1
	if VerifyPop(p, k.PopChainID, k.PopProfile, owner, pk, pop) {
		t.Fatalf("%v pop for another owner verified", p)
	}
	// A pop never verifies as a consensus kind.
	for _, kind := range []Kind{KindVote, KindTimeout, KindSeal} {
		if _, _, ok := p.Verify(pk, &m, kind, pop); ok {
			t.Fatalf("%v pop verified as %v", p, kind)
		}
	}
}

func TestFalcon512MatchesXOneRS(t *testing.T) { checkPair(t, PairFalcon512, loadVectors(t).Falcon512) }

func TestLeanXMSSMatchesXOneRS(t *testing.T) { checkPair(t, PairLeanXMSS, loadVectors(t).LeanXMSS) }

// The Falcon header must be 0x29 on the wire; the library header 0x39 is refused.
func TestFalcon512LibraryHeaderRefused(t *testing.T) {
	k := loadVectors(t).Falcon512
	s := k.Sigs[0]
	var m Msg36
	copy(m[:], unhex(t, s.Msg36))
	sig := unhex(t, s.Sig)
	sig[0] = 0x39
	if _, _, ok := PairFalcon512.Verify(unhex(t, k.PK), &m, kindOf(t, s.Kind), sig); ok {
		t.Fatal("0x39 header verified")
	}
}

func leanKnownAnswer(t *testing.T) (pk, msg, sig []byte) {
	raw, err := os.ReadFile("testdata/leanxmss-known-answer.hex")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Fields(string(raw))
	pk, sig = unhex(t, lines[0]), unhex(t, lines[1])
	msg = make([]byte, 36)
	for i := range msg {
		msg[i] = byte(7*i + 3)
	}
	return
}

// leanVM's own known answer at leaf 0xA5C37E19 and its 11 reject cases.
func TestLeanXMSSKnownAnswer(t *testing.T) {
	pk, msg, sig := leanKnownAnswer(t)
	leaf, ok := VerifyLeanXMSS(pk, msg, sig)
	if !ok || leaf != 0xA5C37E19 {
		t.Fatalf("known answer: ok %v leaf %#x", ok, leaf)
	}
	f, err := os.Open("testdata/leanxmss-known-answer-rejects.hex")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	n := 0
	for sc.Scan() {
		name, rest, _ := strings.Cut(sc.Text(), " ")
		c := unhex(t, strings.ReplaceAll(rest, " ", ""))
		if _, ok := VerifyLeanXMSS(c[:36], c[36:72], c[72:]); ok {
			t.Fatalf("reject case %s verified", name)
		}
		n++
	}
	if n != 11 {
		t.Fatalf("%d reject cases, want 11", n)
	}
}

// Every row of the shared leaf-rule file (stride 3).
func TestLeafRuleSharedVectors(t *testing.T) {
	f, err := os.Open("testdata/leaf_rule.tsv")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	rows := 0
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		cols := strings.Split(line, "	")
		if len(cols) != 4 {
			t.Fatalf("row %q", line)
		}
		round, _ := strconv.ParseUint(cols[0], 10, 64)
		origin, _ := strconv.ParseUint(cols[1], 10, 64)
		slot, _ := strconv.ParseUint(cols[2], 10, 64)
		r := LeafRule{OriginRound: origin, Stride: 3, EpochLen: 1}
		leaf, err := r.LeafForSlot(round, slot)
		if want, ok := strings.CutPrefix(cols[3], "reject:"); ok {
			if err == nil || err.Error() != want {
				t.Fatalf("row %q: got leaf %d err %v, want %s", line, leaf, err, want)
			}
		} else {
			w, _ := strconv.ParseUint(cols[3], 10, 64)
			if err != nil || uint64(leaf) != w {
				t.Fatalf("row %q: got %d %v", line, leaf, err)
			}
		}
		rows++
	}
	if rows < 80 {
		t.Fatalf("%d leaf-rule rows", rows)
	}
}

func TestStride4TimeoutSlotByGapParity(t *testing.T) {
	r := LeafRule{OriginRound: 1, Stride: 4, EpochLen: 900, GapLen: 450}
	if r.Slot(KindTimeout, 450) != 1+((450+450)/900)%2 || r.Slot(KindTimeout, 1350) != 1+((1350+450)/900)%2 {
		t.Fatal("stride-4 timeout slot")
	}
	if r.Slot(KindSeal, 0) != 3 || r.Slot(KindVote, 0) != 0 {
		t.Fatal("stride-4 slots")
	}
}
