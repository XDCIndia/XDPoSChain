// Copyright (c) 2026 XDC Network

package pqprofile

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// falcon1024Vectors is spec/pq/vectors/profile-falcon1024.json of xOneRS
// (crates/xone-pq-profile tests/falcon1024_vectors.rs): Rust-signed fn-dsa
// 0.4.0 Falcon-1024 vote, timeout and seal signatures and a proof of
// possession, key from seed 0x63, chain 5061, profile 1, owner 0xaa..aa.
type falcon1024Vectors struct {
	Pair     string `json:"pair"`
	Messages []struct {
		Intent   vecIntent `json:"intent"`
		Preimage string    `json:"preimage"`
		Msg36    string    `json:"msg36"`
	} `json:"messages"`
	Falcon1024 vecKey `json:"falcon1024"`
}

func loadFalcon1024Vectors(t *testing.T) *falcon1024Vectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/xoners-falcon1024-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v falcon1024Vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return &v
}

func TestFalcon1024PairShape(t *testing.T) {
	p, err := ParsePair("ecdsa+falcon1024")
	if err != nil || p != PairFalcon1024 || p.String() != "ecdsa+falcon1024" {
		t.Fatalf("parse %v %v", p, err)
	}
	if pk, sig := p.Sizes(); pk != 1793 || sig != 1280 || p.ItemSize() != 1345 || p.Stateful() {
		t.Fatalf("sizes %d %d item %d", pk, sig, p.ItemSize())
	}
}

// The typed messages of the Falcon-1024 fixture re-derive byte for byte.
func TestFalcon1024TypedMessagesMatchXOneRS(t *testing.T) {
	v := loadFalcon1024Vectors(t)
	if v.Pair != "ecdsa+falcon1024" || len(v.Messages) != 3 {
		t.Fatalf("fixture pair %q, %d messages", v.Pair, len(v.Messages))
	}
	for n, m := range v.Messages {
		i := m.Intent.intent(t)
		if got := hex.EncodeToString(i.Preimage()); got != m.Preimage {
			t.Fatalf("row %d preimage", n)
		}
		msg := i.Msg36()
		if got := hex.EncodeToString(msg[:]); got != m.Msg36 {
			t.Fatalf("row %d msg36", n)
		}
	}
}

// Every Rust-signed Falcon-1024 signature and the proof of possession verify,
// and tampering, another kind and another chain are refused (checkPair).
func TestFalcon1024MatchesXOneRS(t *testing.T) {
	checkPair(t, PairFalcon1024, loadFalcon1024Vectors(t).Falcon1024)
}

// No cross-degree acceptance: a Falcon-512 verifier refuses a Falcon-1024
// signature and key, and the Falcon-1024 verifier a Falcon-512 one; the
// library header 0x3a is refused as the profile header.
func TestFalcon1024CrossDegreeRefused(t *testing.T) {
	k := loadFalcon1024Vectors(t).Falcon1024
	pk := unhex(t, k.PK)
	for _, s := range k.Sigs {
		var m Msg36
		copy(m[:], unhex(t, s.Msg36))
		sig := unhex(t, s.Sig)
		kind := kindOf(t, s.Kind)
		if _, _, ok := PairFalcon512.Verify(pk, &m, kind, sig); ok {
			t.Fatal("Falcon-512 accepted a Falcon-1024 item")
		}
		lib := append([]byte(nil), sig...)
		lib[0] = 0x3a
		if _, _, ok := PairFalcon1024.Verify(pk, &m, kind, lib); ok {
			t.Fatal("accepted the library header")
		}
		if !VerifyFalcon1024(pk, m[:], kind.Tag(), sig) {
			t.Fatalf("%s refused", s.Kind)
		}
	}
	k5 := loadVectors(t).Falcon512
	for _, s := range k5.Sigs {
		var m Msg36
		copy(m[:], unhex(t, s.Msg36))
		if _, _, ok := PairFalcon1024.Verify(unhex(t, k5.PK), &m, kindOf(t, s.Kind), unhex(t, s.Sig)); ok {
			t.Fatal("Falcon-1024 accepted a Falcon-512 item")
		}
	}
}
