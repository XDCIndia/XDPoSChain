// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The go-ethereum library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the go-ethereum library. If not, see <http://www.gnu.org/licenses/>.
package pqsig

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

type hexBytes []byte

func (h *hexBytes) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := hex.DecodeString(s)
	*h = v
	return err
}

type acvpTest struct {
	TcID       int      `json:"tcId"`
	TestPassed bool     `json:"testPassed"`
	Pk         hexBytes `json:"pk"`
	Message    hexBytes `json:"message"`
	Context    hexBytes `json:"context"`
	Signature  hexBytes `json:"signature"`
	Reason     string   `json:"reason"`
}

// TestACVP runs the NIST ACVP sigVer vectors for the external interface in
// pure mode (testdata/acvp_sigver.json.gz names the source vector sets).
func TestACVP(t *testing.T) {
	f, err := os.Open("testdata/acvp_sigver.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var sets struct {
		MLDSA65 []acvpTest `json:"mldsa65"`
		SLHDSA  []acvpTest `json:"slhdsa"`
	}
	if err := json.NewDecoder(z).Decode(&sets); err != nil {
		t.Fatal(err)
	}
	for _, s := range []struct {
		name   string
		tests  []acvpTest
		verify func(pk, sig, msg, ctx []byte) bool
	}{
		{"ML-DSA-65", sets.MLDSA65, verifyMLDSA65},
		{"SLH-DSA-SHA2-128s", sets.SLHDSA, verifySLHDSASHA2128s},
	} {
		if len(s.tests) < 14 {
			t.Fatalf("%s: have %d vectors, want at least 14", s.name, len(s.tests))
		}
		for _, tc := range s.tests {
			if got := s.verify(tc.Pk, tc.Signature, tc.Message, tc.Context); got != tc.TestPassed {
				t.Errorf("%s tcId %d (%s): verify = %v, want %v", s.name, tc.TcID, tc.Reason, got, tc.TestPassed)
			}
		}
	}
}

// liveVectors are the 5051 vectors in testdata/live5051.json; "_source" there
// names the block and the registry keys they come from.
type liveVectors struct {
	MLDSA65 struct{ Pk, OtherPk, Sig, Msg hexBytes } `json:"mldsa65"`
	SLHDSA  struct{ Pk, Sig, Msg hexBytes }          `json:"slhdsa"`
}

func loadLive(t testing.TB) liveVectors {
	t.Helper()
	b, err := os.ReadFile("testdata/live5051.json")
	if err != nil {
		t.Fatal(err)
	}
	var v liveVectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func flip(b []byte, i int) []byte {
	c := append([]byte(nil), b...)
	c[i] ^= 1
	return c
}

func TestLive5051(t *testing.T) {
	v := loadLive(t)
	m, s := v.MLDSA65, v.SLHDSA
	for _, tc := range []struct {
		name string
		got  bool
		want bool
	}{
		{"mldsa65 block 2700 seal", MLDSA65Verify(m.Pk, m.Sig, m.Msg), true},
		{"mldsa65 tampered sig", MLDSA65Verify(m.Pk, flip(m.Sig, 100), m.Msg), false},
		{"mldsa65 tampered msg", MLDSA65Verify(m.Pk, m.Sig, flip(m.Msg, 0)), false},
		{"mldsa65 other validator key", MLDSA65Verify(m.OtherPk, m.Sig, m.Msg), false},
		{"mldsa65 short key", MLDSA65Verify(m.Pk[1:], m.Sig, m.Msg), false},
		{"mldsa65 short sig", MLDSA65Verify(m.Pk, m.Sig[1:], m.Msg), false},
		{"mldsa65 empty", MLDSA65Verify(nil, nil, nil), false},
		{"slhdsa valid", SLHDSASHA2128sVerify(s.Pk, s.Sig, s.Msg), true},
		{"slhdsa tampered sig", SLHDSASHA2128sVerify(s.Pk, flip(s.Sig, 100), s.Msg), false},
		{"slhdsa tampered msg", SLHDSASHA2128sVerify(s.Pk, s.Sig, flip(s.Msg, 0)), false},
		{"slhdsa wrong key", SLHDSASHA2128sVerify(flip(s.Pk, 0), s.Sig, s.Msg), false},
		{"slhdsa short key", SLHDSASHA2128sVerify(s.Pk[1:], s.Sig, s.Msg), false},
		{"slhdsa short sig", SLHDSASHA2128sVerify(s.Pk, s.Sig[1:], s.Msg), false},
		{"slhdsa empty", SLHDSASHA2128sVerify(nil, nil, nil), false},
	} {
		if tc.got != tc.want {
			t.Errorf("%s: verify = %v, want %v", tc.name, tc.got, tc.want)
		}
	}
}

func BenchmarkMLDSA65Verify(b *testing.B) {
	v := loadLive(b)
	for b.Loop() {
		MLDSA65Verify(v.MLDSA65.Pk, v.MLDSA65.Sig, v.MLDSA65.Msg)
	}
}

func BenchmarkSLHDSASHA2128sVerify(b *testing.B) {
	v := loadLive(b)
	for b.Loop() {
		SLHDSASHA2128sVerify(v.SLHDSA.Pk, v.SLHDSA.Sig, v.SLHDSA.Msg)
	}
}

// TestMLDSA65SignRoundTrip checks that MLDSA65Sign produces a signature that
// MLDSA65Verify accepts and that the same seed always gives the same bytes.
func TestMLDSA65SignRoundTrip(t *testing.T) {
	seed, pk, err := MLDSA65GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("xone-hybrid-v1 test message for chain 5051")
	sig, ok := MLDSA65Sign(seed, msg)
	if !ok {
		t.Fatal("MLDSA65Sign returned ok=false")
	}
	if len(sig) != MLDSA65SignatureSize {
		t.Fatalf("signature length %d, want %d", len(sig), MLDSA65SignatureSize)
	}
	if !MLDSA65Verify(pk, sig, msg) {
		t.Error("MLDSA65Verify rejected a just-produced signature")
	}
	// Determinism: sign again, must match.
	sig2, _ := MLDSA65Sign(seed, msg)
	if string(sig) != string(sig2) {
		t.Error("MLDSA65Sign is not deterministic")
	}
	// Wrong message: must fail.
	if MLDSA65Verify(pk, sig, append(msg, 0)) {
		t.Error("MLDSA65Verify accepted a signature over a different message")
	}
}

// TestMLDSA65KeyFromSeed checks that MLDSA65KeyFromSeed matches MLDSA65GenerateKey.
func TestMLDSA65KeyFromSeed(t *testing.T) {
	seed, pk, err := MLDSA65GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	got := MLDSA65KeyFromSeed(seed)
	if len(got) != MLDSA65PublicKeySize {
		t.Fatalf("public key length %d, want %d", len(got), MLDSA65PublicKeySize)
	}
	if string(got) != string(pk) {
		t.Error("MLDSA65KeyFromSeed does not match MLDSA65GenerateKey")
	}
}

// TestMLDSA65SignWithLiveKey checks that MLDSA65Sign produces a signature
// MLDSA65Verify accepts using the live-5051 public key. We only have the
// public key (not the seed), so we generate a fresh key for the sign half and
// verify against the generated key.
// signKAT is the known-answer vector in testdata/sign_kat.json.
type signKAT struct {
	Seed hexBytes `json:"seed"`
	Msg  hexBytes `json:"msg"`
	Pk   hexBytes `json:"pk"`
	Sig  hexBytes `json:"sig"`
}

// TestMLDSA65SignKAT pins the sign output for a fixed seed to a precomputed
// vector (testdata/sign_kat.json). This catches any future circl change that
// keeps round-trips green but alters the wire bytes.
func TestMLDSA65SignKAT(t *testing.T) {
	b, err := os.ReadFile("testdata/sign_kat.json")
	if err != nil {
		t.Fatal(err)
	}
	var v signKAT
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	var seed [MLDSA65SeedSize]byte
	if copy(seed[:], v.Seed) != MLDSA65SeedSize {
		t.Fatal("seed in KAT file has wrong length")
	}
	pk := MLDSA65KeyFromSeed(seed)
	if !bytes.Equal(pk, v.Pk) {
		t.Error("MLDSA65KeyFromSeed does not match KAT public key")
	}
	sig, ok := MLDSA65Sign(seed, v.Msg)
	if !ok {
		t.Fatal("MLDSA65Sign returned ok=false")
	}
	if !bytes.Equal(sig, v.Sig) {
		t.Errorf("MLDSA65Sign output differs from KAT: got %s..., want %s...",
			hex.EncodeToString(sig[:8]), hex.EncodeToString([]byte(v.Sig)[:8]))
	}
	if !MLDSA65Verify(pk, sig, v.Msg) {
		t.Error("KAT sig does not verify")
	}
}

func TestMLDSA65SignVerifySeedConsistency(t *testing.T) {
	v := loadLive(t)
	// Verify the live signature still works.
	if !MLDSA65Verify(v.MLDSA65.Pk, v.MLDSA65.Sig, v.MLDSA65.Msg) {
		t.Fatal("live vector does not verify (broken baseline)")
	}
	// A fresh sign+verify round with a known seed (all-zero seed, only used in tests).
	var seed [MLDSA65SeedSize]byte
	pk := MLDSA65KeyFromSeed(seed)
	msg := v.MLDSA65.Msg
	sig, ok := MLDSA65Sign(seed, msg)
	if !ok {
		t.Fatal("MLDSA65Sign with all-zero seed returned ok=false")
	}
	if !MLDSA65Verify(pk, sig, msg) {
		t.Error("sign+verify with zero seed failed")
	}
}
