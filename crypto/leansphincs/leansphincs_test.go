// Copyright (c) 2026 XDC Network

package leansphincs

import (
	"bufio"
	"encoding/hex"
	"os"
	"testing"
)

// The upstream known answer (crates/lean_sphincs/tests/lean_sphincs/known_answer.hex,
// as xOneRS testdata/lean_sphincs_known_answer.hex): the public key of seed
// S[i] = 37 i + 11 and its signature of m[i] = 7 i + 3.
func known(t *testing.T) (pk, m, sig []byte) {
	f, err := os.Open("testdata/lean_sphincs_known_answer.hex")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	var lines [][]byte
	for sc.Scan() {
		b, err := hex.DecodeString(sc.Text())
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, b)
	}
	m = make([]byte, MessageLen)
	for i := range m {
		m[i] = byte(7*i + 3)
	}
	return lines[0], m, lines[1]
}

func TestKnownAnswer(t *testing.T) {
	if SignatureLen != 5646 {
		t.Fatalf("SignatureLen %d", SignatureLen)
	}
	pk, m, sig := known(t)
	if !Verify(pk, m, sig) {
		t.Fatal("known answer does not verify")
	}
	for _, at := range []int{0, 17, 18, 100, 3000, 5000, SignatureLen - 1} {
		bad := append([]byte(nil), sig...)
		bad[at] ^= 1
		if Verify(pk, m, bad) {
			t.Fatalf("flipped signature byte %d verifies", at)
		}
	}
	m2 := append([]byte(nil), m...)
	m2[35] ^= 1
	if Verify(pk, m2, sig) {
		t.Fatal("flipped message verifies")
	}
	pk2 := append([]byte(nil), pk...)
	pk2[20] ^= 1
	if Verify(pk2, m, sig) {
		t.Fatal("flipped key verifies")
	}
	if Verify(pk, m, sig[1:]) || Verify(pk, m[1:], sig) {
		t.Fatal("short input verifies")
	}
}
