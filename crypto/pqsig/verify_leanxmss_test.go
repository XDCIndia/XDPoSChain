// Copyright (c) 2026 XDC Network

package pqsig

import (
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

// Vectors: EthLib tests/cryptography/xmss at c4474ed4 (CC0-1.0), verify rows
// of ethlib.tsv; leanEthereum/leanVM f8e8dad1 leanxmss160 known answer
// (sha256 39da75d1...8245), message byte i = 7*i+3.

func TestLeanXMSS2L16EthLib(t *testing.T) {
	data, err := os.ReadFile("testdata/leanxmss/ethlib_verify.tsv")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		msg, _ := hex.DecodeString(f[4])
		pk, _ := hex.DecodeString(f[5])
		sig, _ := hex.DecodeString(f[6])
		want := f[7] == "true"
		if got := VerifyLeanXMSS2L16(pk, msg, sig); got != want {
			t.Errorf("%s: got %v want %v", f[1], got, want)
		}
		n++
	}
	if n != 6 {
		t.Fatalf("%d rows, want 6", n)
	}
}

func TestLeanXMSS160KnownAnswer(t *testing.T) {
	data, err := os.ReadFile("testdata/leanxmss/leanxmss160_known_answer.hex")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	pk, _ := hex.DecodeString(lines[0])
	sig, _ := hex.DecodeString(lines[1])
	msg := make([]byte, 40)
	for i := range msg {
		msg[i] = byte(7*i + 3)
	}
	if !VerifyLeanXMSS160(pk, msg, sig) {
		t.Fatal("known answer does not verify")
	}
	for _, c := range []struct {
		name         string
		pk, msg, sig []byte
	}{
		{"msg.flip", pk, flip(msg, 0), sig},
		{"sig.flip", pk, msg, flip(sig, 100)},
		{"pk.flip", flip(pk, 0), msg, sig},
		{"msg.short", pk, msg[:39], sig},
		{"sig.short", pk, msg, sig[:len(sig)-1]},
	} {
		if VerifyLeanXMSS160(c.pk, c.msg, c.sig) {
			t.Errorf("%s verifies", c.name)
		}
	}
	// The account path keeps refusing the stateful schemes.
	if Verify(AlgLeanXMSS160, pk, msg, sig) == StatusOK {
		t.Fatal("Verify accepts 0x0016")
	}
}
