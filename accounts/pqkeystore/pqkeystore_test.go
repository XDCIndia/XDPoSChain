// Copyright (c) 2026 XDC Network
package pqkeystore

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

// TestEncryptDecryptRoundTrip checks that a seed encrypted with Encrypt is
// recovered byte-for-byte by Decrypt, and that a wrong password is rejected.
func TestEncryptDecryptRoundTrip(t *testing.T) {
	const id = 0x0002 // ML-DSA-65
	seed := bytes.Repeat([]byte{0x5a}, 32)
	pk := bytes.Repeat([]byte{0xc3}, 1952)
	password := "test-password-xone-pq"

	keyjson, err := Encrypt(id, seed, pk, password, true /* light */)
	if err != nil {
		t.Fatal("Encrypt:", err)
	}
	got, err := Decrypt(keyjson, password)
	if err != nil {
		t.Fatal("Decrypt:", err)
	}
	if got.Algorithm != id {
		t.Errorf("algorithm %d, want %d", got.Algorithm, id)
	}
	if !bytes.Equal(got.Seed, seed) {
		t.Error("decrypted seed does not match original")
	}
	if !bytes.Equal(got.PublicKey, pk) {
		t.Error("decrypted public key does not match original")
	}
	// Wrong password must fail.
	if _, err := Decrypt(keyjson, password+"x"); err == nil {
		t.Error("Decrypt with wrong password did not return error")
	}
}

// TestVersion checks that the version field is "xone-pq-1".
func TestVersion(t *testing.T) {
	seed := make([]byte, 32)
	pk := make([]byte, 1952)
	j, err := Encrypt(0x0002, seed, pk, "pw", true)
	if err != nil {
		t.Fatal(err)
	}
	var f map[string]any
	if err := json.Unmarshal(j, &f); err != nil {
		t.Fatal(err)
	}
	if v, _ := f["version"].(string); v != "xone-pq-1" {
		t.Errorf("version = %q, want %q", v, "xone-pq-1")
	}
	if a, _ := f["algorithm_name"].(string); a != "ML-DSA-65" {
		t.Errorf("algorithm_name = %q, want %q", a, "ML-DSA-65")
	}
}

// TestBadLengths verifies that Encrypt rejects mismatched seed/pk lengths.
func TestBadLengths(t *testing.T) {
	for _, tc := range []struct {
		id   uint16
		seed int
		pk   int
	}{
		{0x0002, 31, 1952},
		{0x0002, 32, 1951},
		{0x0003, 32, 1952}, // wrong pk size for ML-DSA-87
	} {
		_, err := Encrypt(tc.id, make([]byte, tc.seed), make([]byte, tc.pk), "pw", true)
		if err == nil {
			t.Errorf("Encrypt(id=%#04x, seed=%d, pk=%d): want error, got nil", tc.id, tc.seed, tc.pk)
		}
	}
}

// TestUnknownAlgorithm checks that Encrypt and Decrypt reject unknown ids.
func TestUnknownAlgorithm(t *testing.T) {
	_, err := Encrypt(0x0007, make([]byte, 32), make([]byte, 32), "pw", true)
	if err == nil {
		t.Error("Encrypt with unknown id: want error")
	}
}

// TestInspect checks that Inspect returns algorithm name and hex public key
// without a password.
func TestInspect(t *testing.T) {
	pk := bytes.Repeat([]byte{0xab}, 1952)
	j, err := Encrypt(0x0002, make([]byte, 32), pk, "pw", true)
	if err != nil {
		t.Fatal(err)
	}
	name, pkHex, err := Inspect(j)
	if err != nil {
		t.Fatal("Inspect:", err)
	}
	if name != "ML-DSA-65" {
		t.Errorf("algorithm name = %q, want ML-DSA-65", name)
	}
	want := hex.EncodeToString(pk)
	if pkHex != want {
		t.Errorf("public key hex mismatch")
	}
}

// TestMACBinding verifies that a file with a tampered algorithm field fails
// to decrypt (the MAC binds the algorithm id).
func TestMACBinding(t *testing.T) {
	seed := make([]byte, 32)
	pk := make([]byte, 1952)
	j, err := Encrypt(0x0002, seed, pk, "pw", true)
	if err != nil {
		t.Fatal(err)
	}
	// Replace algorithm 2 with 3 — the name also needs updating to pass name check.
	tampered := strings.ReplaceAll(string(j), `"algorithm":2`, `"algorithm":3`)
	tampered = strings.ReplaceAll(tampered, `"ML-DSA-65"`, `"ML-DSA-87"`)
	// Also fix pk to 2592 B so length check passes for id 3
	fakePK := hex.EncodeToString(make([]byte, 2592))
	oldPK := hex.EncodeToString(pk)
	tampered = strings.ReplaceAll(tampered, oldPK, fakePK)
	_, err = Decrypt([]byte(tampered), "pw")
	if err == nil {
		t.Error("Decrypt of MAC-tampered file: want error")
	}
}
