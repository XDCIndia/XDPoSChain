// Copyright (c) 2026 XDC Network

package pqsig

import (
	"bytes"
	"crypto/rand"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/lattice-safe/falcon-go/native"
)

func TestSchemeRowsPinned(t *testing.T) {
	want := []struct {
		id             uint16
		name           string
		pk, sig        int
		gas, fixed     uint64
		cat            int
		state, account bool
	}{
		{0x0002, "ML-DSA-65", 1952, 3309, 16000, 0, 3, false, true},
		{0x0003, "ML-DSA-87", 2592, 4627, 24000, 30000, 5, false, true},
		{0x0004, "SLH-DSA-SHA2-128s", 32, 7856, 60000, 0, 1, false, true},
		{0x0006, "leanXMSS-Keccak256-2L16", 32, 2404, 0, 0, 0, true, false},
		{0x0008, "ML-DSA-44", 1312, 2420, 12000, 13000, 2, false, true},
		{0x0009, "Falcon-512", 897, 666, 16000, 0, 1, false, true},
		{0x000a, "Falcon-1024", 1793, 1280, 64000, 0, 5, false, true},
		{0x000b, "SLH-DSA-SHA2-128f", 32, 17088, 170000, 0, 1, false, true},
		{0x000c, "SLH-DSA-SHA2-192s", 48, 16224, 85000, 0, 3, false, true},
		{0x000d, "SLH-DSA-SHA2-192f", 48, 35664, 250000, 0, 3, false, true},
		{0x000e, "SLH-DSA-SHA2-256s", 64, 29792, 125000, 0, 5, false, true},
		{0x000f, "SLH-DSA-SHA2-256f", 64, 49856, 255000, 0, 5, false, true},
		{0x0010, "SLH-DSA-SHAKE-128s", 32, 7856, 159000, 0, 1, false, true},
		{0x0011, "SLH-DSA-SHAKE-128f", 32, 17088, 170000, 0, 1, false, true},
		{0x0012, "SLH-DSA-SHAKE-192s", 48, 16224, 227000, 0, 3, false, true},
		{0x0013, "SLH-DSA-SHAKE-192f", 48, 35664, 250000, 0, 3, false, true},
		{0x0014, "SLH-DSA-SHAKE-256s", 64, 29792, 331000, 0, 5, false, true},
		{0x0015, "SLH-DSA-SHAKE-256f", 64, 49856, 649000, 0, 5, false, true},
	}
	rows := Schemes()
	if len(rows) != len(want) {
		t.Fatalf("rows %d, want %d", len(rows), len(want))
	}
	for i, w := range want {
		r := rows[i]
		if r.ID != w.id || r.Name != w.name || r.PublicKeySize != w.pk || r.SignatureSize != w.sig ||
			r.VerifyBaseGas != w.gas || r.FixedVerifyGas != w.fixed || r.NISTCategory != w.cat ||
			r.Stateful != w.state || r.Account != w.account {
			t.Fatalf("row %d: got %+v", i, r)
		}
		got, ok := Lookup(w.id)
		if !ok || got != r {
			t.Fatalf("lookup %04x", w.id)
		}
	}
	if _, ok := Lookup(AlgMLKEM768); ok {
		t.Fatal("ML-KEM-768 must not be a signature id")
	}
	if _, ok := Lookup(AlgSecp256k1); ok {
		t.Fatal("secp256k1 must not be a signature row")
	}
	if _, ok := Lookup(0x0016); ok {
		t.Fatal("id above 0x0015 must be refused")
	}
	if AccountScheme(AlgLeanXMSS) || AccountScheme(AlgMLKEM768) {
		t.Fatal("stateful and KEM ids are not account schemes")
	}
}

func TestLibrarySizesMatchTable(t *testing.T) {
	checks := []struct {
		id uint16
		pk int
		sg int
	}{
		{AlgMLDSA44, mldsa44.PublicKeySize, mldsa44.SignatureSize},
		{AlgMLDSA65, mldsa65.PublicKeySize, mldsa65.SignatureSize},
		{AlgMLDSA87, mldsa87.PublicKeySize, mldsa87.SignatureSize},
	}
	for _, c := range checks {
		row, _ := Lookup(c.id)
		if row.PublicKeySize != c.pk || row.SignatureSize != c.sg {
			t.Fatalf("%s library size pk %d sig %d, table pk %d sig %d", row.Name, c.pk, c.sg, row.PublicKeySize, row.SignatureSize)
		}
	}
	for _, id := range []slhdsa.ID{
		slhdsa.SHA2_128s, slhdsa.SHAKE_128s, slhdsa.SHA2_128f, slhdsa.SHAKE_128f,
		slhdsa.SHA2_192s, slhdsa.SHAKE_192s, slhdsa.SHA2_192f, slhdsa.SHAKE_192f,
		slhdsa.SHA2_256s, slhdsa.SHAKE_256s, slhdsa.SHA2_256f, slhdsa.SHAKE_256f,
	} {
		if !id.IsValid() {
			t.Fatalf("slh id %v is not valid", id)
		}
	}
}

func TestVerifyGas(t *testing.T) {
	gas, ok := VerifyGas(AlgMLDSA65, 0, false)
	if !ok || gas != 16000 {
		t.Fatalf("empty message gas %d ok %v", gas, ok)
	}
	gas, ok = VerifyGas(AlgMLDSA65, 1, false)
	if !ok || gas != 16006 {
		t.Fatalf("1-byte message gas %d", gas)
	}
	gas, ok = VerifyGas(AlgMLDSA65, 32, false)
	if !ok || gas != 16006 {
		t.Fatalf("32-byte message gas %d", gas)
	}
	gas, ok = VerifyGas(AlgMLDSA65, 33, false)
	if !ok || gas != 16012 {
		t.Fatalf("33-byte message gas %d", gas)
	}
	gas, ok = VerifyGas(AlgMLDSA87, 100, true)
	if !ok || gas != 30000 {
		t.Fatalf("fixed 87 gas %d", gas)
	}
	gas, ok = VerifyGas(AlgMLDSA44, 0, true)
	if !ok || gas != 13000 {
		t.Fatalf("fixed 44 gas %d", gas)
	}
	if _, ok := VerifyGas(AlgSLHDSA128s, 0, true); ok {
		t.Fatal("SLH-DSA has no fixed gas")
	}
	if _, ok := VerifyGas(AlgLeanXMSS, 0, false); ok {
		t.Fatal("leanXMSS has no verify gas")
	}
	if _, ok := VerifyGas(0x0007, 0, false); ok {
		t.Fatal("unknown id has no gas")
	}
}

func TestVerifyMLDSARoundTrip(t *testing.T) {
	msg := []byte("pq-scheme-roundtrip")
	for _, id := range []uint16{AlgMLDSA44, AlgMLDSA65, AlgMLDSA87} {
		var seed [32]byte
		if _, err := rand.Read(seed[:]); err != nil {
			t.Fatal(err)
		}
		pk := PublicKeyMLDSA(id, seed[:])
		sig, ok := SignMLDSA(id, seed[:], msg)
		if !ok {
			t.Fatalf("%04x sign failed", id)
		}
		row, _ := Lookup(id)
		if len(pk) != row.PublicKeySize || len(sig) != row.SignatureSize {
			t.Fatalf("%04x encoded pk %d sig %d", id, len(pk), len(sig))
		}
		if Verify(id, pk, msg, sig) != StatusOK {
			t.Fatalf("%04x verify", id)
		}
		bad := bytes.Clone(sig)
		bad[len(bad)-1] ^= 1
		if Verify(id, pk, msg, bad) != StatusInvalid {
			t.Fatalf("%04x flipped signature", id)
		}
		if Verify(id, pk[:len(pk)-1], msg, sig) != StatusMalformed {
			t.Fatalf("%04x short key", id)
		}
		if Verify(id+1, pk, msg, sig) == StatusOK && id != AlgMLDSA65 {
			t.Fatalf("%04x accepted under another id", id)
		}
	}
	if Verify(0x0007, []byte{1}, []byte{2}, []byte{3}) != StatusMalformed {
		t.Fatal("unknown id")
	}
}

func TestVerifySLHDSA128sRoundTrip(t *testing.T) {
	pub, priv, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_128s)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("slh-roundtrip")
	sig, err := slhdsa.SignDeterministic(&priv, slhdsa.NewMessage(msg), nil)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := pub.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if Verify(AlgSLHDSA128s, pk, msg, sig) != StatusOK {
		t.Fatal("verify")
	}
	// The same bytes are not a SHAKE-128s signature.
	if Verify(AlgSLHDSAShake128s, pk, msg, sig) == StatusOK {
		t.Fatal("SHA2 signature accepted as SHAKE")
	}
	short := sig[:len(sig)-1]
	if Verify(AlgSLHDSA128s, pk, msg, short) != StatusMalformed {
		t.Fatal("short signature")
	}
}

func TestVerifyFalconRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		logn int
		id   uint16
	}{{9, AlgFalcon512}, {10, AlgFalcon1024}} {
		pub := make([]byte, native.PubKeySize(uint(tc.logn)))
		priv := make([]byte, native.PrivKeySize(uint(tc.logn)))
		var rng native.Shake256Context
		native.Shake256InitPRNGFromSeed(&rng, []byte{byte(tc.logn), 1, 2, 3})
		if rc := native.FalconKeygenMake(&rng, uint(tc.logn), priv, pub, nil); rc != 0 {
			t.Fatalf("logn %d keygen %d", tc.logn, rc)
		}
		sig := make([]byte, native.SigPaddedSize(uint(tc.logn)))
		sigLen := len(sig)
		msg := []byte("falcon-roundtrip")
		if rc := native.FalconSignDyn(&rng, sig, &sigLen, native.SigPadded, priv, msg, nil); rc != 0 {
			t.Fatalf("logn %d sign %d", tc.logn, rc)
		}
		if sigLen != len(sig) {
			t.Fatalf("logn %d sig len %d, buffer %d", tc.logn, sigLen, len(sig))
		}
		// The library writes 0x3n. The wire form of this table is 0x2n.
		wire := bytes.Clone(sig)
		wire[0] = byte(0x20 | tc.logn)
		if Verify(tc.id, pub, msg, wire) != StatusOK {
			t.Fatalf("logn %d verify", tc.logn)
		}
		wire[0] = byte(0x30 | tc.logn)
		if Verify(tc.id, pub, msg, wire) != StatusMalformed {
			t.Fatalf("logn %d library header must be refused on the wire", tc.logn)
		}
		wire[0] = byte(0x20 | tc.logn)
		wire[len(wire)-1] ^= 0x01
		if st := Verify(tc.id, pub, msg, wire); st != StatusInvalid && st != StatusMalformed {
			t.Fatalf("logn %d tamper status %v", tc.logn, st)
		}
	}
}

func TestLeanXMSSNeverVerifies(t *testing.T) {
	row, _ := Lookup(AlgLeanXMSS)
	pk := make([]byte, row.PublicKeySize)
	sig := make([]byte, row.SignatureSize)
	if Verify(AlgLeanXMSS, pk, []byte("m"), sig) != StatusInvalid {
		t.Fatal("stateful row must not verify")
	}
}
