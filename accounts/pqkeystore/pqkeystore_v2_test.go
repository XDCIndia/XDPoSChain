// Copyright (c) 2026 XDC Network

package pqkeystore

import (
	"bytes"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/crypto/pqsig"
	"github.com/cloudflare/circl/sign/slhdsa"
)

func TestKeystoreV2RoundTrip(t *testing.T) {
	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil {
		t.Fatal(err)
	}
	pk := pqsig.PublicKeyMLDSA(pqsig.AlgMLDSA44, seed[:])
	blob, err := EncryptV2(pqsig.AlgMLDSA44, seed[:], pk, "pw", true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(blob), `"version": "xone-pq-2"`) {
		t.Fatal("version")
	}
	got, err := Decrypt(blob, "pw")
	if err != nil {
		t.Fatal(err)
	}
	if got.Algorithm != pqsig.AlgMLDSA44 || !bytes.Equal(got.Seed, seed[:]) || !bytes.Equal(got.PublicKey, pk) {
		t.Fatal("decrypted key")
	}
	if _, err := Decrypt(blob, "nope"); err == nil {
		t.Fatal("wrong password accepted")
	}
	// A relabelled id fails the MAC.
	relabel := bytes.Replace(blob, []byte(`"algorithm": 8`), []byte(`"algorithm": 2`), 1)
	if _, err := Decrypt(relabel, "pw"); err == nil {
		t.Fatal("relabelled id accepted")
	}
	if _, err := EncryptV2(pqsig.AlgLeanXMSS, seed[:], pk, "pw", true); err == nil {
		t.Fatal("stateful id stored")
	}
}

func TestKeystoreV2SLHName(t *testing.T) {
	pub, priv, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_128s)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := priv.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	pk, err := pub.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	blob, err := EncryptV2(pqsig.AlgSLHDSA128s, sk, pk, "pw", true)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(blob), "SHAKE") {
		t.Fatal("id 4 must not be named SHAKE")
	}
	got, err := Decrypt(blob, "pw")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.PublicKey, pk) {
		t.Fatal("public key")
	}
	shake := bytes.Replace(blob, []byte("SLH-DSA-SHA2-128s"), []byte("SLH-DSA-SHAKE-128s"), 1)
	if _, err := Decrypt(shake, "pw"); err == nil {
		t.Fatal("SHAKE name on id 4 accepted")
	}
}
