// Copyright (c) 2026 XDC Network

package pqprofile

import (
	"os"
	"strings"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/crypto/pqsig"
)

// The degree-512 known answer of fn-dsa-sign 0.4.0 (KAT_512_VK, KAT_512_MU,
// KAT_512_SIG; context "context", message "message").
func TestFNDSA512KnownAnswer(t *testing.T) {
	raw, err := os.ReadFile("testdata/fndsa-512-kat.txt")
	if err != nil {
		t.Fatal(err)
	}
	l := strings.Fields(string(raw))
	vk, mu, sig := unhex(t, l[0]), unhex(t, l[1]), unhex(t, l[2])
	if got := falconMu(vk, []byte("context"), []byte("message")); string(got) != string(mu) {
		t.Fatalf("mu %x", got)
	}
	if !fndsaVerifyMu(vk, sig, mu) {
		t.Fatal("KAT refused")
	}
	bad := append([]byte(nil), sig...)
	bad[100] ^= 1
	if fndsaVerifyMu(vk, bad, mu) {
		t.Fatal("flipped KAT verified")
	}
	mu2 := append([]byte(nil), mu...)
	mu2[0] ^= 1
	if fndsaVerifyMu(vk, sig, mu2) {
		t.Fatal("KAT verified for another mu")
	}
}

// The profile's Falcon-512 signatures are fn-dsa signatures, not round-3 ones:
// the round-3 verifier of the scheme table (falcon-go) refuses them over mu and
// over the raw message. This pins why the profile has its own verifier.
func TestProfileFalconIsNotRound3(t *testing.T) {
	k := loadVectors(t).Falcon512
	pk := unhex(t, k.PK)
	for _, s := range k.Sigs {
		m := unhex(t, s.Msg36)
		sig := unhex(t, s.Sig)
		mu := falconMu(pk, kindOf(t, s.Kind).Tag(), m)
		if pqsig.Verify(pqsig.AlgFalcon512, pk, mu, sig) == pqsig.StatusOK || pqsig.Verify(pqsig.AlgFalcon512, pk, m, sig) == pqsig.StatusOK {
			t.Fatalf("%s: round-3 verifier accepted an fn-dsa signature", s.Kind)
		}
	}
}
