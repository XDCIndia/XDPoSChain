package pqsidecar

import (
	"bytes"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/crypto/pqsig"
)

// Vector produced by xOneRS (pq_epoch_prover.rs functions, ML-DSA-65 seed 0x09 x32,
// epoch 7 of 4 blocks, block i hash keccak256([i]), keys root keccak256("keys"),
// bitmap i = {byte0: i+1, byte13: 0x0f on the last}).
const (
	vecHeadersRoot = "403e650e98b1f283b64dbdcbb35fb43661aacc636ee2a60777bcf4e7efd4a06d"
	vecPublicIn    = "aa3333c413b832069fb4b1d0b1eb00cd160f50f28cfaa7a28307520e9a65753d"
	vecDigestV05   = "822d481df2631b0e2be15bf0187ad9e4fd3f7bb7392fc12008529a22d17d7e8b"
	vecDigestV06   = "fdbbb3b527bb0e055617faf28409d28968659476830fcd70aa704e6e748e2c20"
	vecSigKeccak   = "7c83d69194a6249ea7cbe5fd2233cfd4120aa5404c898f7195515853e06d0f9a"
	vecAttKeccak   = "07f43a7025e58b9a569186ccdfa254475748dbdaa4b45a17ad0b80733e750a5c"
)

func attestVector() (hashes []common.Hash, bitmaps [][BitmapBytes]byte, keys common.Hash) {
	for i := byte(0); i < 4; i++ {
		hashes = append(hashes, crypto.Keccak256Hash([]byte{i}))
		var b [BitmapBytes]byte
		b[0] = i + 1
		if i == 3 {
			b[13] = 0x0f
		}
		bitmaps = append(bitmaps, b)
	}
	return hashes, bitmaps, crypto.Keccak256Hash([]byte("keys"))
}

func TestAttestationGolden(t *testing.T) {
	hashes, bitmaps, keys := attestVector()
	last := hashes[3]
	hr := HeadersRoot(hashes)
	if hr.Hex()[2:] != vecHeadersRoot {
		t.Fatalf("headers root %x", hr)
	}
	pih, ok := PublicInputsHash(7, last, hr, keys, bitmaps)
	if !ok || pih.Hex()[2:] != vecPublicIn {
		t.Fatalf("public inputs %x %v", pih, ok)
	}
	if d := AttestationDigest(7, 4, last, hr, keys, nil); d.Hex()[2:] != vecDigestV05 {
		t.Fatalf("v0.5 digest %x", d)
	}
	d := AttestationDigest(7, 4, last, hr, keys, &pih)
	if d.Hex()[2:] != vecDigestV06 {
		t.Fatalf("v0.6 digest %x", d)
	}

	var seed [pqsig.MLDSA65SeedSize]byte
	for i := range seed {
		seed[i] = 9
	}
	sig, ok := pqsig.MLDSA65Sign(seed, d[:])
	if !ok {
		t.Fatal("sign")
	}
	a := &Attestation{Epoch: 7, Candidate: common.BytesToAddress(bytes.Repeat([]byte{0x42}, 20)), Scheme: 2, Signature: sig}
	enc := a.Encode()
	if vecSigKeccak != "" && (crypto.Keccak256Hash(sig).Hex()[2:] != vecSigKeccak || crypto.Keccak256Hash(enc).Hex()[2:] != vecAttKeccak) {
		t.Fatalf("signature or attestation bytes differ from xOneRS: %x %x", crypto.Keccak256Hash(sig), crypto.Keccak256Hash(enc))
	}
	if len(enc) != 42+len(sig) || !bytes.HasPrefix(enc, []byte("XONEATT1")) {
		t.Fatalf("layout: %d bytes", len(enc))
	}
	got, err := DecodeAttestation(enc)
	if err != nil || got.Epoch != 7 || got.Candidate != a.Candidate || got.Scheme != 2 || !bytes.Equal(got.Signature, sig) {
		t.Fatalf("round trip: %v %+v", err, got)
	}
	pk := pqsig.MLDSA65KeyFromSeed(seed)
	if pqsig.Verify(2, pk, d[:], got.Signature) != pqsig.StatusOK {
		t.Fatal("own signature does not verify")
	}

	// Negative: another epoch, another key root (another chain), or a flipped byte.
	d8 := AttestationDigest(8, 4, last, hr, keys, &pih)
	dk := AttestationDigest(7, 4, last, hr, crypto.Keccak256Hash([]byte("other")), &pih)
	bad := append([]byte(nil), sig...)
	bad[10] ^= 1
	for name, c := range map[string]struct {
		msg common.Hash
		sig []byte
	}{"epoch": {d8, sig}, "keys root": {dk, sig}, "bad signature": {d, bad}} {
		if pqsig.Verify(2, pk, c.msg[:], c.sig) == pqsig.StatusOK {
			t.Errorf("%s: verified", name)
		}
	}
}

func TestAttestationDecodeStrict(t *testing.T) {
	a := &Attestation{Epoch: 1, Candidate: common.Address{1}, Scheme: 2, Signature: []byte{1, 2, 3}}
	good := a.Encode()
	if _, err := DecodeAttestation(good); err != nil {
		t.Fatal(err)
	}
	zeroScheme := &Attestation{Epoch: 1, Scheme: 0, Signature: []byte{1}}
	for name, b := range map[string][]byte{
		"trailing":    append(append([]byte(nil), good...), 0),
		"short":       good[:len(good)-1],
		"magic":       append([]byte("XONEATT2"), good[8:]...),
		"zero scheme": zeroScheme.Encode(),
		"no sig":      good[:42],
	} {
		if _, err := DecodeAttestation(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
