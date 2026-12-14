// Copyright (c) 2026 XDC Network

package types

import (
	"bytes"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/crypto"
)

// pqVectorFile holds type 0x50 transactions built by an independent
// JavaScript implementation (noble ML-DSA-65, @ethereumjs/rlp) for chain 5051.
// Copied verbatim from xOneSH/xOneRS conformance/vectors/pq-tx/node-0x50.json.
const pqVectorFile = "testdata/pq_tx_node_0x50.json"

type pqVector struct {
	Raw               string `json:"raw"`
	Expect            string `json:"expect"`
	Sender            string `json:"sender"`
	SigningDigest     string `json:"signingDigest"`
	HybridMessageHash string `json:"hybridMessageHash"`
	PQMessageHash     string `json:"pqMessageHash"`
	FullHash          string `json:"fullHash"`
}

func loadPQVectors(t *testing.T) map[string]pqVector {
	t.Helper()
	blob, err := os.ReadFile(pqVectorFile)
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Txs map[string]pqVector `json:"txs"`
	}
	if err := json.Unmarshal(blob, &f); err != nil {
		t.Fatal(err)
	}
	return f.Txs
}

// TestPQTxVectors checks the codec, the hashes and the sender of every type
// 0x50 vector against the second implementation.
func TestPQTxVectors(t *testing.T) {
	signer := NewPragueSigner(big.NewInt(5051))
	checked := 0
	for label, v := range loadPQVectors(t) {
		raw := common.FromHex(v.Raw)
		if raw[0] != PQTxType {
			continue
		}
		var tx Transaction
		err := tx.UnmarshalBinary(raw)
		switch label {
		case "neg-truncated", "neg-mode2":
			if !errors.Is(err, ErrPQTxMalformed) {
				t.Fatalf("%s: decode error %v, want ErrPQTxMalformed", label, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: decode: %v", label, err)
		}
		checked++
		enc, err := tx.MarshalBinary()
		if err != nil || !bytes.Equal(enc, raw) {
			t.Fatalf("%s: re-encode differs", label)
		}
		if got := tx.Hash(); got != common.HexToHash(v.FullHash) {
			t.Fatalf("%s: hash %x, want %s", label, got, v.FullHash)
		}
		p := tx.PQInner()
		if got := p.SigningHash(); got != common.HexToHash(v.SigningDigest) {
			t.Fatalf("%s: signing digest %x, want %s", label, got, v.SigningDigest)
		}
		if got := signer.Hash(&tx); got != common.HexToHash(v.SigningDigest) {
			t.Fatalf("%s: signer hash %x, want %s", label, got, v.SigningDigest)
		}
		if got := crypto.Keccak256Hash(p.HybridPreimage()); got != common.HexToHash(v.HybridMessageHash) {
			t.Fatalf("%s: keccak(M_c) %x, want %s", label, got, v.HybridMessageHash)
		}
		from, err := Sender(signer, &tx)
		switch label {
		case "neg-high-s":
			if !errors.Is(err, ErrPQTxSignature) {
				t.Fatalf("%s: sender error %v, want ErrPQTxSignature", label, err)
			}
			continue
		case "neg-wrong-chain":
			if !errors.Is(err, ErrInvalidChainId) {
				t.Fatalf("%s: sender error %v, want ErrInvalidChainId", label, err)
			}
			from, err = p.ClassicalSender()
		}
		if err != nil {
			t.Fatalf("%s: sender: %v", label, err)
		}
		if from != common.HexToAddress(v.Sender) {
			t.Fatalf("%s: sender %s, want %s", label, from, v.Sender)
		}
		if got := crypto.Keccak256Hash(p.PQMessage(from)); got != common.HexToHash(v.PQMessageHash) {
			t.Fatalf("%s: keccak(M') %x, want %s", label, got, v.PQMessageHash)
		}
		// JSON round trip keeps the bytes.
		js, err := tx.MarshalJSON()
		if err != nil {
			t.Fatalf("%s: json: %v", label, err)
		}
		var back Transaction
		if err := back.UnmarshalJSON(js); err != nil || back.Hash() != tx.Hash() {
			t.Fatalf("%s: json round trip: %v", label, err)
		}
	}
	if checked != 10 {
		t.Fatalf("checked %d type 0x50 vectors, want 10", checked)
	}
}

// TestPQTxRefusedOnXDCMainnetAndApothem: no signer accepts type 0x50 on
// chains 50 and 51, and only the Prague signer knows the type.
func TestPQTxRefusedOnXDCMainnetAndApothem(t *testing.T) {
	v := loadPQVectors(t)["alice-register-n0"]
	decode := func() *Transaction {
		var tx Transaction
		if err := tx.UnmarshalBinary(common.FromHex(v.Raw)); err != nil {
			t.Fatal(err)
		}
		return &tx
	}
	for _, id := range []int64{50, 51} {
		if _, err := Sender(NewPragueSigner(big.NewInt(id)), decode()); !errors.Is(err, ErrPQTxRefusedChain) {
			t.Fatalf("chain %d: sender error %v, want ErrPQTxRefusedChain", id, err)
		}
		if !PQTxRefusedChain(big.NewInt(id)) {
			t.Fatalf("chain %d is not refused", id)
		}
	}
	if _, err := Sender(NewLondonSigner(big.NewInt(5051)), decode()); !errors.Is(err, ErrTxTypeNotSupported) {
		t.Fatalf("london signer error %v, want ErrTxTypeNotSupported", err)
	}
	if _, _, _, err := NewPragueSigner(big.NewInt(5051)).SignatureValues(decode(), make([]byte, 65)); !errors.Is(err, ErrPQTxNoClassicalSigning) {
		t.Fatalf("SignatureValues error %v", err)
	}
	if PQTxRefusedChain(big.NewInt(5058)) {
		t.Fatal("chain 5058 is refused")
	}
}

// TestPQTxStrictDecode refuses trailing bytes, a KEM or stateful id, a key
// in mode 1, a short key in mode 0 and mode 3.
func TestPQTxStrictDecode(t *testing.T) {
	v := loadPQVectors(t)
	base := func(label string) *PQTx {
		var tx Transaction
		if err := tx.UnmarshalBinary(common.FromHex(v[label].Raw)); err != nil {
			t.Fatal(err)
		}
		return tx.PQInner().copy().(*PQTx)
	}
	enc := func(p *PQTx) []byte {
		b, err := NewTx(p).MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	cases := map[string][]byte{}
	cases["trailing byte"] = append(enc(base("alice-hybrid-n1")), 0x00)
	p := base("alice-hybrid-n1")
	p.PQAlg = 0x0006
	cases["stateful leanXMSS id"] = enc(p)
	p = base("alice-hybrid-n1")
	p.PQAlg = 0x0005
	cases["ML-KEM id"] = enc(p)
	p = base("alice-hybrid-n1")
	p.PQPublicKey = make([]byte, 1952)
	cases["key in mode 1"] = enc(p)
	p = base("alice-register-n0")
	p.PQPublicKey = p.PQPublicKey[:1951]
	cases["short key in mode 0"] = enc(p)
	p = base("alice-hybrid-n1")
	p.Mode = 3
	cases["mode 3"] = enc(p)
	for name, raw := range cases {
		var tx Transaction
		if err := tx.UnmarshalBinary(raw); err == nil {
			t.Fatalf("%s: decoded", name)
		}
	}
}
