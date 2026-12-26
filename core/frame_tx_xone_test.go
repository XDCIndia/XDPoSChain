// Copyright (c) 2026 XDC Network

package core

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/hexutil"
	"github.com/XinFinOrg/XDPoSChain/core/types"
)

// TestFrameTxLiveProofs checks the leanSPHINCS proof frame (0x81a3) of the
// live first type 0x06 transactions of 5054 and 5055 and that a flipped proof
// byte does not hold.
func TestFrameTxLiveProofs(t *testing.T) {
	blob, err := os.ReadFile("types/testdata/xone_frame_live_5054_5055.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Cases []struct {
			ChainID uint64        `json:"chainId"`
			Raw     hexutil.Bytes `json:"raw"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(blob, &f); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.Cases {
		var tx types.Transaction
		if err := tx.UnmarshalBinary(c.Raw); err != nil {
			t.Fatal(err)
		}
		ftx := tx.FrameInner()
		sig := ftx.SignatureHash()
		proof := &ftx.Frames[0]
		if ftx.Target(proof) != types.FrameLeanSphincsVerifier {
			t.Fatalf("%d: proof target %x", c.ChainID, ftx.Target(proof))
		}
		holds, err := frameProofHolds(nil, ftx, proof, sig)
		if err != nil || !holds {
			t.Fatalf("%d: live proof does not hold: %v", c.ChainID, err)
		}
		claims := frameClaims(ftx, sig, false)
		if len(claims) != 1 {
			t.Fatalf("%d: %d claims", c.ChainID, len(claims))
		}
		bad := *proof
		bad.Data = append([]byte(nil), proof.Data...)
		bad.Data[len(bad.Data)-1] ^= 1
		if holds, _ := frameProofHolds(nil, ftx, &bad, sig); holds {
			t.Fatalf("%d: flipped proof holds", c.ChainID)
		}
		short := *proof
		short.Limits.Execution = 21_299
		if holds, _ := frameProofHolds(nil, ftx, &short, sig); holds {
			t.Fatalf("%d: proof holds below its gas", c.ChainID)
		}
	}
}

// TestFrameClaimsDropSecp256k1WhenFrozen: the golden-6987 frame transaction
// (xOneRS) proves one secp256k1 claim; from pqFrameEcdsaFreezeBlock the claim
// set of a block is empty, so the approval that rests on it fails.
func TestFrameClaimsDropSecp256k1WhenFrozen(t *testing.T) {
	raw := "06f8f601c080944a62316623ad457f02cdc5d997ded67a383ec569f8ccf8a003809400000000000000000000000000000000000081a1c48275308080b8810000000000000000000000004a62316623ad457f02cdc5d997ded67a383ec56900000000000000000000000000000000000000000000000000000000000000000090323834fd97034189f38b24a3542a548b5c8503129ffdcb4472cde50fe84d351a73ee7e1204a89d880f67d67c89df7d1673c26f6cdaa72f75ec79690083ea14ca010380c4827530808080de0280940505050505050505050505050505050505050505c4827530808080ce880de0b6b3a7640000843b9aca00c0"
	var tx types.Transaction
	if err := tx.UnmarshalBinary(common.FromHex(raw)); err != nil {
		t.Fatal(err)
	}
	ftx := tx.FrameInner()
	if ftx.Target(&ftx.Frames[0]) != types.FrameSecp256k1Verifier {
		t.Fatal("the golden transaction has no secp256k1 proof frame")
	}
	sig := ftx.SignatureHash()
	if n := len(frameClaims(ftx, sig, false)); n != 1 {
		t.Fatalf("not frozen: %d claims, want 1", n)
	}
	if n := len(frameClaims(ftx, sig, true)); n != 0 {
		t.Fatalf("frozen: %d claims, want 0", n)
	}
}
