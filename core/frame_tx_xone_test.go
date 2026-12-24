// Copyright (c) 2026 XDC Network

package core

import (
	"encoding/json"
	"os"
	"testing"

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
		claims := frameClaims(ftx, sig)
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
