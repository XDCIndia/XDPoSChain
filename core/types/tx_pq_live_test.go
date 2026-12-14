// Copyright (c) 2026 XDC Network

package types

import (
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/hexutil"
	"github.com/XinFinOrg/XDPoSChain/crypto/pqsig"
)

// TestPQTxLiveOtherDevnets decodes the type 0x50 transactions seen on PQ
// devnets 5056 (pqAlg 8), 5057 (pqAlg 3) and 5059 (pqAlg 4), fetched with
// eth_getRawTransactionByHash: hash, sender and PQ half must match.
func TestPQTxLiveOtherDevnets(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "pq_live_0x50_5056_5057_5059.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Chain uint64         `json:"chain"`
		Hash  common.Hash    `json:"hash"`
		Raw   hexutil.Bytes  `json:"raw"`
		From  common.Address `json:"from"`
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) != 3 {
		t.Fatalf("%d cases", len(cases))
	}
	for _, c := range cases {
		var tx Transaction
		if err := tx.UnmarshalBinary(c.Raw); err != nil {
			t.Fatalf("chain %d: %v", c.Chain, err)
		}
		if tx.Type() != PQTxType || tx.Hash() != c.Hash {
			t.Fatalf("chain %d: type %d hash %s", c.Chain, tx.Type(), tx.Hash().Hex())
		}
		from, err := Sender(NewPragueSigner(new(big.Int).SetUint64(c.Chain)), &tx)
		if err != nil || from != c.From {
			t.Fatalf("chain %d: sender %s %v, want %s", c.Chain, from.Hex(), err, c.From.Hex())
		}
		p := tx.PQInner()
		if st := pqsig.Verify(p.PQAlg, p.PQPublicKey, p.PQMessage(from), p.PQPart()); st != pqsig.StatusOK {
			t.Fatalf("chain %d: PQ half (alg %d) status %v", c.Chain, p.PQAlg, st)
		}
		bad := append([]byte(nil), p.Auth...)
		bad[len(bad)-1] ^= 1
		if st := pqsig.Verify(p.PQAlg, p.PQPublicKey, p.PQMessage(from), bad[PQClassicalSigSize:]); st == pqsig.StatusOK {
			t.Fatalf("chain %d: flipped PQ half verified", c.Chain)
		}
		t.Logf("chain %d alg %d mode %d hash %s sender %s: OK", c.Chain, p.PQAlg, p.Mode, c.Hash.Hex(), from.Hex())
	}
}
