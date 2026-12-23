package types_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/hexutil"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/rlp"
	"github.com/XinFinOrg/XDPoSChain/trie"
)

func readPQV06(t *testing.T, name string, v any) {
	t.Helper()
	data, err := os.ReadFile("testdata/pqv06/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatal(err)
	}
}

type v06RefResult struct {
	OK               bool    `json:"ok"`
	Error            string  `json:"error"`
	Reencode         string  `json:"reencode"`
	ReencodeKeccak   string  `json:"reencodeKeccak"`
	Hash             string  `json:"hash"`
	EpochProofHash   *string `json:"epochProofHash"`
	Withdrawals      *int    `json:"withdrawals"`
	EpochProofKeccak *string `json:"epochProofKeccak"`
}

type v06Ref struct {
	Headers []struct {
		Name     string       `json:"name"`
		RLP      string       `json:"rlp"`
		Hash     string       `json:"hash"`
		FromFork v06RefResult `json:"fromFork"`
		Never    v06RefResult `json:"never"`
	} `json:"headers"`
	Bodies []struct {
		Name        string       `json:"name"`
		Input       string       `json:"input"`
		InputKeccak string       `json:"inputKeccak"`
		InputLen    int          `json:"inputLen"`
		V06         v06RefResult `json:"v06"`
	} `json:"bodies"`
	Proofs []struct {
		Name        string `json:"name"`
		Input       string `json:"input"`
		InputKeccak string `json:"inputKeccak"`
		InputLen    int    `json:"inputLen"`
		OK          bool   `json:"ok"`
		Epoch       uint64 `json:"epoch"`
		ProofLen    int    `json:"proofLen"`
		ProofHash   string `json:"proofHash"`
	} `json:"proofs"`
}

// v06Input rebuilds a reference input: the hex, or for a large case rlp([7, 0x5a * n]),
// inside [[], [], 0x80, proof] for a body.
func v06Input(t *testing.T, name, in, keccak string, n int) []byte {
	t.Helper()
	var b []byte
	if in != "" {
		b = hexutil.MustDecode(in)
	} else {
		size := types.MaxBodyEpochProof
		if strings.HasSuffix(name, "plus-1") {
			size++
		}
		b, _ = rlp.EncodeToBytes(&types.BodyEpochProof{Epoch: 7, Proof: bytes.Repeat([]byte{0x5a}, size)})
		if strings.HasPrefix(name, "proof-") {
			b, _ = rlp.EncodeToBytes(&types.Body{V06Tail: types.NewBodyEpochProofTail(b)})
		}
	}
	if crypto.Keccak256Hash(b).Hex() != keccak || len(b) != n {
		t.Fatalf("%s: rebuilt input differs from the reference input", name)
	}
	return b
}

// TestV06ReferenceHeaders decodes the reference headers with and without slot 9: the
// header hash, the re-encoding and the epoch proof hash match the reference.
func TestV06ReferenceHeaders(t *testing.T) {
	var r v06Ref
	readPQV06(t, "v06_ref.json", &r)
	for _, c := range r.Headers {
		raw := hexutil.MustDecode(c.RLP)
		var h types.Header
		if err := rlp.DecodeBytes(raw, &h); err != nil {
			t.Fatalf("header %s: %v", c.Name, err)
		}
		enc, _ := rlp.EncodeToBytes(&h)
		if h.Hash().Hex() != c.Hash || !bytes.Equal(enc, raw) || !bytes.Equal(enc, hexutil.MustDecode(c.FromFork.Reencode)) {
			t.Fatalf("header %s: hash or encoding differs", c.Name)
		}
		got, err := h.EpochProofHash()
		if err != nil {
			t.Fatalf("header %s: %v", c.Name, err)
		}
		if (got == nil) != (c.FromFork.EpochProofHash == nil) || (got != nil && got.Hex() != *c.FromFork.EpochProofHash) {
			t.Fatalf("header %s: epoch proof hash %v", c.Name, got)
		}
		// before the row the reference refuses slot 9; the commitment rule does here
		if err := types.VerifyEpochProofCommitment(&h, nil, false); (err == nil) != c.Never.OK {
			t.Fatalf("header %s: pre-row verdict %v, reference ok %t", c.Name, err, c.Never.OK)
		}
		// a copy keeps the tail and the hash
		if types.CopyHeader(&h).Hash() != h.Hash() {
			t.Fatalf("header %s: types.CopyHeader changes the hash", c.Name)
		}
		// JSON keeps slot 9
		js, err := json.Marshal(&h)
		if err != nil {
			t.Fatal(err)
		}
		var back types.Header
		if err := json.Unmarshal(js, &back); err != nil || back.Hash() != h.Hash() {
			t.Fatalf("header %s: JSON round trip: %v", c.Name, err)
		}
	}
}

// TestV06ReferenceBodies checks the body and proof cases. XDC bodies carry no withdrawals, so
// the three withdrawals cases the reference accepts are refused here; every other verdict and
// re-encoding matches.
func TestV06ReferenceBodies(t *testing.T) {
	var r v06Ref
	readPQV06(t, "v06_ref.json", &r)
	for _, c := range r.Bodies {
		in := v06Input(t, c.Name, c.Input, c.InputKeccak, c.InputLen)
		var b types.Body
		err := rlp.DecodeBytes(in, &b)
		var item []byte
		if err == nil {
			item, err = types.BodyEpochProofItem(b.V06Tail)
		}
		want := c.V06.OK && c.V06.Withdrawals == nil
		if (err == nil) != want {
			t.Fatalf("body %s: %v, want ok %t (reference ok %t %s)", c.Name, err, want, c.V06.OK, c.V06.Error)
		}
		if err != nil {
			continue
		}
		enc, _ := rlp.EncodeToBytes(&b)
		if !bytes.Equal(enc, in) || crypto.Keccak256Hash(enc).Hex() != c.V06.ReencodeKeccak {
			t.Fatalf("body %s: re-encoding differs", c.Name)
		}
		if (c.V06.EpochProofKeccak == nil) != (item == nil) || (item != nil && crypto.Keccak256Hash(item).Hex() != *c.V06.EpochProofKeccak) {
			t.Fatalf("body %s: epoch proof item differs", c.Name)
		}
	}
	for _, c := range r.Proofs {
		in := v06Input(t, c.Name, c.Input, c.InputKeccak, c.InputLen)
		p, err := types.DecodeBodyEpochProof(in)
		if (err == nil) != c.OK {
			t.Fatalf("proof %s: %v, reference ok %t", c.Name, err, c.OK)
		}
		if err != nil {
			if !errors.Is(err, types.ErrBodyEpochProof) {
				t.Fatalf("proof %s: error class %v", c.Name, err)
			}
			continue
		}
		enc, _ := rlp.EncodeToBytes(p)
		if p.Epoch != c.Epoch || len(p.Proof) != c.ProofLen || p.Hash().Hex() != c.ProofHash || !bytes.Equal(enc, in) {
			t.Fatalf("proof %s: fields differ", c.Name)
		}
	}
}

// TestV06Live5051 decodes live QNet 5051 headers and blocks across the first Extra v3 header:
// the hash, the transactions root, slot 9 and the epoch proof commitment of the body.
func TestV06Live5051(t *testing.T) {
	var items []struct {
		Number         uint64 `json:"number"`
		Kind           string `json:"kind"`
		Raw            string `json:"raw"`
		Hash           string `json:"hash"`
		TxRoot         string `json:"transactionsRoot"`
		EpochProofHash string `json:"epochProofHash"`
	}
	readPQV06(t, "v06_5051.json", &items)
	for _, it := range items {
		raw := hexutil.MustDecode(it.Raw)
		var h *types.Header
		var tail []rlp.RawValue
		switch it.Kind {
		case "header":
			h = new(types.Header)
			if err := rlp.DecodeBytes(raw, h); err != nil {
				t.Fatalf("%d: %v", it.Number, err)
			}
		case "block":
			var b types.Block
			if err := rlp.DecodeBytes(raw, &b); err != nil {
				t.Fatalf("%d: %v", it.Number, err)
			}
			enc, _ := rlp.EncodeToBytes(&b)
			if !bytes.Equal(enc, raw) {
				t.Fatalf("%d: block re-encoding differs", it.Number)
			}
			if got := types.DeriveSha(b.Transactions(), trie.NewStackTrie(nil)); got.Hex() != it.TxRoot {
				t.Fatalf("%d: transactions root %s, want %s", it.Number, got.Hex(), it.TxRoot)
			}
			h, tail = b.Header(), b.V06Tail()
			// a body read back from storage keeps the proof
			rebuilt := types.NewBlockWithHeader(h).WithBody(*b.Body())
			if enc2, _ := rlp.EncodeToBytes(rebuilt); !bytes.Equal(enc2, raw) {
				t.Fatalf("%d: WithBody drops the body tail", it.Number)
			}
		}
		if h.Hash().Hex() != it.Hash || h.Number.Uint64() != it.Number {
			t.Fatalf("%d: hash %s, want %s", it.Number, h.Hash().Hex(), it.Hash)
		}
		ph, err := h.EpochProofHash()
		if err != nil {
			t.Fatal(err)
		}
		if it.EpochProofHash == "" {
			if ph != nil {
				t.Fatalf("%d: slot 9 on a pre-row header", it.Number)
			}
			continue
		}
		if ph == nil || ph.Hex() != it.EpochProofHash {
			t.Fatalf("%d: epochProofHash %v, want %s", it.Number, ph, it.EpochProofHash)
		}
		if _, err := types.DecodeExtraV3(h.Extra); err != nil {
			t.Fatalf("%d: Extra v3: %v", it.Number, err)
		}
		if it.Kind == "block" {
			if err := types.VerifyEpochProofCommitment(h, tail, true); err != nil {
				t.Fatalf("%d: %v", it.Number, err)
			}
			if err := types.VerifyEpochProofCommitment(h, tail, false); err == nil {
				t.Fatalf("%d: slot 9 accepted before the row", it.Number)
			}
			if len(tail) != 0 {
				// a stripped body is refused against the header commitment
				if err := types.VerifyEpochProofCommitment(h, nil, true); err == nil {
					t.Fatalf("%d: body without its proof accepted", it.Number)
				}
			}
		}
	}
}

func TestEpochProofCommitmentRules(t *testing.T) {
	item, _ := rlp.EncodeToBytes(&types.BodyEpochProof{Epoch: 79, Proof: []byte("XONE-EPB")})
	p, _ := types.DecodeBodyEpochProof(item)
	ph, zero := p.Hash(), common.Hash{}
	other := common.HexToHash("0x01")
	hdr := func(x *common.Hash) *types.Header {
		h := &types.Header{BaseFee: common.Big1}
		h.SetEpochProofHash(x)
		return h
	}
	for _, c := range []struct {
		name string
		h    *types.Header
		tail []rlp.RawValue
		v06  bool
		ok   bool
	}{
		{"pre-row plain", hdr(nil), nil, false, true},
		{"pre-row slot 9", hdr(&zero), nil, false, false},
		{"pre-row proof", hdr(nil), types.NewBodyEpochProofTail(item), false, false},
		{"row without slot 9", hdr(nil), nil, true, false},
		{"row zero, no proof", hdr(&zero), nil, true, true},
		{"row hash, no proof", hdr(&ph), nil, true, false},
		{"row zero with proof", hdr(&zero), types.NewBodyEpochProofTail(item), true, false},
		{"row proof", hdr(&ph), types.NewBodyEpochProofTail(item), true, true},
		{"row wrong hash", hdr(&other), types.NewBodyEpochProofTail(item), true, false},
		{"row bad tail", hdr(&ph), []rlp.RawValue{item}, true, false},
	} {
		if err := types.VerifyEpochProofCommitment(c.h, c.tail, c.v06); (err == nil) != c.ok {
			t.Errorf("%s: %v, want ok %t", c.name, err, c.ok)
		}
	}
	// a tail that is not seven placeholders and a hash is refused
	h := hdr(&zero)
	h.V06Tail[0] = rlp.RawValue{0x01}
	if _, err := h.EpochProofHash(); !errors.Is(err, types.ErrV06HeaderTail) {
		t.Fatalf("bad placeholder: %v", err)
	}
	h.V06Tail = h.V06Tail[:3]
	if _, err := h.EpochProofHash(); !errors.Is(err, types.ErrV06HeaderTail) {
		t.Fatalf("short tail: %v", err)
	}
}

type extraV3Ref struct {
	Extra []struct {
		Name       string `json:"name"`
		Input      string `json:"input"`
		OK         bool   `json:"ok"`
		Error      string `json:"error"`
		Round      uint64 `json:"round"`
		InfoHash   string `json:"infoHash"`
		InfoRound  uint64 `json:"infoRound"`
		InfoNumber uint64 `json:"infoNumber"`
		Gap        uint64 `json:"gap"`
		Bitmap     string `json:"bitmap"`
		Signers    int    `json:"signers"`
		SigsRoot   string `json:"sigsRoot"`
		Reencode   string `json:"reencode"`
	} `json:"extra"`
	Bitmaps []struct {
		Slots  []int  `json:"slots"`
		Bitmap string `json:"bitmap"`
	} `json:"bitmaps"`
	Bitmap108Refused bool `json:"bitmap108Refused"`
}

// TestExtraV3Reference runs every Extra v3 case of the reference: the same verdict with the
// matching error class, the same fields, and a re-encoding equal to the input.
func TestExtraV3Reference(t *testing.T) {
	var r extraV3Ref
	readPQV06(t, "extrav3_ref.json", &r)
	if len(r.Extra) < 20 {
		t.Fatalf("%d cases", len(r.Extra))
	}
	for _, c := range r.Extra {
		in := hexutil.MustDecode(c.Input)
		if c.Input == "0x" {
			in = nil
		}
		e, err := types.DecodeExtraV3(in)
		if !c.OK {
			if err == nil {
				t.Fatalf("%s: accepted; the reference refuses: %s", c.Name, c.Error)
			}
			var class error
			switch {
			case strings.Contains(c.Error, "is empty"):
				class = types.ErrExtraV3Empty
			case strings.Contains(c.Error, "too long"):
				class = types.ErrExtraV3Length
			case strings.HasPrefix(c.Error, "consensus version"):
				class = types.ErrExtraV3Version
			case strings.Contains(c.Error, "signer bitmap"):
				class = types.ErrExtraV3Bitmap
			}
			if class != nil && !errors.Is(err, class) {
				t.Fatalf("%s: error %v, want class %v (reference: %s)", c.Name, err, class, c.Error)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: refused: %v", c.Name, err)
		}
		q := e.QuorumCert
		if uint64(e.Round) != c.Round || q.ProposedBlockInfo.Hash.Hex() != c.InfoHash || uint64(q.ProposedBlockInfo.Round) != c.InfoRound ||
			q.ProposedBlockInfo.Number.Uint64() != c.InfoNumber || q.GapNumber != c.Gap ||
			!bytes.Equal(q.Bitmap[:], hexutil.MustDecode(c.Bitmap)) || q.Bitmap.Count() != c.Signers || q.SigsRoot.Hex() != c.SigsRoot {
			t.Fatalf("%s: fields differ: %+v", c.Name, e)
		}
		got, err := e.EncodeToBytes()
		if err != nil || !bytes.Equal(got, in) || !bytes.Equal(got, hexutil.MustDecode(c.Reencode)) {
			t.Fatalf("%s: re-encoding differs", c.Name)
		}
		v2 := e.ToV2(nil)
		if v2.Round != e.Round || v2.QuorumCert.GapNumber != q.GapNumber || v2.QuorumCert.ProposedBlockInfo.Hash != q.ProposedBlockInfo.Hash ||
			v2.QuorumCert.ProposedBlockInfo.Number.Cmp(q.ProposedBlockInfo.Number) != 0 || len(v2.QuorumCert.Signatures) != 0 {
			t.Fatalf("%s: V2 view differs", c.Name)
		}
	}
	for _, b := range r.Bitmaps {
		got, err := types.NewSignerBitmap(b.Slots)
		if err != nil || !bytes.Equal(got[:], hexutil.MustDecode(b.Bitmap)) {
			t.Fatalf("bitmap %v: %x %v", b.Slots, got, err)
		}
		slots := got.Slots()
		if len(slots) != len(b.Slots) || (len(slots) > 0 && slots[len(slots)-1] != b.Slots[len(b.Slots)-1]) {
			t.Fatalf("bitmap %v: slots %v", b.Slots, slots)
		}
	}
	if _, err := types.NewSignerBitmap([]int{108}); (err != nil) != r.Bitmap108Refused {
		t.Fatalf("slot 108: %v", err)
	}
}

// BodyMatchesHeader is the delivery check: the body tail is the one the header commits to.
func TestBodyMatchesHeader(t *testing.T) {
	item, _ := rlp.EncodeToBytes(&types.BodyEpochProof{Epoch: 3, Proof: []byte("p")})
	p, _ := types.DecodeBodyEpochProof(item)
	ph, zero := p.Hash(), common.Hash{}
	tail := types.NewBodyEpochProofTail(item)
	for _, c := range []struct {
		slot9 *common.Hash
		tail  []rlp.RawValue
		ok    bool
	}{{nil, nil, true}, {nil, tail, false}, {&zero, nil, true}, {&zero, tail, false}, {&ph, tail, true}, {&ph, nil, false}} {
		h := &types.Header{BaseFee: common.Big1}
		h.SetEpochProofHash(c.slot9)
		if got := types.BodyMatchesHeader(h, c.tail); got != c.ok {
			t.Errorf("slot9 %v tail %d: %v, want %v", c.slot9, len(c.tail), got, c.ok)
		}
	}
}

// A v0.6 header with no transactions and no uncles still has a body when its
// slot 9 commits to an epoch proof (public 5051 block 16200 and later).
func TestEmptyBodyEpochProof(t *testing.T) {
	ph, zero := common.HexToHash("0xafc0b4ac"), common.Hash{}
	for _, c := range []struct {
		name  string
		hash  *common.Hash
		empty bool
	}{
		{"no tail", nil, true},
		{"zero slot 9", &zero, true},
		{"proof slot 9", &ph, false},
	} {
		h := &types.Header{TxHash: types.EmptyRootHash, UncleHash: types.EmptyUncleHash, BaseFee: common.Big1}
		h.SetEpochProofHash(c.hash)
		if got := h.EmptyBody(); got != c.empty {
			t.Errorf("%s: EmptyBody %t, want %t", c.name, got, c.empty)
		}
	}
}
