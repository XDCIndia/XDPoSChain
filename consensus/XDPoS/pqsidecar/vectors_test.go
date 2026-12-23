package pqsidecar

import (
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"slices"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/crypto"
)

// The generator inputs of testdata/vectors.json (see testdata/SOURCE.md).
func fill(seed uint64, n int) []byte {
	out := make([]byte, n)
	for j := range out {
		u := uint64(j)
		out[j] = byte(seed*37 + u*13 + u>>8)
	}
	return out
}

func genSigs(kind string, n int) [][]byte {
	out := make([][]byte, n)
	for i := range out {
		l := 64
		switch kind {
		case "mldsa":
			l = 3309
		case "var":
			l = (i * 53) % 200
		}
		out[i] = fill(1000+uint64(i), l)
	}
	return out
}

func genECDSA(n int) [][65]byte {
	out := make([][65]byte, n)
	for i := range out {
		copy(out[i][:], fill(5000+uint64(i), 65))
	}
	return out
}

func genECDSASeal() *[65]byte {
	var s [65]byte
	copy(s[:], fill(9999, 65))
	return &s
}

func genSeal(n int) []byte { return fill(7777, n) }

var errByName = map[string]error{
	"TooLarge":                ErrTooLarge,
	"Malformed":               ErrMalformed,
	"TooManySignatures":       ErrTooManySignatures,
	"EmptySeal":               ErrEmptySeal,
	"MissingEcdsaInP1":        ErrMissingECDSA,
	"UnexpectedEcdsaInP2":     ErrUnexpectedECDSA,
	"EcdsaCountMismatch":      ErrECDSACountMismatch,
	"BadEcdsaSignatureLength": ErrBadECDSALength,
	"InvalidBitmap":           ErrInvalidBitmap,
	"BitmapCountMismatch":     ErrBitmapCountMismatch,
	"HashMismatch":            ErrHashMismatch,
	"ZeroHash":                ErrZeroHash,
}

// sameResult checks err against the reference result name ("ok" or an error variant).
func sameResult(t *testing.T, what, want string, err error) {
	t.Helper()
	if want == "ok" {
		if err != nil {
			t.Errorf("%s: got %v, want ok", what, err)
		}
		return
	}
	target, known := errByName[want]
	if !known {
		t.Fatalf("%s: unknown reference error %q", what, want)
	}
	if !errors.Is(err, target) {
		t.Errorf("%s: got %v, want %s", what, err, want)
	}
}

type vector struct {
	T, Sig, Case, Res, Kind   string
	N, Seal, Zeros, Len, Plen int
	Hybrid                    bool
	Round, Gap, ID            uint64
	Hash                      byte
	Out, Keccak, Hex          string
	Any, P1, P2, Check        string
}

func (v *vector) input(t *testing.T) []byte {
	t.Helper()
	b, err := hex.DecodeString(v.Hex)
	if err != nil {
		t.Fatal(err)
	}
	return append(b, make([]byte, v.Zeros)...)
}

func checkBytes(t *testing.T, what string, v *vector, got []byte) {
	t.Helper()
	if v.Len != 0 && len(got) != v.Len {
		t.Errorf("%s: length %d, want %d", what, len(got), v.Len)
	}
	if v.Keccak != "" && crypto.Keccak256Hash(got).Hex() != v.Keccak {
		t.Errorf("%s: keccak %s, want %s", what, crypto.Keccak256Hash(got).Hex(), v.Keccak)
	}
	if v.Hex != "" && hex.EncodeToString(got) != v.Hex {
		t.Errorf("%s: bytes differ\n got %x\nwant %s", what, got, v.Hex)
	}
}

func repeat(b byte) (h common.Hash) {
	for i := range h {
		h[i] = b
	}
	return h
}

func certKind(s string) CertKind {
	if s == "Tc" {
		return CertTC
	}
	return CertQC
}

// TestReferenceVectors runs every case of the reference generator except its file archive.
func TestReferenceVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vs []vector
	if err := json.Unmarshal(raw, &vs); err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for i := range vs {
		v := &vs[i]
		counts[v.T]++
		switch v.T {
		case "sigsroot", "sigsroothybrid", "tcsigsroot", "sealhash", "sealhashhybrid":
			testCommitment(t, v)
		case "payload":
			testPayloadEncode(t, v)
		case "payloadenc":
			p := Payload{BlockHash: repeat(0x99), QCSigs: genSigs("var", 3), Seal: genSeal(1), ECDSAQC: genECDSA(2), ECDSASeal: genECDSASeal()}
			if v.Case == "too-large" {
				p = Payload{BlockHash: repeat(0x99), Seal: genSeal(1)}
				for i := 0; i < 108; i++ {
					p.QCSigs = append(p.QCSigs, fill(uint64(i), 4900))
				}
			}
			_, err := p.Encode()
			sameResult(t, "encode "+v.Case, v.Res, err)
		case "payloaddec":
			raw := v.input(t)
			_, err := Decode(raw)
			sameResult(t, v.Case+" any", v.Any, err)
			_, err = DecodeForStage(raw, P1Hybrid)
			sameResult(t, v.Case+" p1", v.P1, err)
			_, err = DecodeForStage(raw, P2PQOnly)
			sameResult(t, v.Case+" p2", v.P2, err)
		case "tc":
			testTCEncode(t, v)
		case "tcdec":
			tc, err := DecodeTC(v.input(t))
			sameResult(t, "tc "+v.Case, v.Res, err)
			if err == nil {
				sameResult(t, "tc check "+v.Case, v.Check, tc.Check())
			}
		case "certreq":
			r := CertRequest{ID: v.ID, Kind: certKind(v.Kind), Hash: repeat(v.Hash)}
			checkBytes(t, "certreq", v, r.Encode())
			got, err := DecodeCertRequest(r.Encode())
			if err != nil || *got != r {
				t.Errorf("certreq round trip: %v %+v", err, got)
			}
			if !IsCertRequest(r.Encode()) {
				t.Error("certreq magic")
			}
		case "certresp":
			testCertResponse(t, v)
		case "certreqdec":
			_, err := DecodeCertRequest(v.input(t))
			sameResult(t, "certreq "+v.Case, v.Res, err)
		case "certrespdec":
			_, err := DecodeCertResponse(v.input(t))
			sameResult(t, "certresp "+v.Case, v.Res, err)
		case "certrespbig":
			payload := bytes.Repeat([]byte{5}, v.N)
			inner := []byte{0x01, 0x80}
			inner = appendBytes(inner, bytes.Repeat([]byte{0xab}, 32))
			inner = appendBytes(inner, payload)
			raw := append(appendListHeader([]byte("XONECR06"), len(inner)), inner...)
			checkBytes(t, "certrespbig", v, raw)
			_, err := DecodeCertResponse(raw)
			sameResult(t, "certrespbig", v.Res, err)
		case "archive":
			// the reference file archive; this store keeps settled sidecars in the database
		default:
			t.Fatalf("unknown vector type %q", v.T)
		}
	}
	if counts["payload"] == 0 || counts["payloaddec"] == 0 || counts["sigsroot"] == 0 {
		t.Fatalf("vectors by type: %v", counts)
	}
}

func testCommitment(t *testing.T, v *vector) {
	t.Helper()
	var got common.Hash
	q := genSigs(v.Sig, v.N)
	switch v.T {
	case "sigsroot":
		got = SigsRoot(q, genSeal(v.Seal))
	case "sigsroothybrid":
		got = SigsRootHybrid(q, genSeal(v.Seal), genECDSA(v.N), genECDSASeal())
	case "tcsigsroot":
		got = TCSigsRoot(v.Round, v.Gap, q)
	case "sealhash":
		got = SealHash(genSeal(v.Seal))
	case "sealhashhybrid":
		got = SealHashHybrid(genSeal(v.Seal), genECDSASeal())
	}
	if got.Hex() != v.Out {
		t.Errorf("%s sig=%s n=%d seal=%d: %s, want %s", v.T, v.Sig, v.N, v.Seal, got.Hex(), v.Out)
	}
}

func testPayloadEncode(t *testing.T, v *vector) {
	t.Helper()
	p := &Payload{BlockHash: repeat(0x99), QCSigs: genSigs(v.Sig, v.N), Seal: genSeal(v.Seal)}
	if v.Hybrid {
		p.ECDSAQC, p.ECDSASeal = genECDSA(v.N), genECDSASeal()
	}
	raw, err := p.Encode()
	sameResult(t, "payload encode", v.Res, err)
	if err != nil {
		return
	}
	checkBytes(t, "payload", v, raw)
	for _, c := range []struct {
		st   Stage
		want string
	}{{P1Hybrid, v.P1}, {P2PQOnly, v.P2}, {0, "ok"}} {
		var got *Payload
		if c.st == 0 {
			got, err = Decode(raw)
		} else {
			got, err = DecodeForStage(raw, c.st)
		}
		sameResult(t, "payload decode", c.want, err)
		if err == nil && !samePayload(got, p) {
			t.Errorf("payload n=%d hybrid=%v: decode differs", v.N, v.Hybrid)
		}
	}
}

func samePayload(a, b *Payload) bool {
	return a.BlockHash == b.BlockHash && slices.EqualFunc(a.QCSigs, b.QCSigs, bytes.Equal) &&
		bytes.Equal(a.Seal, b.Seal) && slices.Equal(a.ECDSAQC, b.ECDSAQC) &&
		(a.ECDSASeal == nil) == (b.ECDSASeal == nil) && (a.ECDSASeal == nil || *a.ECDSASeal == *b.ECDSASeal)
}

func testTCEncode(t *testing.T, v *vector) {
	t.Helper()
	tc := &TCPayload{Round: 55, GapNumber: 450, Sigs: genSigs("tc", v.N)}
	tc.TCHash = TCSigsRoot(55, 450, tc.Sigs)
	for i := 0; i < min(v.N, MaxQCSigs); i++ {
		tc.Bitmap[i/8] |= 1 << (i % 8)
	}
	raw, err := tc.Encode()
	sameResult(t, "tc encode", v.Res, err)
	if err != nil {
		return
	}
	checkBytes(t, "tc", v, raw)
	got, err := DecodeTC(raw)
	if err != nil || got.Round != 55 || got.GapNumber != 450 || got.TCHash != tc.TCHash || got.Bitmap != tc.Bitmap ||
		!slices.EqualFunc(got.Sigs, tc.Sigs, bytes.Equal) {
		t.Fatalf("tc n=%d round trip: %v", v.N, err)
	}
	sameResult(t, "tc check", v.Check, got.Check())
}

func testCertResponse(t *testing.T, v *vector) {
	t.Helper()
	r := &CertResponse{ID: v.ID, Kind: certKind(v.Kind), Hash: repeat(v.Hash)}
	if v.Plen > 0 {
		r.Payload = fill(31, v.Plen)
	}
	raw, err := r.Encode()
	sameResult(t, "certresp encode", v.Res, err)
	if err != nil {
		return
	}
	checkBytes(t, "certresp", v, raw)
	got, err := DecodeCertResponse(raw)
	if err != nil || got.ID != r.ID || got.Kind != r.Kind || got.Hash != r.Hash || !bytes.Equal(got.Payload, r.Payload) {
		t.Errorf("certresp round trip: %v", err)
	}
}

// norm turns Go values into the JSON shape of the reference results.
func norm(t *testing.T, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestWireReferenceVectors: every 0xe5 and 0xec body the reference accepts is accepted with
// the same fields and re-encodes to itself, every one it refuses is refused, and the chunking
// of a payload gives the reference frame bodies.
func TestWireReferenceVectors(t *testing.T) {
	f, err := os.Open("testdata/wire_vectors.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		Sidecar [][]any `json:"sidecar"`
		Request [][]any `json:"request"`
		Chunks  [][]any `json:"chunks"`
	}
	if err := json.NewDecoder(zr).Decode(&d); err != nil {
		t.Fatal(err)
	}
	if len(d.Sidecar) < 100 || len(d.Request) < 100 || len(d.Chunks) == 0 {
		t.Fatalf("vector counts %d %d %d", len(d.Sidecar), len(d.Request), len(d.Chunks))
	}
	hx := func(v any) []byte {
		b, err := hex.DecodeString(v.(string))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for i, e := range d.Sidecar {
		body := hx(e[0])
		fr, err := DecodeFrame(body)
		if (err == nil) != (e[1] != nil) {
			t.Fatalf("sidecar %d %x: got %v, reference accepts %v", i, body[:min(len(body), 40)], err, e[1] != nil)
		}
		if err == nil {
			got := norm(t, []any{fr.Epoch, fr.Scheme, fr.Index, fr.Count, len(fr.Payload)})
			if !reflect.DeepEqual(got, e[1]) {
				t.Fatalf("sidecar %d: fields %v want %v", i, got, e[1])
			}
			if enc, _ := fr.Encode(); !bytes.Equal(enc, body) {
				t.Fatalf("sidecar %d: re-encode differs", i)
			}
		}
	}
	for i, e := range d.Request {
		body := hx(e[0])
		g, err := DecodeGetSidecar(body)
		if (err == nil) != (e[1] != nil) {
			t.Fatalf("request %d %x: got %v, reference accepts %v", i, body, err, e[1] != nil)
		}
		if err == nil && (!bytes.Equal(g.Encode(), body) || !reflect.DeepEqual(norm(t, []any{g.Epoch, hex.EncodeToString(g.Block[:])}), e[1])) {
			t.Fatalf("request %d: fields or re-encode", i)
		}
	}
	block := common.BigToHash(common.Big0)
	block[29], block[30], block[31] = 0xab, 0xcd, 0xef
	for _, e := range d.Chunks {
		n := int(e[0].(float64))
		frames, err := SplitSidecar(9, block, 6, bytes.Repeat([]byte{0x33}, n))
		if (err == nil) != (e[1] != nil) {
			t.Fatalf("split %d bytes: %v, reference accepts %v", n, err, e[1] != nil)
		}
		if err == nil {
			sums := []any{}
			for _, f := range frames {
				h := crypto.Keccak256Hash(f)
				sums = append(sums, hex.EncodeToString(h[:]))
			}
			if !reflect.DeepEqual(sums, e[1]) {
				t.Fatalf("split %d bytes: chunk bodies differ from the reference", n)
			}
		}
	}
}

// TestEpochProofMessages round-trips the three epoch-proof messages and refuses a body over
// 512 KiB, a malformed proof item and a non-canonical body.
func TestEpochProofMessages(t *testing.T) {
	proofInner := appendBytes(nil, []byte{0x07})
	proofInner = appendBytes(proofInner, []byte{0x01})
	for i := 0; i < 3; i++ {
		proofInner = appendBytes(proofInner, bytes.Repeat([]byte{byte(i + 1)}, 32))
	}
	proofInner = appendBytes(proofInner, []byte("proof-bytes"))
	proof := append(appendListHeader(nil, len(proofInner)), proofInner...)
	for _, m := range []*EpochProofMessage{
		{Code: NewEpochProof, Epoch: 7, ProofHash: repeat(0x44), Size: 1234},
		{Code: GetEpochProof, RequestID: 9, Epoch: 7},
		{Code: EpochProofMsg, RequestID: 9, Proof: proof, Epoch: 7},
		{Code: EpochProofMsg, RequestID: 10},
	} {
		body := m.Encode()
		got, err := DecodeEpochProofMessage(m.Code, body)
		if err != nil || !reflect.DeepEqual(got, m) {
			t.Fatalf("code %#x: %v %+v", m.Code, err, got)
		}
		if _, err := DecodeEpochProofMessage(m.Code, append(bytes.Clone(body), 0x80)); err == nil {
			t.Fatalf("code %#x: trailing byte accepted", m.Code)
		}
	}
	bad := (&EpochProofMessage{Code: EpochProofMsg, RequestID: 1, Proof: appendListHeader(nil, 0)}).Encode()
	if _, err := DecodeEpochProofMessage(EpochProofMsg, bad); err == nil {
		t.Fatal("empty proof item accepted")
	}
	if _, err := DecodeEpochProofMessage(EpochProofMsg, make([]byte, MaxEpochProof+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized: %v", err)
	}
	if _, err := DecodeEpochProofMessage(SidecarMsg, nil); err == nil {
		t.Fatal("0xe5 decoded as an epoch-proof message")
	}
}

func TestMaxMsgSize(t *testing.T) {
	for _, c := range []struct {
		version uint
		code    uint64
		want    int
	}{
		{110, SidecarMsg, MaxSidecarFrame}, {110, NewEpochProof, MaxEpochProof}, {110, EpochProofMsg, MaxEpochProof},
		{110, GetSidecarMsg, 0}, {110, VoteAnnounceMsg, 0},
		{111, SidecarMsg, MaxSidecarFrame}, {111, GetSidecarMsg, MaxGetSidecar}, {111, VoteBodyMsg, MaxVoteGossip},
		{100, SidecarMsg, 0}, {165, SidecarMsg, 0}, {110, 0x07, 0},
	} {
		if got := MaxMsgSize(c.version, c.code); got != c.want {
			t.Errorf("MaxMsgSize(%d, %#x) = %d, want %d", c.version, c.code, got, c.want)
		}
	}
}
