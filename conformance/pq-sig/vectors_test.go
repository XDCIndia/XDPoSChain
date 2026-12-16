package pqsig

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/crypto"
)

// Wire sizes for the two shared files. The recoverable ECDSA prefix is
// crypto.SignatureLength bytes. The remaining sizes are the signature and
// public-key lengths carried by each file. This package does not implement
// ML-DSA-65 or leanXMSS; a correct-length post-quantum half is reported as
// not supported.
const (
	trailerLen = 4

	mldsa65PKLen  = 1952
	mldsa65SigLen = 3309

	leanxmssPKLen  = 36
	leanxmssSigLen = 1894

	mldsa65File = "mldsa65.tsv"
	mldsa65SHA  = "69e776c87a126606c73d7512788327dd2e18bd87c1a7e85958499bb7c6acd209"
	mldsa65Rows = 24

	leanxmssFile = "leanxmss.tsv"
	leanxmssSHA  = "5251d28bf17d76d702717ed1fc8aae5afd513af90f0cb7cee24d6b6b1c89d909"
	leanxmssRows = 21
)

// kindTag is the context string bound to a consensus kind. ML-DSA uses it as
// the context. The 36-byte message trailer must name the same kind.
type kindTag struct {
	code byte
	ctx  string
}

func kindOf(name string) (kindTag, bool) {
	switch name {
	case "vote":
		return kindTag{1, "xone-pq/v1/vote"}, true
	case "timeout":
		return kindTag{2, "xone-pq/v1/timeout"}, true
	case "seal":
		return kindTag{3, "xone-pq/v1/seal"}, true
	default:
		return kindTag{}, false
	}
}

func trailerMatches(msg []byte, k kindTag) bool {
	return len(msg) == crypto.DigestLength+trailerLen &&
		msg[crypto.DigestLength] == 0x58 &&
		msg[crypto.DigestLength+1] == 0x44 &&
		msg[crypto.DigestLength+2] == 0x01 &&
		msg[crypto.DigestLength+3] == k.code
}

type vectorFile struct {
	name     string
	sha      string
	rows     int
	pkLen    int
	pqSigLen int
	hasCtx   bool
	hasPrim  bool
	hasLeaf  bool
}

func TestSharedSignatureVectors(t *testing.T) {
	runFile(t, vectorFile{
		name: mldsa65File, sha: mldsa65SHA, rows: mldsa65Rows,
		pkLen: mldsa65PKLen, pqSigLen: mldsa65SigLen,
		hasCtx: true,
	})
	runFile(t, vectorFile{
		name: leanxmssFile, sha: leanxmssSHA, rows: leanxmssRows,
		pkLen: leanxmssPKLen, pqSigLen: leanxmssSigLen,
		hasPrim: true, hasLeaf: true,
	})
}

func runFile(t *testing.T, spec vectorFile) {
	t.Helper()
	raw, err := os.ReadFile(spec.name)
	if err != nil {
		t.Fatalf("read %s: %v", spec.name, err)
	}
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:]); got != spec.sha {
		t.Fatalf("%s sha256 %s, want %s", spec.name, got, spec.sha)
	}

	var lines []string
	for line := range strings.SplitSeq(string(raw), "\n") {
		if line != "" {
			lines = append(lines, line)
		}
	}
	if len(lines) == 0 {
		t.Fatalf("%s is empty", spec.name)
	}
	header := strings.TrimPrefix(lines[0], "# ")
	if header == lines[0] {
		t.Fatalf("%s header does not start with a comment marker", spec.name)
	}
	col := indexColumns(strings.Split(header, "\t"))
	data := lines[1:]
	if len(data) != spec.rows {
		t.Fatalf("%s has %d rows, want %d", spec.name, len(data), spec.rows)
	}

	var tally counts
	for _, line := range data {
		fields := strings.Split(line, "\t")
		row, err := parseRow(fields, col, spec)
		if err != nil {
			t.Fatalf("%s: %v", spec.name, err)
		}
		got, err := evaluate(row, spec)
		if err != nil {
			t.Fatalf("%s %s: %v", spec.name, row.id, err)
		}
		tally.add(got)
		text := fmt.Sprintf("%s %s ecdsa=%s pq=%s hybrid=%s", spec.name, row.id, got.ecdsa, got.pq, got.hybrid)
		if spec.hasPrim {
			text += " prim=" + got.prim
		}
		t.Log(text)
		if got.failed() {
			t.Error(text)
		}
	}
	summary := tally.format(spec)
	t.Log(summary)
}

type counts struct {
	ecdsaPass, ecdsaFail, ecdsaRan int
	pqPass, pqFail, pqUnsupported  int
	hyPass, hyFail, hyUnsupported  int
	primPass, primFail, primUnsup  int
}

func (c *counts) add(g result) {
	c.ecdsaPass, c.ecdsaFail, c.ecdsaRan = addClass(c.ecdsaPass, c.ecdsaFail, c.ecdsaRan, g.ecdsa)
	c.pqPass, c.pqFail, c.pqUnsupported = addClass(c.pqPass, c.pqFail, c.pqUnsupported, g.pq)
	c.hyPass, c.hyFail, c.hyUnsupported = addClass(c.hyPass, c.hyFail, c.hyUnsupported, g.hybrid)
	if g.prim != "" {
		c.primPass, c.primFail, c.primUnsup = addClass(c.primPass, c.primFail, c.primUnsup, g.prim)
	}
}

func addClass(pass, fail, other int, verdict string) (int, int, int) {
	switch {
	case strings.HasPrefix(verdict, "pass"):
		return pass + 1, fail, other
	case strings.HasPrefix(verdict, "fail"):
		return pass, fail + 1, other
	default:
		return pass, fail, other + 1
	}
}

func (c counts) format(spec vectorFile) string {
	s := fmt.Sprintf("%s rows=%d ecdsa_pass=%d ecdsa_fail=%d ecdsa_unpinned=%d pq_pass=%d pq_fail=%d pq_unsupported=%d hybrid_pass=%d hybrid_fail=%d hybrid_unsupported=%d",
		spec.name, spec.rows,
		c.ecdsaPass, c.ecdsaFail, c.ecdsaRan,
		c.pqPass, c.pqFail, c.pqUnsupported,
		c.hyPass, c.hyFail, c.hyUnsupported)
	if spec.hasPrim {
		s += fmt.Sprintf(" prim_pass=%d prim_fail=%d prim_unsupported=%d", c.primPass, c.primFail, c.primUnsup)
	}
	return s
}

type result struct {
	ecdsa, pq, hybrid, prim string
}

func (r result) failed() bool {
	for _, v := range []string{r.ecdsa, r.pq, r.hybrid, r.prim} {
		if strings.HasPrefix(v, "fail") {
			return true
		}
	}
	return false
}

type row struct {
	id       string
	kind     kindTag
	ctx      []byte
	signer   []byte
	pk       []byte
	msg      []byte
	item     []byte
	leafNone bool
	prim     bool
	pq       bool
	hybrid   bool
}

func parseRow(fields []string, col map[string]int, spec vectorFile) (row, error) {
	need := []string{"id", "kind", "signer", "pk_hex", "msg36_hex", "item_hex", "pq", "hybrid"}
	if spec.hasCtx {
		need = append(need, "ctx_hex")
	}
	if spec.hasPrim {
		need = append(need, "prim")
	}
	if spec.hasLeaf {
		need = append(need, "leaf")
	}
	for _, name := range need {
		if _, ok := col[name]; !ok {
			return row{}, fmt.Errorf("missing column %s", name)
		}
		if col[name] >= len(fields) {
			return row{}, fmt.Errorf("row %q is missing %s", field(fields, col, "id"), name)
		}
	}
	id := fields[col["id"]]
	k, ok := kindOf(fields[col["kind"]])
	if !ok {
		return row{}, fmt.Errorf("%s: unknown kind %q", id, fields[col["kind"]])
	}
	signer, err := hex.DecodeString(fields[col["signer"]])
	if err != nil {
		return row{}, fmt.Errorf("%s: signer: %w", id, err)
	}
	pk, err := hex.DecodeString(fields[col["pk_hex"]])
	if err != nil {
		return row{}, fmt.Errorf("%s: public key: %w", id, err)
	}
	msg, err := hex.DecodeString(fields[col["msg36_hex"]])
	if err != nil {
		return row{}, fmt.Errorf("%s: message: %w", id, err)
	}
	item, err := hex.DecodeString(fields[col["item_hex"]])
	if err != nil {
		return row{}, fmt.Errorf("%s: item: %w", id, err)
	}
	out := row{
		id: id, kind: k, signer: signer, pk: pk, msg: msg, item: item,
		pq: accept(fields[col["pq"]]), hybrid: accept(fields[col["hybrid"]]),
	}
	if spec.hasCtx {
		out.ctx, err = hex.DecodeString(fields[col["ctx_hex"]])
		if err != nil {
			return row{}, fmt.Errorf("%s: context: %w", id, err)
		}
		if string(out.ctx) != k.ctx {
			return row{}, fmt.Errorf("%s: context %q is not the kind context %q", id, out.ctx, k.ctx)
		}
	}
	if spec.hasPrim {
		out.prim = accept(fields[col["prim"]])
	}
	if spec.hasLeaf {
		leaf := fields[col["leaf"]]
		if leaf == "-" {
			out.leafNone = true
		} else if _, err := strconv.ParseUint(leaf, 10, 32); err != nil {
			return row{}, fmt.Errorf("%s: leaf: %w", id, err)
		}
	}
	if fields[col["pq"]] != "accept" && fields[col["pq"]] != "reject" {
		return row{}, fmt.Errorf("%s: pq column %q", id, fields[col["pq"]])
	}
	if fields[col["hybrid"]] != "accept" && fields[col["hybrid"]] != "reject" {
		return row{}, fmt.Errorf("%s: hybrid column %q", id, fields[col["hybrid"]])
	}
	if spec.hasPrim && fields[col["prim"]] != "accept" && fields[col["prim"]] != "reject" {
		return row{}, fmt.Errorf("%s: prim column %q", id, fields[col["prim"]])
	}
	return out, nil
}

func field(fields []string, col map[string]int, name string) string {
	i, ok := col[name]
	if !ok || i >= len(fields) {
		return ""
	}
	return fields[i]
}

func accept(s string) bool { return s == "accept" }

func indexColumns(fields []string) map[string]int {
	col := make(map[string]int, len(fields))
	for i, name := range fields {
		col[name] = i
	}
	return col
}

func evaluate(r row, spec vectorFile) (result, error) {
	ec, err := ecdsaAccepts(r.msg, r.item, r.signer, spec.pqSigLen)
	if err != nil {
		return result{}, err
	}
	framed := len(r.pk) == spec.pkLen && len(r.item) == crypto.SignatureLength+spec.pqSigLen
	// A post-quantum verdict is known only when the row's context, trailer,
	// leaf rule or wire size refuses the item before any scheme verifier.
	// Matching sizes with a matching trailer still need a verifier.
	pqKnown := false
	pqGot := false
	if !framed || !trailerMatches(r.msg, r.kind) || r.leafNone {
		pqKnown = true
		pqGot = false
	}
	var out result
	out.ecdsa = ecdsaVerdict(ec, r.pq, r.hybrid)
	if pqKnown {
		out.pq = matchBool(pqGot, r.pq)
	} else {
		out.pq = "unsupported"
	}
	switch {
	case pqKnown || !ec:
		out.hybrid = matchBool(pqKnown && pqGot && ec, r.hybrid)
	default:
		out.hybrid = "unsupported"
	}
	out.prim = primVerdict(r, spec, framed)
	return out, nil
}

func primVerdict(r row, spec vectorFile, framed bool) string {
	if !spec.hasPrim {
		return ""
	}
	if !framed {
		return matchBool(false, r.prim)
	}
	return "unsupported"
}

// ecdsaVerdict checks the recoverable prefix. The file pins that bit when the
// post-quantum column accepts (hybrid is then the ECDSA bit) or when hybrid
// accepts (both halves must accept). Otherwise the recovery still runs.
func ecdsaVerdict(got, pqAccept, hybridAccept bool) string {
	switch {
	case hybridAccept:
		return matchBool(got, true)
	case pqAccept:
		return matchBool(got, false)
	default:
		return "ran:" + word(got)
	}
}

func matchBool(got, want bool) string {
	if got == want {
		return "pass:" + word(got)
	}
	return "fail:got " + word(got) + " want " + word(want)
}

func word(accept bool) string {
	if accept {
		return "accept"
	}
	return "reject"
}

// ecdsaAccepts recovers the signer of the first half of the item. The digest
// is the first 32 bytes of the 36-byte message, which already binds the kind
// context. The item must be exactly the ECDSA prefix plus one scheme signature.
func ecdsaAccepts(msg, item, signer []byte, pqSigLen int) (bool, error) {
	if len(msg) != crypto.DigestLength+trailerLen {
		return false, fmt.Errorf("message is %d bytes", len(msg))
	}
	if len(signer) != common.AddressLength {
		return false, fmt.Errorf("signer is %d bytes", len(signer))
	}
	if len(item) != crypto.SignatureLength+pqSigLen {
		return false, nil
	}
	pub, err := crypto.SigToPub(msg[:crypto.DigestLength], item[:crypto.SignatureLength])
	if err != nil {
		return false, nil
	}
	var want common.Address
	copy(want[:], signer)
	return crypto.PubkeyToAddress(*pub) == want, nil
}
