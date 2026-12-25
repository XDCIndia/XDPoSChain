// Package leansig verifies post-quantum scheme 0x0017: leanSig
// SIGAbortingTargetSumLifetime32Dim46Base8 at leanSig c08a3bae (WP v0.6;
// Poseidon1 over KoalaBear, base 8, dimension 46, target sum 200, tree height
// 2^32). Port of xOneRS crates/xone-evm/src/pq_leansig.rs (verifier only).
//
// UNAUDITED and devnet only: upstream leanSig "is not audited and is not meant
// to be used in production". The scheme is inert until a chain sets
// pqLeanSigV06Block.
//
// xOne wire:
//   - public key: 52 bytes, root[8 x u32 LE] || parameter[5 x u32 LE];
//   - signature: leaf_le4 || leanSig SSZ signature (4 + 2,536 = 2,540 bytes),
//     SSZ offsets pinned (u32le@0 = 36, u32le@32 = 1,064, u32le@36 = 4);
//   - message: exactly 32 bytes.
//
// Every field element must be canonical (< p), so a byte string that would not
// re-encode to itself is refused. All inputs are public.
package leansig

import (
	"encoding/binary"
	"math/big"
	"sync"

	"golang.org/x/crypto/sha3"
)

const (
	// SchemeID of leanSig in the xOne post-quantum registry.
	SchemeID uint16 = 0x0017
	// PublicKeyLen is the SSZ public key: 8 + 5 KoalaBear elements.
	PublicKeyLen = 52
	// SSZSignatureLen is the leanSig SSZ signature of PROD_CONFIG.
	SSZSignatureLen = 2536
	// SignatureLen is the xOne wire signature: leaf_le4 || SSZ signature.
	SignatureLen = 4 + SSZSignatureLen
	// MessageLen is the only message length leanSig signs.
	MessageLen = 32
)

// ConsensusDomain prefixes a v0.6 consensus message.
var ConsensusDomain = []byte("XDPoS-PQ-consensus/v1")

const (
	p = 0x7f000001 // KoalaBear: 2^31 - 2^24 + 1

	logLifetime = 32
	dimension   = 46
	base        = 8
	targetSum   = 200
	z           = 8
	q           = 127
	paramLen    = 5
	tweakLen    = 2
	msgLenFE    = 9
	randLen     = 7
	hashLen     = 8
	capacity    = 9

	sepChain = 0x00
	sepTree  = 0x01
	sepMsg   = 0x02
)

type node [hashLen]uint32

func add(a, b uint32) uint32 { return uint32((uint64(a) + uint64(b)) % p) }
func mul(a, b uint32) uint32 { return uint32(uint64(a) * uint64(b) % p) }
func cube(a uint32) uint32   { return mul(mul(a, a), a) }

// permute is the textbook Poseidon1 permutation of Plonky3 (x^3 S-box, 4 + rp
// + 4 rounds, circulant MDS with the given first row).
func permute(s []uint32, rc [][]uint32, mdsRow []uint32) {
	w, rounds := len(s), len(rc)
	tmp := make([]uint32, w)
	for r := 0; r < rounds; r++ {
		full := r < 4 || r >= rounds-4
		for i := range s {
			s[i] = add(s[i], rc[r][i])
			if full || i == 0 {
				s[i] = cube(s[i])
			}
		}
		for i := 0; i < w; i++ {
			var acc uint64
			for j := 0; j < w; j++ {
				acc += uint64(mdsRow[(j-i+w)%w]) * uint64(s[j]) % p
			}
			tmp[i] = uint32(acc % p)
		}
		copy(s, tmp)
	}
}

var rc16s, rc24s [][]uint32

func init() {
	for i := range rc16 {
		rc16s = append(rc16s, rc16[i][:])
	}
	for i := range rc24 {
		rc24s = append(rc24s, rc24[i][:])
	}
}

func perm(s []uint32) {
	if len(s) == 16 {
		permute(s, rc16s, mdsRow16[:])
	} else {
		permute(s, rc24s, mdsRow24[:])
	}
}

// compress is poseidon_compress: permute the zero-padded input, add it back (feed-forward)
// and return the first outLen elements.
func compress(width, outLen int, in []uint32) []uint32 {
	s := make([]uint32, width)
	copy(s, in)
	perm(s)
	for i := 0; i < len(in); i++ {
		s[i] = add(s[i], in[i])
	}
	return s[:outLen]
}

// digits writes acc in base p, least significant first.
func digits(acc uint64, n int) []uint32 {
	out := make([]uint32, n)
	for i := range out {
		out[i] = uint32(acc % p)
		acc /= p
	}
	return out
}

func treeTweak(level uint8, pos uint32) []uint32 {
	return digits(uint64(level)<<40|uint64(pos)<<8|sepTree, tweakLen)
}

func chainTweak(epoch uint32, chain, pos uint8) []uint32 {
	return digits(uint64(epoch)<<24|uint64(chain)<<16|uint64(pos)<<8|sepChain, tweakLen)
}

func toNode(v []uint32) (n node) { copy(n[:], v); return }

// chainStep is the tweak hash of one node: compress16(value || parameter || tweak).
func chainStep(param []uint32, tweak []uint32, v node) node {
	in := append(append(append([]uint32{}, v[:]...), param...), tweak...)
	return toNode(compress(16, hashLen, in))
}

// treeHash is the tweak hash of two nodes: compress24(parameter || tweak || left || right).
func treeHash(param []uint32, tweak []uint32, l, r node) node {
	in := append(append(append(append([]uint32{}, param...), tweak...), l[:]...), r[:]...)
	return toNode(compress(24, hashLen, in))
}

var (
	capOnce sync.Once
	capVal  []uint32
)

// leafCapacity is poseidon_safe_domain_separator([PARAMETER_LEN, TWEAK_LEN, NUM_CHUNKS, HASH_LEN]).
func leafCapacity() []uint32 {
	capOnce.Do(func() {
		acc := new(big.Int)
		for _, v := range []int64{paramLen, tweakLen, dimension, hashLen} {
			acc.Lsh(acc, 32).Or(acc, big.NewInt(v))
		}
		in := make([]uint32, 24)
		bp, d := big.NewInt(p), new(big.Int)
		for i := range in {
			acc.DivMod(acc, bp, d)
			in[i] = uint32(d.Uint64())
		}
		capVal = compress(24, capacity, in)
	})
	return capVal
}

// leafHash is the tweak hash of the chain ends: a replacement sponge over width 24.
func leafHash(param []uint32, epoch uint32, ends []node) node {
	in := append(append([]uint32{}, param...), treeTweak(0, epoch)...)
	for _, e := range ends {
		in = append(in, e[:]...)
	}
	s := make([]uint32, 24)
	copy(s, leafCapacity())
	const rate = 24 - capacity
	for len(in) > 0 {
		n := copy(s[capacity:], in[:min(rate, len(in))])
		for i := capacity + n; i < 24; i++ {
			s[i] = 0
		}
		in = in[n:]
		perm(s)
	}
	return toNode(s[capacity : capacity+hashLen])
}

// encodeMessage writes the 32 bytes (little endian) in base p.
func encodeMessage(msg []byte) []uint32 {
	le := make([]byte, len(msg))
	for i := range msg {
		le[len(msg)-1-i] = msg[i]
	}
	acc, bp, d := new(big.Int).SetBytes(le), big.NewInt(p), new(big.Int)
	out := make([]uint32, msgLenFE)
	for i := range out {
		acc.DivMod(acc, bp, d)
		out[i] = uint32(d.Uint64())
	}
	return out
}

// encode is the target-sum encoding over the aborting hypercube message hash; ok is
// false when the hash aborts or the chunks do not sum to the target.
func encode(param []uint32, msg []byte, rho []uint32, epoch uint32) (chunks [dimension]uint8, ok bool) {
	in := append(append(append(encodeMessage(msg), param...),
		digits(uint64(epoch)<<8|sepMsg, tweakLen)...), rho...)
	h := compress(24, hashLen, in)
	sum := 0
	for i := 0; i < (dimension+z-1)/z; i++ {
		a := uint64(h[i])
		if a >= q*(1<<(3*z)) { // Q * BASE^Z
			return chunks, false
		}
		d := a / q
		for j := 0; j < z && i*z+j < dimension; j++ {
			chunks[i*z+j] = uint8(d % base)
			sum += int(d % base)
			d /= base
		}
	}
	return chunks, sum == targetSum
}

// felts reads n canonical little-endian field elements; ok is false for one >= p.
func felts(b []byte, n int) ([]uint32, bool) {
	out := make([]uint32, n)
	for i := range out {
		out[i] = binary.LittleEndian.Uint32(b[4*i:])
		if out[i] >= p {
			return nil, false
		}
	}
	return out, true
}

func nodes(b []byte, n int) ([]node, bool) {
	f, ok := felts(b, n*hashLen)
	if !ok {
		return nil, false
	}
	out := make([]node, n)
	for i := range out {
		out[i] = toNode(f[i*hashLen:])
	}
	return out, true
}

// SignatureLeaf returns the leaf a well-formed 0x0017 signature names.
func SignatureLeaf(sig []byte) (uint32, bool) {
	if len(sig) != SignatureLen {
		return 0, false
	}
	return binary.LittleEndian.Uint32(sig), true
}

// SSZ layout of the signature: path offset, rho (7 elements), hashes offset, then the
// path (its own offset, 4, and 32 co-path nodes) and the 46 chain ends.
const (
	offRho    = 4
	offPath   = 36
	offHashes = 1064
	offCoPath = offPath + 4
)

// Verify reports whether sig (xOne wire) is a valid 0x0017 signature of msg under pk,
// at the leaf its first four bytes name. Any other length or a non-canonical encoding
// is refused.
func Verify(pk, msg, sig []byte) bool {
	leaf, ok := SignatureLeaf(sig)
	if !ok || len(pk) != PublicKeyLen || len(msg) != MessageLen {
		return false
	}
	ssz := sig[4:]
	le := binary.LittleEndian
	if le.Uint32(ssz[0:]) != offPath || le.Uint32(ssz[32:]) != offHashes || le.Uint32(ssz[36:]) != 4 {
		return false
	}
	keyF, ok1 := felts(pk, hashLen+paramLen)
	rho, ok2 := felts(ssz[offRho:], randLen)
	coPath, ok3 := nodes(ssz[offCoPath:offHashes], logLifetime)
	hashes, ok4 := nodes(ssz[offHashes:], dimension)
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return false
	}
	root, param := toNode(keyF[:hashLen]), keyF[hashLen:]

	x, ok := encode(param, msg, rho, leaf)
	if !ok {
		return false
	}
	ends := make([]node, dimension)
	for i, xi := range x {
		cur := hashes[i]
		for k := xi + 1; k < base; k++ {
			cur = chainStep(param, chainTweak(leaf, uint8(i), k), cur)
		}
		ends[i] = cur
	}
	cur, pos := leafHash(param, leaf, ends), leaf
	for l := 0; l < logLifetime; l++ {
		if pos%2 == 0 {
			cur = treeHash(param, treeTweak(uint8(l+1), pos>>1), cur, coPath[l])
		} else {
			cur = treeHash(param, treeTweak(uint8(l+1), pos>>1), coPath[l], cur)
		}
		pos >>= 1
	}
	return cur == root
}

// ConsensusMessage is the 32 bytes a v0.6 consensus signature signs:
// keccak256("XDPoS-PQ-consensus/v1" || chain_id_be8 || msg_type || hash).
func ConsensusMessage(chainID uint64, msgType uint8, hash [32]byte) [32]byte {
	h := sha3.NewLegacyKeccak256()
	h.Write(ConsensusDomain)
	h.Write(binary.BigEndian.AppendUint64(nil, chainID))
	h.Write([]byte{msgType})
	h.Write(hash[:])
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// ConsensusLeaf is the v0.6 leaf of (round, msgType) for a key active from
// activationRound: 1 + 3*(round - activationRound) + msgType (seal 0, vote 1,
// timeout 2; leaf 0 is the proof of possession). ok is false before activation,
// for another type, or past the last leaf.
func ConsensusLeaf(round, activationRound uint64, msgType uint8) (uint32, bool) {
	if msgType > 2 || round < activationRound {
		return 0, false
	}
	d := round - activationRound
	if d >= 1<<32 { // past the last leaf (and keeps 3*d from overflowing)
		return 0, false
	}
	leaf := 3*d + 1 + uint64(msgType)
	return uint32(leaf), leaf <= 1<<32-1
}

// VerifyConsensus reports whether sig signs the v0.6 message (chainID, msgType, hash)
// at exactly the leaf ConsensusLeaf assigns to round.
func VerifyConsensus(pk []byte, chainID, round, activationRound uint64, msgType uint8, hash [32]byte, sig []byte) bool {
	leaf, ok := ConsensusLeaf(round, activationRound, msgType)
	if !ok {
		return false
	}
	got, ok := SignatureLeaf(sig)
	if !ok || got != leaf {
		return false
	}
	m := ConsensusMessage(chainID, msgType, hash)
	return Verify(pk, m[:], sig)
}
