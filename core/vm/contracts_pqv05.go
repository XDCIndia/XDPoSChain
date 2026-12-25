// Copyright (c) 2026 XDC Network

// The post-quantum verify precompiles of the WP v0.5/v0.6 networks (chain 5150
// and QNet 5051), as xOneGo pkg/precompile/pq and xOneRS
// crates/xone-evm/src/precompiles.rs (module pq_devnet) run them:
//
//   - 0x0113 ML-DSA-65 and 0x0115 SLH-DSA-SHA2-128s (pk ++ sig ++ msg) from
//     pqBlock, at 20,000 and 105,000 from pqMeasuredGasBlock;
//   - 0x0026 ML-DSA-87 (msg(32) ++ sig ++ pk, 30,000) and 0x0114 ML-DSA-44
//     (pk ++ msg(32) ++ sig, 13,000) from pqBlock and pqFixedVerifyBlock;
//   - 0x0101 generic PQ_VERIFY(schemeId, pk, msg, sig) from pqVerifyBlock.
//
// Lab chains 5052-5059 and 5061 set no v0.5 row and keep their set, where
// 0x0101 is the fixed ML-DSA-44 verifier.

package vm

import (
	"encoding/binary"
	"maps"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/crypto/pqsig"
	"github.com/XinFinOrg/XDPoSChain/crypto/pqsig/leansig"
	"github.com/XinFinOrg/XDPoSChain/params"
)

var (
	pqGenericVerifyAddr = common.BytesToAddress([]byte{0x01, 0x01})
	pqV05MLDSA44Addr    = common.BytesToAddress([]byte{0x01, 0x14})
	pqMLDSA65Addr       = common.BytesToAddress([]byte{0x01, 0x13})
	pqSLHDSA128sAddr    = common.BytesToAddress([]byte{0x01, 0x15})
)

// pqV05Active reports whether the v0.5 precompile set replaces the default.
func pqV05Active(rules params.Rules) bool {
	return rules.IsPQV05Chain && (rules.IsPQBlock || rules.IsPQVerify || rules.IsPQFixedVerify)
}

// pqV05Precompiles is the precompile set of a v0.5 chain: the set the chain
// runs without its PQ rows plus the verifiers those rows enable.
func pqV05Precompiles(rules params.Rules) PrecompiledContracts {
	base := rules
	base.IsPQBlock, base.IsPQFixedVerify, base.IsPQV05Chain = false, false, false
	base.IsPQVerify, base.IsPQVerifyExtended, base.IsPQMeasuredGas, base.IsPQExtendedMeasuredGas = false, false, false, false
	base.IsPQLeanSigV06 = false
	out := maps.Clone(activePrecompiledContracts(base))
	if rules.IsPQBlock {
		out[pqMLDSA65Addr] = &pqMLDSA65{measured: rules.IsPQMeasuredGas}
		out[pqSLHDSA128sAddr] = &pqSLHDSA128s{measured: rules.IsPQMeasuredGas}
	}
	if rules.IsPQFixedVerify {
		out[pqFixedMLDSA87Addr] = pqFixedMLDSA87()
		out[pqV05MLDSA44Addr] = pqFixedMLDSA44()
	}
	if rules.IsPQVerify {
		out[pqGenericVerifyAddr] = &pqGenericVerify{
			extended:    rules.IsPQVerifyExtended,
			measured:    rules.IsPQMeasuredGas,
			extMeasured: rules.IsPQExtendedMeasuredGas,
			leanSig:     rules.IsPQLeanSigV06,
		}
	}
	return out
}

func pqV05Addresses(rules params.Rules) []common.Address {
	set := pqV05Precompiles(rules)
	out := make([]common.Address, 0, len(set))
	for a := range set {
		out = append(out, a)
	}
	return out
}

const (
	pqWordGas          = 6
	pqRejectGas        = 5_000
	pqMaxInput         = 24 * 1024
	pqMaxInputExtended = 64 * 1024
)

// pqGasRow is the 0x0101 price of one scheme: fixed is the price that
// replaces base (ML-DSA-87, ML-DSA-44); measured the price from
// pqMeasuredGasBlock; extMeasured the price from pqExtendedMeasuredGasBlock.
// Extended rows verify only from pqVerifyExtendedBlock, leanSig rows only
// from pqLeanSigV06Block. Source: xOneGo
// pkg/precompile/pq/gas.go gasTable (xOneRS 372001b8 pq_scheme.rs).
type pqGasRow struct {
	id                    uint16
	base, fixed           uint64
	measured, extMeasured uint64
	extended, leanSig     bool
}

var pqGasTable = [...]pqGasRow{
	{id: 0x0002, base: 16_000, measured: 20_000},
	{id: 0x0003, base: 24_000, fixed: 30_000, measured: 30_000},
	{id: 0x0004, base: 60_000, measured: 105_000},
	{id: 0x0006, base: 25_000, measured: 5_000},
	{id: 0x0008, base: 12_000, fixed: 13_000, measured: 13_000},
	{id: 0x0009, base: 16_000, extended: true},
	{id: 0x000a, base: 64_000, extended: true},
	{id: 0x000b, base: 170_000, extMeasured: 300_000, extended: true},
	{id: 0x000c, base: 85_000, extMeasured: 154_000, extended: true},
	{id: 0x000d, base: 250_000, extMeasured: 439_000, extended: true},
	{id: 0x000e, base: 125_000, extMeasured: 213_000, extended: true},
	{id: 0x000f, base: 255_000, extMeasured: 440_000, extended: true},
	{id: 0x0010, base: 159_000, measured: 159_000, extended: true},
	{id: 0x0011, base: 170_000, extMeasured: 448_000, extended: true},
	{id: 0x0012, base: 227_000, measured: 227_000, extended: true},
	{id: 0x0013, base: 250_000, extMeasured: 645_000, extended: true},
	{id: 0x0014, base: 331_000, measured: 331_000, extended: true},
	{id: 0x0015, base: 649_000, measured: 649_000, extended: true},
	{id: 0x0016, base: 5_000, extended: true},
	// leanSig (xOneRS LEANSIG_BASE_GAS_PLACEHOLDER): 50,000 + 6 per message word.
	{id: 0x0017, base: 50_000, extended: true, leanSig: true},
}

// pqGenericBase is the base gas of id at 0x0101; false for an unknown id or
// an extended id before pqVerifyExtendedBlock, or a leanSig id before
// pqLeanSigV06Block.
func pqGenericBase(id uint16, extended, leanSig, measured, extMeasured bool) (uint64, bool) {
	for i := range pqGasTable {
		r := &pqGasTable[i]
		if r.id != id {
			continue
		}
		switch {
		case r.extended && !extended, r.leanSig && !leanSig:
			return 0, false
		case extMeasured && r.extMeasured != 0:
			return r.extMeasured, true
		case measured && r.measured != 0:
			return r.measured, true
		case r.fixed != 0:
			return r.fixed, true
		}
		return r.base, true
	}
	return 0, false
}

// pqMsgGas is base + 6 * ceil(n/32), saturating.
func pqMsgGas(base uint64, n int) uint64 {
	if n < 0 {
		n = 0
	}
	words := (uint64(n) + 31) / 32
	if words > (^uint64(0)-base)/pqWordGas {
		return ^uint64(0)
	}
	return base + pqWordGas*words
}

// pqGenericVerify is PQ_VERIFY at 0x0101.
type pqGenericVerify struct {
	extended, measured, extMeasured, leanSig bool
}

func (g *pqGenericVerify) Name() string { return "pq-verify" }

// RequiredGas is 5,000 for an oversize or malformed input or an unknown or
// disabled scheme, else the base of the scheme plus 6 per message word.
func (g *pqGenericVerify) RequiredGas(input []byte) uint64 {
	id, _, msg, _, ok := parsePQVerify(input, g.extended)
	if !ok {
		return pqRejectGas
	}
	base, ok := pqGenericBase(id, g.extended, g.leanSig, g.measured, g.extMeasured)
	if !ok {
		return pqRejectGas
	}
	return pqMsgGas(base, len(msg))
}

func (g *pqGenericVerify) Run(input []byte) ([]byte, error) {
	result := make([]byte, 32)
	id, pk, msg, sig, ok := parsePQVerify(input, g.extended)
	if !ok {
		return result, nil
	}
	if _, ok := pqGenericBase(id, g.extended, g.leanSig, false, false); !ok {
		return result, nil
	}
	var valid bool
	switch id {
	case pqsig.AlgLeanXMSS:
		valid = pqsig.VerifyLeanXMSS2L16(pk, msg, sig)
	case pqsig.AlgLeanXMSS160:
		valid = pqsig.VerifyLeanXMSS160(pk, msg, sig)
	case leansig.SchemeID:
		valid = leansig.Verify(pk, msg, sig)
	default:
		valid = pqsig.Verify(id, pk, msg, sig) == pqsig.StatusOK
	}
	if valid {
		result[31] = 1
	}
	return result, nil
}

// parsePQVerify is the canonical ABI decoder of 0x0101:
// abi.encode(uint256 schemeId, bytes pk, bytes msg, bytes sig), no selector.
// The input is 128 bytes to the cap; the upper 240 bits of schemeId are zero;
// each offset is at least 128 and a multiple of 32; each tail is zero padded
// to a word. Tails may overlap and trailing bytes are ignored.
func parsePQVerify(input []byte, extended bool) (id uint16, pk, msg, sig []byte, ok bool) {
	limit := pqMaxInput
	if extended {
		limit = pqMaxInputExtended
	}
	if len(input) > limit || len(input) < 128 {
		return 0, nil, nil, nil, false
	}
	for _, b := range input[:30] {
		if b != 0 {
			return 0, nil, nil, nil, false
		}
	}
	var okPK, okMsg, okSig bool
	pk, okPK = abiBytesAt(input, 32)
	msg, okMsg = abiBytesAt(input, 64)
	sig, okSig = abiBytesAt(input, 96)
	if !okPK || !okMsg || !okSig {
		return 0, nil, nil, nil, false
	}
	return binary.BigEndian.Uint16(input[30:32]), pk, msg, sig, true
}

// abiWordAt reads the word at off as a length or an offset (upper 24 bytes zero).
func abiWordAt(input []byte, off uint64) (uint64, bool) {
	if off > uint64(len(input)) || uint64(len(input))-off < 32 {
		return 0, false
	}
	w := input[off : off+32]
	for _, b := range w[:24] {
		if b != 0 {
			return 0, false
		}
	}
	return binary.BigEndian.Uint64(w[24:]), true
}

// abiBytesAt reads the dynamic bytes whose offset is the head word at head.
func abiBytesAt(input []byte, head uint64) ([]byte, bool) {
	off, ok := abiWordAt(input, head)
	if !ok || off < 128 || off%32 != 0 {
		return nil, false
	}
	n, ok := abiWordAt(input, off)
	if !ok {
		return nil, false
	}
	start, size := off+32, uint64(len(input))
	if n > size-start || (n+31)/32*32 > size-start {
		return nil, false
	}
	data, pad := input[start:start+n], input[start+n:start+(n+31)/32*32]
	for _, b := range pad {
		if b != 0 {
			return nil, false
		}
	}
	return data, true
}
