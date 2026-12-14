// Copyright (c) 2026 XDC Network
//
// One table of post-quantum signature ids. Callers look up a row by id and
// never infer the scheme from a length. ML-DSA and SLH-DSA verification uses
// circl (BSD-3-Clause). Falcon verification uses falcon-go (MIT), NIST round-3
// pure mode: the wire header 0x2n is the padded form and is presented to the
// library as 0x3n over the same remaining bytes.

package pqsig

import "math"

// Status is the result of Verify.
type Status int

const (
	// StatusOK is a well-formed signature that verifies.
	StatusOK Status = iota
	// StatusMalformed is an unknown id or a key or signature of the wrong length,
	// or a Falcon header byte that is not the padded header of that id.
	StatusMalformed
	// StatusInvalid is a correctly sized input that does not verify.
	StatusInvalid
)

// Sizes of the two schemes the 5051 path signs directly. The table rows use
// these same constants.
const (
	MLDSA65PublicKeySize        = 1952
	MLDSA65SignatureSize        = 3309
	MLDSA65SeedSize             = 32
	SLHDSASHA2128sPublicKeySize = 32
	SLHDSASHA2128sSignatureSize = 7856
)

// Identifiers. 0x0001 is secp256k1 and is not a row. 0x0005 is ML-KEM-768 and
// is never a signature id. 0x0006 is stateful and is never an account scheme.
// 0x0007 is not this table: the 144-bit profile used by chain 5052 is a
// different parameter set.
const (
	AlgSecp256k1       uint16 = 0x0001
	AlgMLDSA65         uint16 = 0x0002
	AlgMLDSA87         uint16 = 0x0003
	AlgSLHDSA128s      uint16 = 0x0004
	AlgMLKEM768        uint16 = 0x0005
	AlgLeanXMSS        uint16 = 0x0006
	AlgMLDSA44         uint16 = 0x0008
	AlgFalcon512       uint16 = 0x0009
	AlgFalcon1024      uint16 = 0x000a
	AlgSLHDSA128f      uint16 = 0x000b
	AlgSLHDSA192s      uint16 = 0x000c
	AlgSLHDSA192f      uint16 = 0x000d
	AlgSLHDSA256s      uint16 = 0x000e
	AlgSLHDSA256f      uint16 = 0x000f
	AlgSLHDSAShake128s uint16 = 0x0010
	AlgSLHDSAShake128f uint16 = 0x0011
	AlgSLHDSAShake192s uint16 = 0x0012
	AlgSLHDSAShake192f uint16 = 0x0013
	AlgSLHDSAShake256s uint16 = 0x0014
	AlgSLHDSAShake256f uint16 = 0x0015
)

// Family is the verifier family of a row.
type Family int

const (
	FamilyNone Family = iota
	FamilyMLDSA
	FamilySLHDSA
	FamilyFalcon
	FamilyStateful
)

// Row is one signature scheme.
type Row struct {
	ID             uint16
	Name           string
	PublicKeySize  int
	SignatureSize  int
	VerifyBaseGas  uint64
	FixedVerifyGas uint64 // 0 when the scheme has no fixed-layout gas
	NISTCategory   int    // 0 when the scheme has none
	Stateful       bool
	Account        bool
	Family         Family
	FalconLogN     int // 9 or 10 for Falcon, otherwise 0
	SLHSecretSize  int // 4n for SLH-DSA, otherwise 0
}

// schemes is the only copy of the sizes, gas and flags.
var schemes = []Row{
	{ID: AlgMLDSA65, Name: "ML-DSA-65", PublicKeySize: MLDSA65PublicKeySize, SignatureSize: MLDSA65SignatureSize, VerifyBaseGas: 16000, NISTCategory: 3, Account: true, Family: FamilyMLDSA},
	{ID: AlgMLDSA87, Name: "ML-DSA-87", PublicKeySize: 2592, SignatureSize: 4627, VerifyBaseGas: 24000, FixedVerifyGas: 30000, NISTCategory: 5, Account: true, Family: FamilyMLDSA},
	{ID: AlgSLHDSA128s, Name: "SLH-DSA-SHA2-128s", PublicKeySize: SLHDSASHA2128sPublicKeySize, SignatureSize: SLHDSASHA2128sSignatureSize, VerifyBaseGas: 60000, NISTCategory: 1, Account: true, Family: FamilySLHDSA, SLHSecretSize: 64},
	{ID: AlgLeanXMSS, Name: "leanXMSS-Keccak256-2L16", PublicKeySize: 32, SignatureSize: 2404, Stateful: true, Family: FamilyStateful},
	{ID: AlgMLDSA44, Name: "ML-DSA-44", PublicKeySize: 1312, SignatureSize: 2420, VerifyBaseGas: 12000, FixedVerifyGas: 13000, NISTCategory: 2, Account: true, Family: FamilyMLDSA},
	{ID: AlgFalcon512, Name: "Falcon-512", PublicKeySize: 897, SignatureSize: 666, VerifyBaseGas: 16000, NISTCategory: 1, Account: true, Family: FamilyFalcon, FalconLogN: 9},
	{ID: AlgFalcon1024, Name: "Falcon-1024", PublicKeySize: 1793, SignatureSize: 1280, VerifyBaseGas: 64000, NISTCategory: 5, Account: true, Family: FamilyFalcon, FalconLogN: 10},
	{ID: AlgSLHDSA128f, Name: "SLH-DSA-SHA2-128f", PublicKeySize: 32, SignatureSize: 17088, VerifyBaseGas: 170000, NISTCategory: 1, Account: true, Family: FamilySLHDSA, SLHSecretSize: 64},
	{ID: AlgSLHDSA192s, Name: "SLH-DSA-SHA2-192s", PublicKeySize: 48, SignatureSize: 16224, VerifyBaseGas: 85000, NISTCategory: 3, Account: true, Family: FamilySLHDSA, SLHSecretSize: 96},
	{ID: AlgSLHDSA192f, Name: "SLH-DSA-SHA2-192f", PublicKeySize: 48, SignatureSize: 35664, VerifyBaseGas: 250000, NISTCategory: 3, Account: true, Family: FamilySLHDSA, SLHSecretSize: 96},
	{ID: AlgSLHDSA256s, Name: "SLH-DSA-SHA2-256s", PublicKeySize: 64, SignatureSize: 29792, VerifyBaseGas: 125000, NISTCategory: 5, Account: true, Family: FamilySLHDSA, SLHSecretSize: 128},
	{ID: AlgSLHDSA256f, Name: "SLH-DSA-SHA2-256f", PublicKeySize: 64, SignatureSize: 49856, VerifyBaseGas: 255000, NISTCategory: 5, Account: true, Family: FamilySLHDSA, SLHSecretSize: 128},
	{ID: AlgSLHDSAShake128s, Name: "SLH-DSA-SHAKE-128s", PublicKeySize: 32, SignatureSize: 7856, VerifyBaseGas: 159000, NISTCategory: 1, Account: true, Family: FamilySLHDSA, SLHSecretSize: 64},
	{ID: AlgSLHDSAShake128f, Name: "SLH-DSA-SHAKE-128f", PublicKeySize: 32, SignatureSize: 17088, VerifyBaseGas: 170000, NISTCategory: 1, Account: true, Family: FamilySLHDSA, SLHSecretSize: 64},
	{ID: AlgSLHDSAShake192s, Name: "SLH-DSA-SHAKE-192s", PublicKeySize: 48, SignatureSize: 16224, VerifyBaseGas: 227000, NISTCategory: 3, Account: true, Family: FamilySLHDSA, SLHSecretSize: 96},
	{ID: AlgSLHDSAShake192f, Name: "SLH-DSA-SHAKE-192f", PublicKeySize: 48, SignatureSize: 35664, VerifyBaseGas: 250000, NISTCategory: 3, Account: true, Family: FamilySLHDSA, SLHSecretSize: 96},
	{ID: AlgSLHDSAShake256s, Name: "SLH-DSA-SHAKE-256s", PublicKeySize: 64, SignatureSize: 29792, VerifyBaseGas: 331000, NISTCategory: 5, Account: true, Family: FamilySLHDSA, SLHSecretSize: 128},
	{ID: AlgSLHDSAShake256f, Name: "SLH-DSA-SHAKE-256f", PublicKeySize: 64, SignatureSize: 49856, VerifyBaseGas: 649000, NISTCategory: 5, Account: true, Family: FamilySLHDSA, SLHSecretSize: 128},
}

// byID indexes schemes. Built once.
var byID = func() map[uint16]Row {
	m := make(map[uint16]Row, len(schemes))
	for _, row := range schemes {
		m[row.ID] = row
	}
	return m
}()

// Schemes returns a copy of every row, in id order as listed in the table.
func Schemes() []Row {
	out := make([]Row, len(schemes))
	copy(out, schemes)
	return out
}

// Lookup returns the row for id.
func Lookup(id uint16) (Row, bool) {
	row, ok := byID[id]
	return row, ok
}

// AccountScheme reports whether id may be used as an account key.
func AccountScheme(id uint16) bool {
	row, ok := byID[id]
	return ok && row.Account && !row.Stateful
}

// KeyWords is the number of 32-byte registry words a public key occupies.
func (r Row) KeyWords() int {
	if r.PublicKeySize <= 0 {
		return 0
	}
	return (r.PublicKeySize + 31) / 32
}

// VerifyGas is base gas plus 6 gas for each 32-byte word of msg, rounded up.
// fixed selects FixedVerifyGas for the schemes that have it (ML-DSA-44 and
// ML-DSA-87) and does not add the per-word term.
func VerifyGas(id uint16, msgLen int, fixed bool) (uint64, bool) {
	row, ok := Lookup(id)
	if !ok || row.VerifyBaseGas == 0 {
		return 0, false
	}
	if fixed {
		if row.FixedVerifyGas == 0 {
			return 0, false
		}
		return row.FixedVerifyGas, true
	}
	if msgLen < 0 {
		msgLen = 0
	}
	words := uint64((msgLen + 31) / 32)
	if words > (math.MaxUint64-row.VerifyBaseGas)/6 {
		return math.MaxUint64, true
	}
	return row.VerifyBaseGas + 6*words, true
}

// Verify checks pk and sig against id and then verifies sig over msg.
// ML-DSA and SLH-DSA use pure mode and an empty context. Falcon uses the
// round-3 padded header.
func Verify(id uint16, pk, msg, sig []byte) Status {
	row, ok := Lookup(id)
	if !ok {
		return StatusMalformed
	}
	if len(pk) != row.PublicKeySize || len(sig) != row.SignatureSize {
		return StatusMalformed
	}
	switch row.Family {
	case FamilyMLDSA:
		if verifyMLDSA(id, pk, sig, msg) {
			return StatusOK
		}
		return StatusInvalid
	case FamilySLHDSA:
		if verifySLHDSA(id, pk, sig, msg) {
			return StatusOK
		}
		return StatusInvalid
	case FamilyFalcon:
		return verifyFalcon(row.FalconLogN, pk, sig, msg)
	default:
		// The stateful row is sizes only. It never verifies as an account signature.
		return StatusInvalid
	}
}
