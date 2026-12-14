// Copyright (c) 2026 XDC Network
//
// Type 0x50 PQ transaction, devnet slice. LAB ONLY: the PQ plan has no custom
// XDC transaction type on the migration path. This type exists only so the
// client can follow the xOne PQ devnets (chain ids 5051 to 5059) that schedule
// pqTxBlock. It is refused on XDC mainnet (50) and Apothem (51) in every path.
//
// Byte format (xOneSH/xOneRS crates/xone-primitives/src/pq_tx.rs):
//
//	0x50 || rlp([chain_id, nonce, max_priority_fee, max_fee, gas, to, value,
//	             data, access_list, mode, pq_alg, pq_public_key, auth])
//
// preimage = 0x50 || rlp([chain_id ... pq_public_key])   (everything but auth)
// M_c      = "xone-hybrid-v1" || u16be(1) || u16be(pq_alg) || u8(13) || "xone/tx-typed" || preimage
// M'       = M_c || sender (20 bytes)
// auth     = r || s || v (65 B, low-S, v in {0,1}) over keccak256(M_c), then the
//            PQ signature over M' (pure mode, empty context), with no framing.

package types

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/crypto/pqsig"
	"github.com/XinFinOrg/XDPoSChain/rlp"
)

// PQTxType is the EIP-2718 type byte of a devnet PQ transaction. Lab only.
const PQTxType = 0x50

// PQ transaction modes. Every other mode is refused.
const (
	PQModeRegister uint8 = 0 // register a PQ key: classical -> hybrid
	PQModeHybrid   uint8 = 1 // a transaction of a hybrid account
)

// PQClassicalSigSize is the secp256k1 r || s || v part of auth.
const PQClassicalSigSize = 65

// pqHybridLabel and pqTxTag frame M_c.
const (
	pqHybridLabel = "xone-hybrid-v1"
	pqTxTag       = "xone/tx-typed"
)

var (
	// ErrPQTxRefusedChain is returned for a type 0x50 transaction on XDC
	// mainnet or Apothem. The type is lab-only and never valid there.
	ErrPQTxRefusedChain = errors.New("type 0x50 is lab-only and refused on XDC mainnet and Apothem")
	// ErrPQTxMalformed is a strict-decode failure of a type 0x50 transaction.
	ErrPQTxMalformed = errors.New("malformed type 0x50 transaction")
	// ErrPQTxSignature is a secp256k1 part that is high-S or does not recover.
	ErrPQTxSignature = errors.New("invalid type 0x50 secp256k1 signature")
)

// PQTxRefusedChain reports whether chainID is a chain on which type 0x50 must
// never be accepted: XDC mainnet (50) and Apothem (51).
func PQTxRefusedChain(chainID *big.Int) bool {
	if chainID == nil {
		return true
	}
	return chainID.Cmp(big.NewInt(50)) == 0 || chainID.Cmp(big.NewInt(51)) == 0
}

// PQTx is the inner data of a type 0x50 transaction.
type PQTx struct {
	ChainID     uint64
	Nonce       uint64
	GasTipCap   *big.Int // max_priority_fee
	GasFeeCap   *big.Int // max_fee
	Gas         uint64
	To          *common.Address `rlp:"nil"` // nil means contract creation
	Value       *big.Int
	Data        []byte
	AccessList  AccessList
	Mode        uint8
	PQAlg       uint16
	PQPublicKey []byte
	Auth        []byte
}

// pqUnsigned is the preimage list: every field but Auth.
type pqUnsigned struct {
	ChainID     uint64
	Nonce       uint64
	GasTipCap   *big.Int
	GasFeeCap   *big.Int
	Gas         uint64
	To          *common.Address `rlp:"nil"`
	Value       *big.Int
	Data        []byte
	AccessList  AccessList
	Mode        uint8
	PQAlg       uint16
	PQPublicKey []byte
}

func (tx *PQTx) copy() TxData {
	cpy := &PQTx{
		ChainID:     tx.ChainID,
		Nonce:       tx.Nonce,
		Gas:         tx.Gas,
		To:          copyAddressPtr(tx.To),
		Data:        common.CopyBytes(tx.Data),
		AccessList:  make(AccessList, len(tx.AccessList)),
		Mode:        tx.Mode,
		PQAlg:       tx.PQAlg,
		PQPublicKey: common.CopyBytes(tx.PQPublicKey),
		Auth:        common.CopyBytes(tx.Auth),
		GasTipCap:   new(big.Int),
		GasFeeCap:   new(big.Int),
		Value:       new(big.Int),
	}
	copy(cpy.AccessList, tx.AccessList)
	if tx.GasTipCap != nil {
		cpy.GasTipCap.Set(tx.GasTipCap)
	}
	if tx.GasFeeCap != nil {
		cpy.GasFeeCap.Set(tx.GasFeeCap)
	}
	if tx.Value != nil {
		cpy.Value.Set(tx.Value)
	}
	return cpy
}

func (tx *PQTx) txType() byte           { return PQTxType }
func (tx *PQTx) chainID() *big.Int      { return new(big.Int).SetUint64(tx.ChainID) }
func (tx *PQTx) accessList() AccessList { return tx.AccessList }
func (tx *PQTx) data() []byte           { return tx.Data }
func (tx *PQTx) gas() uint64            { return tx.Gas }
func (tx *PQTx) gasFeeCap() *big.Int    { return tx.GasFeeCap }
func (tx *PQTx) gasTipCap() *big.Int    { return tx.GasTipCap }
func (tx *PQTx) gasPrice() *big.Int     { return tx.GasFeeCap }
func (tx *PQTx) value() *big.Int        { return tx.Value }
func (tx *PQTx) nonce() uint64          { return tx.Nonce }
func (tx *PQTx) to() *common.Address    { return tx.To }

func (tx *PQTx) effectiveGasPrice(dst *big.Int, baseFee *big.Int) *big.Int {
	if baseFee == nil {
		return dst.Set(tx.GasFeeCap)
	}
	tip := dst.Sub(tx.GasFeeCap, baseFee)
	if tip.Cmp(tx.GasTipCap) > 0 {
		tip.Set(tx.GasTipCap)
	}
	return tip.Add(tip, baseFee)
}

// rawSignatureValues returns the secp256k1 part of auth. The PQ part has no
// v, r, s form.
func (tx *PQTx) rawSignatureValues() (v, r, s *big.Int) {
	if len(tx.Auth) < PQClassicalSigSize {
		return new(big.Int), new(big.Int), new(big.Int)
	}
	r = new(big.Int).SetBytes(tx.Auth[:32])
	s = new(big.Int).SetBytes(tx.Auth[32:64])
	v = new(big.Int).SetUint64(uint64(tx.Auth[64]))
	return v, r, s
}

// setSignatureValues replaces only the secp256k1 part of auth.
func (tx *PQTx) setSignatureValues(chainID, v, r, s *big.Int) {
	if len(tx.Auth) < PQClassicalSigSize {
		return
	}
	auth := common.CopyBytes(tx.Auth)
	copy(auth[:32], common.LeftPadBytes(r.Bytes(), 32))
	copy(auth[32:64], common.LeftPadBytes(s.Bytes(), 32))
	auth[64] = byte(v.Uint64())
	tx.Auth = auth
}

func (tx *PQTx) encode(b *bytes.Buffer) error {
	return rlp.Encode(b, tx)
}

// decode is the strict decode: exact RLP, a fee and value of at most 256
// bits, mode 0 or 1, an account signature scheme, the full key at its FIPS
// size in mode 0 and none in mode 1, and an auth of exactly one hybrid
// signature of pq_alg.
func (tx *PQTx) decode(input []byte) error {
	var dec PQTx
	if err := rlp.DecodeBytes(input, &dec); err != nil {
		return err
	}
	if err := dec.check(); err != nil {
		return err
	}
	*tx = dec
	return nil
}

func (tx *PQTx) check() error {
	for _, v := range []*big.Int{tx.GasTipCap, tx.GasFeeCap, tx.Value} {
		if v == nil || v.BitLen() > 256 {
			return fmt.Errorf("%w: fee or value above 256 bits", ErrPQTxMalformed)
		}
	}
	if tx.Mode != PQModeRegister && tx.Mode != PQModeHybrid {
		return fmt.Errorf("%w: mode %d is refused", ErrPQTxMalformed, tx.Mode)
	}
	if !pqsig.AccountScheme(tx.PQAlg) {
		return fmt.Errorf("%w: pq algorithm %#06x is not an account signature scheme", ErrPQTxMalformed, tx.PQAlg)
	}
	row, _ := pqsig.Lookup(tx.PQAlg)
	want := 0
	if tx.Mode == PQModeRegister {
		want = row.PublicKeySize
	}
	if len(tx.PQPublicKey) != want {
		return fmt.Errorf("%w: pq public key length %d, want %d", ErrPQTxMalformed, len(tx.PQPublicKey), want)
	}
	if len(tx.Auth) != PQClassicalSigSize+row.SignatureSize {
		return fmt.Errorf("%w: pq auth length %d, want %d", ErrPQTxMalformed, len(tx.Auth), PQClassicalSigSize+row.SignatureSize)
	}
	return nil
}

// Preimage is 0x50 || rlp([chain_id ... pq_public_key]): everything but auth.
func (tx *PQTx) Preimage() []byte {
	var b bytes.Buffer
	b.WriteByte(PQTxType)
	_ = rlp.Encode(&b, &pqUnsigned{
		ChainID: tx.ChainID, Nonce: tx.Nonce, GasTipCap: tx.GasTipCap, GasFeeCap: tx.GasFeeCap,
		Gas: tx.Gas, To: tx.To, Value: tx.Value, Data: tx.Data, AccessList: tx.AccessList,
		Mode: tx.Mode, PQAlg: tx.PQAlg, PQPublicKey: tx.PQPublicKey,
	})
	return b.Bytes()
}

// SigningHash is keccak256(Preimage()).
func (tx *PQTx) SigningHash() common.Hash {
	return crypto.Keccak256Hash(tx.Preimage())
}

// HybridPreimage is M_c, whose keccak256 the secp256k1 part signs.
func (tx *PQTx) HybridPreimage() []byte {
	pre := tx.Preimage()
	m := make([]byte, 0, len(pqHybridLabel)+5+len(pqTxTag)+len(pre))
	m = append(m, pqHybridLabel...)
	m = binary.BigEndian.AppendUint16(m, 0x0001)
	m = binary.BigEndian.AppendUint16(m, tx.PQAlg)
	m = append(m, byte(len(pqTxTag)))
	m = append(m, pqTxTag...)
	return append(m, pre...)
}

// PQMessage is M' = M_c || sender, the bytes the PQ part signs. Binding the
// sender stops a copy of a pending registration's PQ signature under another
// secp256k1 signature.
func (tx *PQTx) PQMessage(sender common.Address) []byte {
	return append(tx.HybridPreimage(), sender[:]...)
}

// ClassicalSender recovers the sender from the secp256k1 part of auth:
// low-S, v in {0, 1}, over keccak256(M_c). No state and no PQ key is needed.
func (tx *PQTx) ClassicalSender() (common.Address, error) {
	if len(tx.Auth) < PQClassicalSigSize {
		return common.Address{}, ErrPQTxSignature
	}
	sig := tx.Auth[:PQClassicalSigSize]
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:64])
	v := sig[64]
	if v > 1 || !crypto.ValidateSignatureValues(v, r, s, true) {
		return common.Address{}, ErrPQTxSignature
	}
	digest := crypto.Keccak256(tx.HybridPreimage())
	pub, err := crypto.Ecrecover(digest, sig)
	if err != nil || len(pub) != 65 || pub[0] != 4 {
		return common.Address{}, ErrPQTxSignature
	}
	var addr common.Address
	copy(addr[:], crypto.Keccak256(pub[1:])[12:])
	return addr, nil
}

// PQPart returns the PQ signature part of auth.
func (tx *PQTx) PQPart() []byte {
	if len(tx.Auth) < PQClassicalSigSize {
		return nil
	}
	return tx.Auth[PQClassicalSigSize:]
}

// PQInner returns the type 0x50 data of tx, or nil for any other type.
func (tx *Transaction) PQInner() *PQTx {
	if p, ok := tx.inner.(*PQTx); ok {
		return p
	}
	return nil
}

// ErrPQTxNoClassicalSigning: a type 0x50 transaction cannot be signed by a
// secp256k1-only signer; its auth carries a PQ part too.
var ErrPQTxNoClassicalSigning = errors.New("type 0x50 cannot be signed by a secp256k1-only signer")

// pqSender is the sender of a type 0x50 transaction: refused on chains 50 and
// 51, then the chain id must match the signer, then the secp256k1 part
// recovers the sender. The PQ part needs state (the registry) and is checked
// by block execution, which fails closed.
func (s pragueSigner) pqSender(tx *Transaction) (common.Address, error) {
	p := tx.PQInner()
	if p == nil {
		return common.Address{}, ErrTxTypeNotSupported
	}
	if PQTxRefusedChain(s.chainId) {
		return common.Address{}, ErrPQTxRefusedChain
	}
	if s.chainId == nil || !s.chainId.IsUint64() || p.ChainID != s.chainId.Uint64() {
		return common.Address{}, fmt.Errorf("%w: have %d want %d", ErrInvalidChainId, p.ChainID, s.chainId)
	}
	return p.ClassicalSender()
}
