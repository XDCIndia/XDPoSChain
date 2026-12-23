// Copyright (c) 2026 XDC Network

// EIP-8141 frame transactions (type 0x06) as the xOne PQ lab devnets (chain
// ids 5051 to 5059) run them under Bogota: the hegota-devnet-0 profile of
// ethereum/EIPs 2a8d5a46622e, as xOneRS crates/xone-evm/src/frame.rs encodes,
// hashes and checks it. Lab only: refused on every other chain (XDC mainnet,
// Apothem and Ethereum mainnet included), never accepted by the tx pool and
// never a default. Execution is in core/frame_tx_xone.go.

package types

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"math/big"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/rlp"
	"github.com/holiman/uint256"
)

// FrameTxType is the EIP-8141 frame transaction type.
const FrameTxType = 0x06

// Frame modes as encoded (hegota-devnet-0: 3 is PROOF).
const (
	FrameModeDefault uint8 = 0
	FrameModeVerify  uint8 = 1
	FrameModeSender  uint8 = 2
	FrameModeProof   uint8 = 3
)

// Frame flag bits.
const (
	FrameApprovePayment   uint8 = 1
	FrameApproveExecution uint8 = 2
	FrameAtomicBatch      uint8 = 4
	FrameApproveScope     uint8 = FrameApprovePayment | FrameApproveExecution
)

// Frame transaction constants (hegota-devnet-0).
const (
	FrameMaxFrames       = 64
	FrameBlobCountLimit  = 6
	FrameTxIntrinsic     = 12_000
	FrameTxPerFrame      = 475
	FrameTxValueCost     = 6_000
	FrameTokenStandard   = 4
	FrameFloorPerByte    = 4 * 16
	FrameTxMaxGasLimit   = 16_777_216
	FrameCostPerStateByt = 1_530
	// FrameNewAccountState is StateGasCosts.NEW_ACCOUNT.
	FrameNewAccountState = 120 * FrameCostPerStateByt
	// FrameSetDelegateWrite is SETSELFDELEGATE_WRITE_GAS (EIP-7851).
	FrameSetDelegateWrite = 9_000
	// FrameAuthBaseState is StateGasCosts.AUTH_BASE.
	FrameAuthBaseState = 23 * FrameCostPerStateByt
)

var (
	// FrameEntryPoint is the caller of every frame that is not a SENDER frame.
	FrameEntryPoint = common.HexToAddress("0x00000000000000000000000000000000000000aa")
	// FrameExpiryVerifier is EXPIRY_VERIFIER.
	FrameExpiryVerifier = common.HexToAddress("0x81413f0cf12e9b6a49b1d0439e081c577d57ffff")
	// FrameSecp256k1Verifier and FrameLeanSphincsVerifier are the protocol
	// verifiers of hegota-devnet-0 (0x81a2 is no verifier there).
	FrameSecp256k1Verifier   = common.HexToAddress("0x00000000000000000000000000000000000081a1")
	FrameLeanSphincsVerifier = common.HexToAddress("0x00000000000000000000000000000000000081a3")
	// FrameSetDelegateSelector is keccak256("setDelegate(address)")[:4].
	FrameSetDelegateSelector = []byte{0xca, 0x5e, 0xb5, 0xe1}
)

var (
	ErrFrameTxRefusedChain = errors.New("type 0x06 frame transactions are refused on this chain (xOne PQ devnets 5051-5059 only)")
	ErrFrameTxFormat       = errors.New("invalid frame format")
	ErrFrameTxNoSigning    = errors.New("type 0x06 frame transactions carry no transaction signature")
)

// FrameGasLimits is a frame's [execution, state] gas.
type FrameGasLimits struct {
	Execution uint64
	State     uint64
}

// Frame is one frame: [mode, flags, to, [execution, state], value, data].
// An empty To targets the sender.
type Frame struct {
	Mode   uint8
	Flags  uint8
	To     []byte
	Limits FrameGasLimits
	Value  *uint256.Int
	Data   []byte
}

// FrameFees is [max_fee, max_priority_fee], each an RLP integer as bytes.
type FrameFees struct {
	MaxFee         []byte
	MaxPriorityFee []byte
}

// FrameTx is the payload [chain_id, nonce_keys, nonce, sender, frames, fees,
// blob_hashes] of hegota-devnet-0.
type FrameTx struct {
	ChainID    uint64
	NonceKeys  []*uint256.Int
	Nonce      uint64
	Sender     common.Address
	Frames     []Frame
	Fees       FrameFees
	BlobHashes []common.Hash
}

// FrameTxLabChain reports whether frame transactions may exist on chainID.
// Besides the lab devnets that is the WP v0.6 post-quantum chain 5150.
func FrameTxLabChain(chainID *big.Int) bool {
	return params.IsXOneLabChainID(chainID) || params.IsXOnePQV06ChainID(chainID)
}

// Target is a frame's resolved target.
func (tx *FrameTx) Target(f *Frame) common.Address {
	if len(f.To) == 0 {
		return tx.Sender
	}
	return common.BytesToAddress(f.To)
}

func frameBig(b []byte) (*uint256.Int, bool) {
	if len(b) > 32 {
		return nil, false
	}
	return new(uint256.Int).SetBytes(b), true
}

// MaxFee is the total fee cap (saturated when wider than 256 bits).
func (tx *FrameTx) MaxFee() *uint256.Int {
	if v, ok := frameBig(tx.Fees.MaxFee); ok {
		return v
	}
	return new(uint256.Int).SetAllOne()
}

// MaxPriorityFee is the per-gas priority fee (saturated when too wide).
func (tx *FrameTx) MaxPriorityFee() *uint256.Int {
	if v, ok := frameBig(tx.Fees.MaxPriorityFee); ok {
		return v
	}
	return new(uint256.Int).SetAllOne()
}

func (tx *FrameTx) copy() TxData {
	cpy := &FrameTx{
		ChainID:    tx.ChainID,
		Nonce:      tx.Nonce,
		Sender:     tx.Sender,
		Fees:       FrameFees{MaxFee: common.CopyBytes(tx.Fees.MaxFee), MaxPriorityFee: common.CopyBytes(tx.Fees.MaxPriorityFee)},
		BlobHashes: append([]common.Hash(nil), tx.BlobHashes...),
	}
	for _, k := range tx.NonceKeys {
		cpy.NonceKeys = append(cpy.NonceKeys, new(uint256.Int).Set(k))
	}
	for _, f := range tx.Frames {
		c := Frame{Mode: f.Mode, Flags: f.Flags, To: common.CopyBytes(f.To), Limits: f.Limits, Data: common.CopyBytes(f.Data), Value: new(uint256.Int)}
		if f.Value != nil {
			c.Value.Set(f.Value)
		}
		cpy.Frames = append(cpy.Frames, c)
	}
	return cpy
}

func (tx *FrameTx) txType() byte           { return FrameTxType }
func (tx *FrameTx) chainID() *big.Int      { return new(big.Int).SetUint64(tx.ChainID) }
func (tx *FrameTx) accessList() AccessList { return nil }
func (tx *FrameTx) data() []byte           { return nil }
func (tx *FrameTx) gas() uint64            { return tx.MaxGas() }
func (tx *FrameTx) gasFeeCap() *big.Int    { return tx.MaxFee().ToBig() }
func (tx *FrameTx) gasTipCap() *big.Int    { return tx.MaxPriorityFee().ToBig() }
func (tx *FrameTx) gasPrice() *big.Int     { return tx.MaxFee().ToBig() }
func (tx *FrameTx) value() *big.Int        { return new(big.Int) }
func (tx *FrameTx) nonce() uint64          { return tx.Nonce }
func (tx *FrameTx) to() *common.Address    { return nil }

func (tx *FrameTx) effectiveGasPrice(dst *big.Int, baseFee *big.Int) *big.Int {
	if baseFee == nil {
		return dst.Set(tx.MaxPriorityFee().ToBig())
	}
	return dst.Add(baseFee, tx.MaxPriorityFee().ToBig())
}

func (tx *FrameTx) rawSignatureValues() (v, r, s *big.Int) {
	return new(big.Int), new(big.Int), new(big.Int)
}

func (tx *FrameTx) setSignatureValues(chainID, v, r, s *big.Int) {}

func (tx *FrameTx) sigHash(*big.Int) common.Hash { return tx.SignatureHash() }

func (tx *FrameTx) encode(b *bytes.Buffer) error { return rlp.Encode(b, tx) }

// decode is the strict hegota-devnet-0 decode: one RLP list and nothing
// after it, canonical fee integers, modes 0 to 3, the three flag bits and a
// target of 0 or 20 bytes.
func (tx *FrameTx) decode(input []byte) error {
	var t FrameTx
	if err := rlp.DecodeBytes(input, &t); err != nil {
		return fmt.Errorf("%w: rlp: %v", ErrFrameTxFormat, err)
	}
	if (len(t.Fees.MaxFee) > 0 && t.Fees.MaxFee[0] == 0) || (len(t.Fees.MaxPriorityFee) > 0 && t.Fees.MaxPriorityFee[0] == 0) {
		return fmt.Errorf("%w: non-canonical fee", ErrFrameTxFormat)
	}
	for i := range t.Frames {
		f := &t.Frames[i]
		if f.Mode > FrameModeProof {
			return fmt.Errorf("%w: frame mode", ErrFrameTxFormat)
		}
		if f.Flags&^(FrameApproveScope|FrameAtomicBatch) != 0 {
			return fmt.Errorf("%w: frame flags", ErrFrameTxFormat)
		}
		if len(f.To) != 0 && len(f.To) != common.AddressLength {
			return fmt.Errorf("%w: frame target", ErrFrameTxFormat)
		}
		if f.Value == nil {
			f.Value = new(uint256.Int)
		}
	}
	*tx = t
	return nil
}

// frameRaw is a frame with its data already encoded, so a proof frame's data
// can be the elided claim list of the signature hash.
type frameRaw struct {
	Mode   uint8
	Flags  uint8
	To     []byte
	Limits FrameGasLimits
	Value  *uint256.Int
	Data   rlp.RawValue
}

type frameTxRaw struct {
	ChainID    uint64
	NonceKeys  []*uint256.Int
	Nonce      uint64
	Sender     common.Address
	Frames     []frameRaw
	Fees       FrameFees
	BlobHashes []common.Hash
}

type frameElidedClaim struct {
	Claim []byte
	Len   uint64
}

func frameValue(f *Frame) *uint256.Int {
	if f.Value == nil {
		return new(uint256.Int)
	}
	return f.Value
}

// SigningPreimage is 0x06 || rlp(payload) with each proof elided to
// [claim, len(proof)].
func (tx *FrameTx) SigningPreimage() []byte {
	raw := frameTxRaw{ChainID: tx.ChainID, NonceKeys: tx.NonceKeys, Nonce: tx.Nonce, Sender: tx.Sender, Fees: tx.Fees, BlobHashes: tx.BlobHashes}
	if raw.NonceKeys == nil {
		raw.NonceKeys = []*uint256.Int{}
	}
	if raw.BlobHashes == nil {
		raw.BlobHashes = []common.Hash{}
	}
	for i := range tx.Frames {
		f := &tx.Frames[i]
		var data []byte
		if f.Mode == FrameModeProof {
			claim, proof := f.Data, []byte(nil)
			if len(f.Data) >= 64 {
				claim, proof = f.Data[:64], f.Data[64:]
			}
			data, _ = rlp.EncodeToBytes(frameElidedClaim{Claim: claim, Len: uint64(len(proof))})
		} else {
			data, _ = rlp.EncodeToBytes(f.Data)
		}
		raw.Frames = append(raw.Frames, frameRaw{Mode: f.Mode, Flags: f.Flags, To: f.To, Limits: f.Limits, Value: frameValue(f), Data: data})
	}
	enc, _ := rlp.EncodeToBytes(&raw)
	return append([]byte{FrameTxType}, enc...)
}

// SignatureHash is the canonical signature hash: each proof elided to its length.
func (tx *FrameTx) SignatureHash() common.Hash {
	return crypto.Keccak256Hash(tx.SigningPreimage())
}

// WitnessHash is keccak of the concatenated keccak digests of each proof
// frame's proof (data[64:]), in frame order.
func (tx *FrameTx) WitnessHash() common.Hash {
	var raw []byte
	for i := range tx.Frames {
		f := &tx.Frames[i]
		if f.Mode != FrameModeProof {
			continue
		}
		var proof []byte
		if len(f.Data) > 64 {
			proof = f.Data[64:]
		}
		raw = append(raw, crypto.Keccak256(proof)...)
	}
	return crypto.Keccak256Hash(raw)
}

// IdentifyingHash is keccak(0x06 || rlp([signature_hash, witness_hash])),
// the transaction hash.
func (tx *FrameTx) IdentifyingHash() common.Hash {
	enc, _ := rlp.EncodeToBytes([]common.Hash{tx.SignatureHash(), tx.WitnessHash()})
	return crypto.Keccak256Hash(append([]byte{FrameTxType}, enc...))
}

func frameTokens(d []byte) uint64 {
	var zeros uint64
	for _, b := range d {
		if b == 0 {
			zeros++
		}
	}
	return zeros + (uint64(len(d))-zeros)*4
}

func frameProofTokens(d []byte) uint64 {
	claim := min(len(d), 64)
	return frameTokens(d[:claim]) + uint64(len(d)-claim)*4
}

func satAdd(a, b uint64) uint64 {
	if a > math.MaxUint64-b {
		return math.MaxUint64
	}
	return a + b
}

// FrameIntrinsic is the intrinsic cost of a frame transaction.
type FrameIntrinsic struct {
	Execution     uint64
	CalldataFloor uint64
}

// Intrinsic is calculate_frame_transaction_intrinsic_cost of hegota-devnet-0.
func (tx *FrameTx) Intrinsic() FrameIntrinsic {
	var toks, content, valueGas uint64
	for i := range tx.Frames {
		f := &tx.Frames[i]
		if f.Mode == FrameModeProof {
			toks += frameProofTokens(f.Data)
		} else {
			toks += frameTokens(f.Data)
		}
		enc, _ := rlp.EncodeToBytes(&frameRaw{Mode: f.Mode, Flags: f.Flags, To: f.To, Limits: f.Limits, Value: frameValue(f), Data: mustRLPBytes(f.Data)})
		content += uint64(len(enc))
		if !frameValue(f).IsZero() && len(f.To) != 0 && common.BytesToAddress(f.To) != tx.Sender {
			valueGas += FrameTxValueCost
		}
	}
	return FrameIntrinsic{
		Execution:     FrameTxIntrinsic + uint64(len(tx.Frames))*FrameTxPerFrame + valueGas + toks*FrameTokenStandard,
		CalldataFloor: FrameTxIntrinsic + content*FrameFloorPerByte,
	}
}

func mustRLPBytes(b []byte) []byte {
	enc, _ := rlp.EncodeToBytes(b)
	return enc
}

// MaxGas is the most gas the transaction can use.
func (tx *FrameTx) MaxGas() uint64 {
	i := tx.Intrinsic()
	var total, state uint64
	for _, f := range tx.Frames {
		total = satAdd(satAdd(total, f.Limits.Execution), f.Limits.State)
		state = satAdd(state, f.Limits.State)
	}
	return max(satAdd(i.Execution, total), satAdd(i.CalldataFloor, state))
}

// BlobGas is the transaction's blob gas.
func (tx *FrameTx) BlobGas() uint64 { return uint64(len(tx.BlobHashes)) * (1 << 17) }

// FrameChecked is FrameTransactionValidation.
type FrameChecked struct {
	Intrinsic        FrameIntrinsic
	StandardGasLimit uint64
	MaxGas           uint64
	SignatureHash    common.Hash
	ExecutionGrant   uint64
	StateReservation uint64
}

func frameFormat(what string) error { return fmt.Errorf("%w: %s", ErrFrameTxFormat, what) }

// Validate is validate_frame_transaction of hegota-devnet-0.
func (tx *FrameTx) Validate() (*FrameChecked, error) {
	if len(tx.NonceKeys) != 0 {
		return nil, frameFormat("nonce keys must be empty")
	}
	if tx.Nonce == math.MaxUint64 {
		return nil, errors.New("nonce overflow")
	}
	if _, ok := frameBig(tx.Fees.MaxFee); !ok {
		return nil, errors.New("frame max fee wider than 256 bits")
	}
	if _, ok := frameBig(tx.Fees.MaxPriorityFee); !ok {
		return nil, errors.New("frame priority fee wider than 256 bits")
	}
	if len(tx.BlobHashes) > FrameBlobCountLimit {
		return nil, errors.New("too many blobs")
	}
	for _, h := range tx.BlobHashes {
		if h[0] != 1 {
			return nil, errors.New("blob version not supported")
		}
	}
	n := len(tx.Frames)
	if n == 0 || n > FrameMaxFrames {
		return nil, frameFormat("frame count")
	}
	var (
		expiry            bool
		total             = new(big.Int)
		exec, state       uint64
		maxU64            = new(big.Int).SetUint64(math.MaxUint64)
		zeroKey, zeroWord = true, true
	)
	_ = zeroWord
	for i := range tx.Frames {
		f := &tx.Frames[i]
		exec = satAdd(exec, f.Limits.Execution)
		state = satAdd(state, f.Limits.State)
		total.Add(total, new(big.Int).SetUint64(f.Limits.Execution))
		total.Add(total, new(big.Int).SetUint64(f.Limits.State))
		if total.Cmp(maxU64) > 0 {
			return nil, frameFormat("total frame gas overflows")
		}
		if f.Mode == FrameModeProof {
			if i > 0 && tx.Frames[i-1].Mode != FrameModeProof {
				return nil, frameFormat("proof frame does not lead")
			}
			if f.Flags != 0 {
				return nil, frameFormat("proof frame flags")
			}
			if f.Limits.State != 0 {
				return nil, frameFormat("proof frame state gas")
			}
			if !frameValue(f).IsZero() {
				return nil, frameFormat("proof frame value")
			}
			if len(f.Data) < 64 {
				return nil, frameFormat("proof frame key")
			}
			zeroKey = true
			for _, b := range f.Data[:32] {
				if b != 0 {
					zeroKey = false
					break
				}
			}
			if zeroKey {
				return nil, frameFormat("proof frame key")
			}
		}
		if f.Mode != FrameModeSender && !frameValue(f).IsZero() {
			return nil, frameFormat("value outside a sender frame")
		}
		if f.Flags&FrameApproveExecution != 0 && len(f.To) != 0 && common.BytesToAddress(f.To) != tx.Sender {
			return nil, frameFormat("approve execution off the sender")
		}
		if f.Flags&FrameAtomicBatch != 0 {
			if f.Mode == FrameModeVerify || i+1 >= n || tx.Frames[i+1].Mode == FrameModeVerify {
				return nil, frameFormat("atomic batch")
			}
		}
		inBatch := f.Flags&FrameAtomicBatch != 0 || (i > 0 && tx.Frames[i-1].Flags&FrameAtomicBatch != 0)
		if inBatch && f.Flags&FrameApproveScope != 0 {
			return nil, frameFormat("approval scope in a batch")
		}
		if f.Mode == FrameModeVerify && len(f.To) != 0 && common.BytesToAddress(f.To) == FrameExpiryVerifier {
			if expiry || f.Flags != 0 || !frameValue(f).IsZero() || f.Limits.State != 0 || len(f.Data) != 8 {
				return nil, frameFormat("expiry verifier frame")
			}
			expiry = true
		}
	}
	in := tx.Intrinsic()
	c := &FrameChecked{
		Intrinsic:        in,
		StandardGasLimit: satAdd(in.Execution, total.Uint64()),
		MaxGas:           tx.MaxGas(),
		SignatureHash:    tx.SignatureHash(),
		ExecutionGrant:   exec,
		StateReservation: state,
	}
	if max(satAdd(in.Execution, exec), in.CalldataFloor) > FrameTxMaxGasLimit {
		return nil, errors.New("frame gas greater than the cap")
	}
	return c, nil
}

// FrameFeesDue is what the payer is charged up front and GASPRICE.
type FrameFeesDue struct {
	MaxCost *uint256.Int
	Price   *uint256.Int
	BlobFee *uint256.Int
}

// FeesFor is calculate_frame_transaction_fees for maxGas at the block's base
// fee and blob base fee.
func (tx *FrameTx) FeesFor(maxGas uint64, basefee, blobPrice *uint256.Int) (*FrameFeesDue, error) {
	blobFee := new(uint256.Int).Mul(uint256.NewInt(tx.BlobGas()), blobPrice)
	mg := uint256.NewInt(max(maxGas, 1))
	required := new(uint256.Int).Mul(mg, basefee)
	required.Add(required, blobFee)
	maxFee := tx.MaxFee()
	if maxFee.Lt(required) {
		return nil, errors.New("frame max fee too low: gas price is less than basefee")
	}
	tip, overflow := new(uint256.Int).MulOverflow(tx.MaxPriorityFee(), mg)
	if overflow {
		tip.SetAllOne()
	}
	room := new(uint256.Int).Sub(maxFee, required)
	if tip.Gt(room) {
		tip.Set(room)
	}
	price := new(uint256.Int).Div(tip, mg)
	price.Add(price, basefee)
	return &FrameFeesDue{MaxCost: new(uint256.Int).Add(required, tip), Price: price, BlobFee: blobFee}, nil
}

// FrameInner returns the frame payload of a type 0x06 transaction, or nil.
func (tx *Transaction) FrameInner() *FrameTx {
	f, _ := tx.inner.(*FrameTx)
	return f
}

// frameSender is the sender of a frame transaction on a lab devnet: the
// payload names it; block execution proves it.
func frameSender(chainID *big.Int, tx *Transaction) (common.Address, error) {
	f := tx.FrameInner()
	if f == nil {
		return common.Address{}, ErrTxTypeNotSupported
	}
	if !FrameTxLabChain(chainID) {
		return common.Address{}, ErrFrameTxRefusedChain
	}
	if f.ChainID != chainID.Uint64() {
		return common.Address{}, fmt.Errorf("%w: have %d want %d", ErrInvalidChainId, f.ChainID, chainID)
	}
	return f.Sender, nil
}

// FrameGasUsed is a frame's gas per dimension.
type FrameGasUsed struct {
	Execution uint64
	State     uint64
}

// FrameReceipt is one frame's outcome: status 0 failed, 1 succeeded, 2 skipped.
type FrameReceipt struct {
	Status  uint64
	GasUsed FrameGasUsed
	Logs    []*Log
}

// frameReceiptRLP is a frame transaction receipt's consensus encoding,
// rlp([cumulativeGasUsed, payer, frameReceipts]) behind type 0x06.
type frameReceiptRLP struct {
	CumulativeGasUsed uint64
	Payer             common.Address
	Frames            []FrameReceipt
}
