// Copyright (c) 2026 XDC Network

// EIP-8141 frame transaction execution (type 0x06) under Bogota on the xOne
// PQ lab devnets (chain ids 5051 to 5059) only, as xOneRS
// crates/xone-evm/src/frame_exec.rs and frame_proof.rs run hegota-devnet-0
// (EELS process_frame_transaction) and as XDCIndia/go-ethereum #2346: the
// frames run in order as top-level calls on one state journal, APPROVE
// consumes the nonce and collects the payment, and the gas settles from the
// frame receipts.
//
// Each frame has its own execution and state limits. The execution limit is
// the gas of the frame's call; the state limit is FrameContext.StateGas, which
// only SSTORE, APPROVE, CREATE and CREATE2 (the new account and the code
// deposit) and the default set-delegate code draw on (see
// core/vm/frame_xone.go). State gas never spills into execution gas.
//
// A proof frame on a contract verifier runs it in the pure context
// (vm.EVM.FrameContractProof).
//
// Fail-closed limits: a blob frame transaction, and a frame that runs
// SELFDESTRUCT or a value call into an empty account make the block invalid
// here rather than run.

package core

import (
	"errors"
	"fmt"
	"math"
	"math/big"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/tracing"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/crypto/leansphincs"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/holiman/uint256"
)

// Frame statuses.
const (
	frameFailure = 0
	frameSuccess = 1
	frameSkipped = 2
)

const (
	frameWarmAccess = 100
	frameColdAccess = 3_000
	// Protocol verifier gas (hegota-devnet-0).
	frameSecp256k1VerifierGas   = 3_000
	frameLeanSphincsVerifierGas = 21_200
)

var (
	// ErrFrameTxInvalid makes the block invalid.
	ErrFrameTxInvalid = errors.New("invalid frame transaction")
	// ErrFrameTxUnsupported is a frame this follower does not run; the
	// block is refused rather than executed differently.
	ErrFrameTxUnsupported = errors.New("frame transaction feature not supported by this follower")
)

// frameFeeRules is xdcFrameFeeRule of the lab genesis files
// (genesis-5054.json "burn", genesis-5055.json "coinbase"). An absent key
// means coinbase once bogotaTime is set.
var frameFeeRules = map[uint64]string{5054: "burn", 5055: "coinbase"}

// frameClaims is the set of claims the proof frames of tx prove, each
// message resolved against the signature hash (a zero msg stands for it).
func frameClaims(tx *types.FrameTx, sigHash common.Hash, dropSecp256k1 bool) map[vm.FrameClaim]struct{} {
	set := map[vm.FrameClaim]struct{}{}
	for i := range tx.Frames {
		f := &tx.Frames[i]
		if f.Mode != types.FrameModeProof || len(f.Data) < 64 {
			continue
		}
		if dropSecp256k1 && tx.Target(f) == types.FrameSecp256k1Verifier {
			continue // from pqFrameEcdsaFreezeBlock: the claim is not proven, so an approval resting on it fails
		}
		key, msg := common.BytesToHash(f.Data[:32]), common.BytesToHash(f.Data[32:64])
		if msg == (common.Hash{}) {
			msg = sigHash
		}
		set[vm.FrameClaim{Verifier: tx.Target(f), Key: key, Msg: msg}] = struct{}{}
	}
	return set
}

// frameSecp256k1Verify is secp256k1_verifier: key (signer address,
// left-padded) || msg || v || r || s, v in {0,1}, low s.
func frameSecp256k1Verify(input []byte) bool {
	if len(input) != 129 {
		return false
	}
	key, msg, v := input[:32], input[32:64], input[64]
	r, s := new(big.Int).SetBytes(input[65:97]), new(big.Int).SetBytes(input[97:129])
	if v > 1 || !crypto.ValidateSignatureValues(v, r, s, true) {
		return false
	}
	sig := make([]byte, 65)
	copy(sig, input[65:129])
	sig[64] = v
	pub, err := crypto.SigToPub(msg, sig)
	if err != nil {
		return false
	}
	for _, b := range key[:12] {
		if b != 0 {
			return false
		}
	}
	return common.BytesToAddress(key[12:]) == crypto.PubkeyToAddress(*pub)
}

// frameLeanSphincsVerify is leansphincs_verifier: key (keccak256(pk)) || msg
// || pk (36) || signature (5646); the scheme signs msg and four zero bytes.
func frameLeanSphincsVerify(input []byte) bool {
	if len(input) != 64+leansphincs.PublicKeyLen+leansphincs.SignatureLen {
		return false
	}
	key, msg := input[:32], input[32:64]
	pk, sig := input[64:64+leansphincs.PublicKeyLen], input[64+leansphincs.PublicKeyLen:]
	if common.BytesToHash(key) != crypto.Keccak256Hash(pk) {
		return false
	}
	m := append(append([]byte{}, msg...), 0, 0, 0, 0)
	return leansphincs.Verify(pk, m, sig)
}

// frameProofHolds runs a proof frame: whether its claim holds within its
// execution limit, after the warm entry access and the verifier's gas on a
// protocol verifier, or after the cold entry access on a contract verifier,
// which runs in the pure context (vm.EVM.FrameContractProof).
func frameProofHolds(evm *vm.EVM, tx *types.FrameTx, f *types.Frame, sigHash common.Hash) (bool, error) {
	target := tx.Target(f)
	var cost uint64
	var verify func([]byte) bool
	switch target {
	case types.FrameSecp256k1Verifier:
		cost, verify = frameSecp256k1VerifierGas, frameSecp256k1Verify
	case types.FrameLeanSphincsVerifier:
		cost, verify = frameLeanSphincsVerifierGas, frameLeanSphincsVerify
	}
	if len(f.Data) < 64 {
		return false, nil
	}
	msg := f.Data[32:64]
	if common.BytesToHash(msg) == (common.Hash{}) {
		msg = sigHash.Bytes()
	}
	input := append(append(append([]byte{}, f.Data[:32]...), msg...), f.Data[64:]...)
	if verify == nil {
		if evm == nil || f.Limits.Execution < frameColdAccess {
			return false, nil
		}
		return evm.FrameContractProof(target, input, f.Limits.Execution-frameColdAccess), nil
	}
	if f.Limits.Execution < frameWarmAccess || f.Limits.Execution-frameWarmAccess < cost {
		return false, nil
	}
	return verify(input), nil
}

type frameRunner struct {
	evm     *vm.EVM
	statedb *state.StateDB
	tx      *types.FrameTx
	txHash  common.Hash
	price   *uint256.Int
	block   uint64
}

func failedFrame(execution uint64) types.FrameReceipt {
	return types.FrameReceipt{Status: frameFailure, GasUsed: types.FrameGasUsed{Execution: execution}}
}

func (r *frameRunner) logs() []*types.Log {
	return r.statedb.GetLogs(r.txHash, r.block, common.Hash{})
}

// execFrame is EELS execute_frame: the frame's receipt and the refund it
// accrued. A VERIFY frame failing makes the transaction invalid (the caller).
func (r *frameRunner) execFrame(origin common.Address) (types.FrameReceipt, uint64, error) {
	evm, db, fc := r.evm, r.statedb, r.evm.Frame
	frame := &r.tx.Frames[fc.Current]
	target := r.tx.Target(frame)
	budget, stateBudget := frame.Limits.Execution, frame.Limits.State
	claimOnly := target == types.FrameSecp256k1Verifier || target == types.FrameLeanSphincsVerifier
	gas := budget
	fc.StateGas = stateBudget
	fc.Spilled = false
	snap, mark := db.Snapshot(), fc.Mark()
	logStart := len(r.logs())
	bail := func(rc types.FrameReceipt) (types.FrameReceipt, uint64, error) {
		db.RevertToSnapshot(snap)
		fc.Restore(mark)
		return rc, 0, nil
	}
	used := func() uint64 { return budget - gas }
	success := func() types.FrameReceipt {
		return types.FrameReceipt{Status: frameSuccess, GasUsed: types.FrameGasUsed{Execution: used(), State: stateBudget - fc.StateGas}}
	}

	// the target's access, before anything else
	if gas < frameWarmAccess {
		return bail(failedFrame(budget))
	}
	cold := !db.AddressInAccessList(target)
	if cold && gas < frameColdAccess {
		return bail(failedFrame(budget))
	}
	db.AddAddressToAccessList(target)
	access := uint64(frameWarmAccess)
	if cold {
		access = frameColdAccess
	}
	gas -= access
	codeHash := db.GetCodeHash(target)
	noCode := codeHash == types.EmptyCodeHash || codeHash == (common.Hash{})
	precompile := evm.IsFramePrecompile(target)

	if frame.Mode == types.FrameModeVerify && !precompile && !claimOnly && noCode {
		switch evm.FrameDefaultVerify() {
		case vm.FrameHalt:
			return bail(failedFrame(budget))
		case vm.FrameRefused:
			return bail(failedFrame(used()))
		}
		return success(), 0, nil
	}
	value := frame.Value
	if value == nil {
		value = new(uint256.Int)
	}
	if !value.IsZero() && db.GetBalance(origin).Cmp(value.ToBig()) < 0 {
		return bail(failedFrame(used()))
	}
	// a claim-only protocol verifier halts the frame in every mode
	if claimOnly {
		return bail(failedFrame(budget))
	}
	if frame.Mode == types.FrameModeSender && noCode && len(frame.Data) >= 4 &&
		string(frame.Data[:4]) == string(types.FrameSetDelegateSelector) && target == r.tx.Sender {
		switch evm.FrameSetDelegate(&gas, frame.Data) {
		case vm.FrameHalt:
			return bail(failedFrame(budget))
		case vm.FrameRefused:
			return bail(failedFrame(used()))
		}
		return success(), 0, nil
	}
	// a frame is a message call: it touches its target even with no value
	db.AddBalance(target, new(big.Int), tracing.BalanceChangeTouchAccount)

	// EIP-2780 at the frame's entry: a value into an empty account pays the
	// new account's state; a delegated target (0xef0100, or EIP-7851
	// 0xef0101) pays the delegate's access, warm or cold.
	if !value.IsZero() && db.Empty(target) {
		if fc.StateGas < params.AccountCreationSize*types.FrameCostPerStateByt {
			return bail(failedFrame(budget))
		}
		fc.StateGas -= params.AccountCreationSize * types.FrameCostPerStateByt
	}
	if delegate, ok := evm.ParseCallDelegation(db.GetCode(target)); ok {
		if gas < params.WarmAccountAccessAmsterdam {
			return bail(failedFrame(budget))
		}
		gas -= params.WarmAccountAccessAmsterdam
		if !db.AddressInAccessList(delegate) {
			extra := params.ColdAccountAccessAmsterdam - params.WarmAccountAccessAmsterdam
			if gas < extra {
				return bail(failedFrame(budget))
			}
			db.AddAddressToAccessList(delegate)
			gas -= extra
		}
	}
	evm.SetTxContext(vm.TxContext{Origin: origin, GasPrice: r.price.ToBig()})
	refundBefore := db.GetRefund()
	var (
		left uint64
		err  error
	)
	if frame.Mode == types.FrameModeVerify {
		_, left, err = evm.StaticCall(origin, target, frame.Data, gas)
	} else {
		_, left, err = evm.Call(origin, target, frame.Data, gas, value)
	}
	if fc.Unsupported != nil {
		return types.FrameReceipt{}, 0, fmt.Errorf("%w: frame %d: %v", ErrFrameTxUnsupported, fc.Current, fc.Unsupported)
	}
	// a state charge the frame's reservoir could not cover fails the frame
	// with its full execution limit (the reference's spill)
	if fc.Spilled {
		return bail(failedFrame(budget))
	}
	if err != nil {
		failedUsed := budget - left
		if err != vm.ErrExecutionReverted {
			failedUsed = budget
		}
		return bail(failedFrame(failedUsed))
	}
	logs := r.logs()[logStart:]
	rc := types.FrameReceipt{
		Status:  frameSuccess,
		GasUsed: types.FrameGasUsed{Execution: budget - left, State: stateBudget - fc.StateGas},
		Logs:    append([]*types.Log(nil), logs...),
	}
	var refund uint64
	if after := db.GetRefund(); after > refundBefore {
		refund = after - refundBefore
	}
	return rc, refund, nil
}

// ApplyFrameTransaction runs a type 0x06 transaction of a lab devnet block:
// EELS check_frame_transaction, process_frames, settle_frame_transaction_gas
// and disburse_frame_gas_fees. It adds the receipt gas to usedGas and returns
// the receipt, the transaction's gas before refunds with the state part
// (peakGas, for GasDimensions) and its state gas. An error makes the block
// invalid.
func ApplyFrameTransaction(evm *vm.EVM, statedb *state.StateDB, gp *GasPool, blockHash common.Hash, tx *types.Transaction, owner common.Address, usedGas *uint64) (*types.Receipt, uint64, uint64, error) {
	config := evm.ChainConfig()
	number := evm.Context.BlockNumber
	rules := config.Rules(number)
	ftx := tx.FrameInner()
	if ftx == nil || !evm.XOneSelfDelegate() {
		return nil, 0, 0, ErrTxTypeNotSupported
	}
	if ftx.ChainID != config.ChainID.Uint64() {
		return nil, 0, 0, fmt.Errorf("%w: chain id %d", ErrFrameTxInvalid, ftx.ChainID)
	}
	if len(ftx.BlobHashes) > 0 {
		return nil, 0, 0, fmt.Errorf("%w: blob frame transaction", ErrFrameTxUnsupported)
	}
	checked, err := ftx.Validate()
	if err != nil {
		return nil, 0, 0, fmt.Errorf("%w: %v", ErrFrameTxInvalid, err)
	}
	// check_block_gas_capacity: the frames' exact budgets in each dimension
	execRes := max(satAddU(checked.Intrinsic.Execution, checked.ExecutionGrant), checked.Intrinsic.CalldataFloor)
	if gp.Gas() < execRes || gp.Gas() < checked.StateReservation {
		return nil, 0, 0, fmt.Errorf("%w: frame gas limit reached", ErrGasLimitReached)
	}
	basefee := new(uint256.Int)
	if evm.Context.BaseFee != nil {
		basefee.SetFromBig(evm.Context.BaseFee)
	}
	fees, err := ftx.FeesFor(checked.MaxGas, basefee, new(uint256.Int))
	if err != nil {
		return nil, 0, 0, fmt.Errorf("%w: %v", ErrFrameTxInvalid, err)
	}
	sender, coinbase := ftx.Sender, evm.Context.Coinbase
	statedb.Prepare(rules, sender, coinbase, nil, vm.ActivePrecompiles(rules), nil)
	// check_nonce_set
	if have := statedb.GetNonce(sender); have != ftx.Nonce {
		return nil, 0, 0, fmt.Errorf("%w: nonce mismatch, expected %d, got %d", ErrFrameTxInvalid, have, ftx.Nonce)
	}
	fc := &vm.FrameContext{
		Tx:            ftx,
		SignatureHash: checked.SignatureHash,
		MaxCost:       fees.MaxCost,
		Receipts:      make([]types.FrameReceipt, 0, len(ftx.Frames)),
		Claims:        frameClaims(ftx, checked.SignatureHash, rules.IsPQFrameEcdsaFreeze),
	}
	evm.Frame = fc
	defer func() { evm.Frame = nil }()
	r := &frameRunner{evm: evm, statedb: statedb, tx: ftx, txHash: tx.Hash(), price: fees.Price, block: number.Uint64()}

	type batchMark struct {
		snap   int
		mark   vm.FrameMark
		first  int
		refund uint64
	}
	var (
		refund uint64
		batch  *batchMark
		skip   bool
	)
	for index := range ftx.Frames {
		frame := &ftx.Frames[index]
		hasBatch := frame.Flags&types.FrameAtomicBatch != 0
		fc.Current = index
		if skip {
			fc.Receipts = append(fc.Receipts, types.FrameReceipt{Status: frameSkipped})
			if !hasBatch {
				skip = false
			}
			continue
		}
		if frame.Mode == types.FrameModeSender && !fc.SenderApproved {
			return nil, 0, 0, fmt.Errorf("%w: SENDER frame before execution approval", ErrFrameTxInvalid)
		}
		if hasBatch && batch == nil {
			batch = &batchMark{snap: statedb.Snapshot(), mark: fc.Mark(), first: index, refund: refund}
		}
		statedb.ClearTransientStorage()
		if frame.Mode == types.FrameModeProof {
			holds, err := frameProofHolds(evm, ftx, frame, checked.SignatureHash)
			if err != nil {
				return nil, 0, 0, err
			}
			if !holds {
				return nil, 0, 0, fmt.Errorf("%w: proof frame claim does not hold", ErrFrameTxInvalid)
			}
			fc.Receipts = append(fc.Receipts, types.FrameReceipt{Status: frameSuccess, GasUsed: types.FrameGasUsed{Execution: frame.Limits.Execution}})
			continue
		}
		origin := types.FrameEntryPoint
		if frame.Mode == types.FrameModeSender {
			origin = sender
		}
		rc, rf, err := r.execFrame(origin)
		if err != nil {
			return nil, 0, 0, err
		}
		fail := rc.Status == frameFailure
		if frame.Mode == types.FrameModeVerify && fail {
			return nil, 0, 0, fmt.Errorf("%w: VERIFY frame %d failed", ErrFrameTxInvalid, index)
		}
		refund += rf
		fc.Receipts = append(fc.Receipts, rc)
		terminates := batch != nil && !hasBatch
		if fail {
			if batch != nil {
				statedb.RevertToSnapshot(batch.snap)
				fc.Restore(batch.mark)
				for i := batch.first; i < len(fc.Receipts); i++ {
					fc.Receipts[i].GasUsed.State = 0
					fc.Receipts[i].Logs = nil
				}
				refund = batch.refund
				skip = !terminates
				batch = nil
			}
		} else if terminates {
			batch = nil
		}
	}
	if fc.Payer == nil {
		return nil, 0, 0, fmt.Errorf("%w: no frame approved gas payment", ErrFrameTxInvalid)
	}
	payer := *fc.Payer

	// settle_frame_transaction_gas
	var unused, stateUsed uint64
	for i := range ftx.Frames {
		fr, rc := &ftx.Frames[i], &fc.Receipts[i]
		unused += fr.Limits.Execution - min(fr.Limits.Execution, rc.GasUsed.Execution)
		unused += fr.Limits.State - min(fr.Limits.State, rc.GasUsed.State)
		stateUsed += rc.GasUsed.State
	}
	floor := checked.Intrinsic.CalldataFloor
	before := checked.StandardGasLimit - min(checked.StandardGasLimit, unused)
	applied := min(refund, before/5)
	after := before - applied
	payerExec := max(after-min(after, stateUsed), floor)
	blockExec := max(before-min(before, stateUsed), floor)
	gasUsed := payerExec + stateUsed

	// disburse_frame_gas_fees
	usedU := uint256.NewInt(gasUsed)
	basePaid := new(uint256.Int).Mul(usedU, basefee)
	basePaid.Add(basePaid, fees.BlobFee)
	room := new(uint256.Int)
	if fees.MaxCost.Gt(basePaid) {
		room.Sub(fees.MaxCost, basePaid)
	}
	tip, overflow := new(uint256.Int).MulOverflow(ftx.MaxPriorityFee(), usedU)
	if overflow || tip.Gt(room) {
		tip.Set(room)
	}
	back := new(uint256.Int).Sub(room, tip)
	statedb.AddBalance(payer, back.ToBig(), tracing.BalanceIncreaseGasReturn)
	// Ethereum's rule (xdcFrameFeeRule "burn", or before TIPTRC21Fee) burns
	// the base fee and pays the tip to the coinbase; XDC's ("coinbase", the
	// default) pays the whole fee but the blob fee to the coinbase owner, as
	// every other transaction's fee, and nothing without an owner.
	// The rule is the genesis xdcFrameFeeRule; without the key, the rule of
	// the lab genesis files below, else coinbase.
	rule := config.XDCFrameFeeRule
	if rule == "" {
		rule = frameFeeRules[config.ChainID.Uint64()]
	}
	feeToOwner := config.TIPTRC21FeeBlock != nil && number.Cmp(config.TIPTRC21FeeBlock) > 0
	if rule != "burn" && feeToOwner {
		if owner != (common.Address{}) {
			credit := new(uint256.Int).Sub(basePaid, fees.BlobFee)
			credit.Add(credit, tip)
			statedb.AddBalance(owner, credit.ToBig(), tracing.BalanceIncreaseRewardTransactionFee)
		}
	} else {
		statedb.AddBalance(coinbase, tip.ToBig(), tracing.BalanceIncreaseRewardTransactionFee)
	}
	finaliseTxState(config, evm.StateDB, number)
	if err := gp.SubGas(gasUsed); err != nil {
		return nil, 0, 0, err
	}
	*usedGas += gasUsed
	var logs []*types.Log
	for _, rc := range fc.Receipts {
		logs = append(logs, rc.Logs...)
	}
	receipt := &types.Receipt{
		Type:              types.FrameTxType,
		Status:            types.ReceiptStatusSuccessful,
		CumulativeGasUsed: *usedGas,
		Logs:              logs,
		TxHash:            tx.Hash(),
		GasUsed:           gasUsed,
		EffectiveGasPrice: fees.Price.ToBig(),
		BlockHash:         blockHash,
		BlockNumber:       number,
		TransactionIndex:  uint(statedb.TxIndex()),
		FramePayer:        &payer,
		FrameReceipts:     fc.Receipts,
	}
	for _, l := range receipt.Logs {
		l.BlockHash = blockHash
	}
	receipt.Bloom = types.CreateBloom(types.Receipts{receipt})
	return receipt, blockExec + stateUsed, stateUsed, nil
}

func satAddU(a, b uint64) uint64 {
	if a > math.MaxUint64-b {
		return math.MaxUint64
	}
	return a + b
}
