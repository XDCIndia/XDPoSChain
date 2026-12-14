// Copyright (c) 2026 XDC Network

// EIP-8141 frame opcodes and approval under Bogota on the xOne PQ lab devnets
// (chain ids 5051 to 5059) only, as xOneRS crates/xone-evm/src/frame_ops.rs
// and frame_exec.rs run them (hegota-devnet-0) and as XDCIndia/go-ethereum
// #2346: APPROVE (0xAA), TXPARAM (0xB0), FRAMEDATALOAD (0xB1), FRAMEDATACOPY
// (0xB2), FRAMEPARAM (0xB3) and HASCLAIM (0xB4). Outside a frame transaction
// each one halts. The frame loop itself is core/frame_tx_xone.go.
//
// XDPoSChain meters one gas counter and adds state gas to it (EIP-8037 as
// gasSStoreAmsterdam does). A frame has a separate state-gas limit instead:
// while a frame runs, FrameContext.StateGas is its state reservoir, the state
// part of a charge comes from it alone (no spill into execution gas), and a
// call that reverts or halts restores it with the journal (FrameMark). Normal
// transactions never set EVM.Frame and are metered exactly as before.

package vm

import (
	"errors"
	gomath "math"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/math"
	"github.com/XinFinOrg/XDPoSChain/core/tracing"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/holiman/uint256"
)

// Frame opcodes (xOne PQ lab devnets under Bogota).
const (
	APPROVE       OpCode = 0xaa
	TXPARAM       OpCode = 0xb0
	FRAMEDATALOAD OpCode = 0xb1
	FRAMEDATACOPY OpCode = 0xb2
	FRAMEPARAM    OpCode = 0xb3
	HASCLAIM      OpCode = 0xb4
)

// ErrFrameUnsupported marks an operation inside a frame this client does not
// meter as xOneRS does (state gas of a CREATE, a SELFDESTRUCT or a value call
// into an empty account). The frame loop refuses the block rather than run it
// differently.
var ErrFrameUnsupported = errors.New("frame transaction operation not supported by this follower")

// FrameClaim is a proven claim: verifier attests that key authorizes msg.
type FrameClaim struct {
	Verifier common.Address
	Key      common.Hash
	Msg      common.Hash
}

// FrameContext is what the frame opcodes see while a frame transaction runs
// (EELS FrameContext). Payer, SenderApproved and StateGas roll back with the
// call that changed them.
type FrameContext struct {
	Tx             *types.FrameTx
	SignatureHash  common.Hash
	MaxCost        *uint256.Int
	Current        int
	Receipts       []types.FrameReceipt
	Payer          *common.Address
	SenderApproved bool
	Claims         map[FrameClaim]struct{}

	// StateGas is the running frame's state-gas reservoir.
	StateGas uint64
	// Unsupported is set when the frame ran an operation of ErrFrameUnsupported.
	Unsupported error
}

// FrameMark is what a rollback restores of a FrameContext.
type FrameMark struct {
	payer    *common.Address
	approved bool
	stateGas uint64
}

// Mark returns the rollback point of f.
func (f *FrameContext) Mark() FrameMark {
	if f == nil {
		return FrameMark{}
	}
	return FrameMark{payer: f.Payer, approved: f.SenderApproved, stateGas: f.StateGas}
}

// Restore rolls f back to m.
func (f *FrameContext) Restore(m FrameMark) {
	if f == nil {
		return
	}
	f.Payer, f.SenderApproved, f.StateGas = m.payer, m.approved, m.stateGas
}

func (f *FrameContext) frame() *types.Frame { return &f.Tx.Frames[f.Current] }

// unsupported records why the frame cannot be followed.
func (f *FrameContext) unsupported(what string) error {
	if f.Unsupported == nil {
		f.Unsupported = errors.New(ErrFrameUnsupported.Error() + ": " + what)
	}
	return f.Unsupported
}

// HasClaim is HASCLAIM on whole stack words.
func (f *FrameContext) HasClaim(verifier, key, msg *uint256.Int) bool {
	w := verifier.Bytes32()
	for _, b := range w[:12] {
		if b != 0 {
			return false
		}
	}
	_, ok := f.Claims[FrameClaim{Verifier: common.BytesToAddress(w[12:]), Key: common.Hash(key.Bytes32()), Msg: common.Hash(msg.Bytes32())}]
	return ok
}

// FrameApproval is the outcome of an approval attempt.
type FrameApproval int

const (
	FrameGranted FrameApproval = iota
	FrameRefused               // the requesting call reverts
	FrameHalt                  // the requesting call halts (state gas or nonce overflow)
)

// recordFrameState takes state gas from the reservoir only (no spill).
func (f *FrameContext) recordFrameState(s uint64) bool {
	if f.StateGas < s {
		return false
	}
	f.StateGas -= s
	return true
}

// chargeExec takes execution gas from gas.
func chargeExec(gas *uint64, c uint64) bool {
	if *gas < c {
		return false
	}
	*gas -= c
	return true
}

// FrameAttemptApproval is EELS attempt_approval: approve scope for the
// executing frame's target. State gas comes from the frame's reservoir.
func (evm *EVM) FrameAttemptApproval(scope uint8) FrameApproval {
	f := evm.Frame
	if f == nil {
		return FrameRefused
	}
	frame := f.frame()
	target, sender := f.Tx.Target(frame), f.Tx.Sender
	allowed := frame.Flags & types.FrameApproveScope
	if scope == 0 || scope&^allowed != 0 {
		return FrameRefused
	}
	exe := scope&types.FrameApproveExecution != 0
	pay := scope&types.FrameApprovePayment != 0
	if exe && (f.SenderApproved || target != sender) {
		return FrameRefused
	}
	maxCost := f.MaxCost.ToBig()
	if pay {
		if f.Payer != nil || !(f.SenderApproved || exe) {
			return FrameRefused
		}
		if evm.StateDB.GetBalance(target).Cmp(maxCost) < 0 {
			return FrameRefused
		}
	}
	if exe {
		f.SenderApproved = true
	}
	if pay {
		nonce := evm.StateDB.GetNonce(sender)
		if nonce == gomath.MaxUint64 {
			return FrameHalt
		}
		var state uint64
		if evm.StateDB.Empty(sender) {
			state = types.FrameNewAccountState
		}
		if !f.recordFrameState(state) {
			return FrameHalt
		}
		evm.StateDB.SetNonce(sender, nonce+1, tracing.NonceChangeEoACall)
		if evm.StateDB.GetBalance(target).Cmp(maxCost) < 0 {
			return FrameHalt
		}
		evm.StateDB.SubBalance(target, maxCost, tracing.BalanceDecreaseGasBuy)
		payer := target
		f.Payer = &payer
	}
	return FrameGranted
}

// FrameSetDelegate is EELS execute_default_set_delegate_code: the sender,
// an account without code, gets 0xef0101 || delegate (EIP-7851) on a proven
// secp256k1 claim over the signature hash. gas is the frame's execution gas.
func (evm *EVM) FrameSetDelegate(gas *uint64, data []byte) FrameApproval {
	f := evm.Frame
	if f == nil || len(data) != 24 {
		return FrameRefused
	}
	sender := f.Tx.Sender
	delegate := common.BytesToAddress(data[4:])
	proven := f.hasClaimOf(types.FrameSecp256k1Verifier, sender, f.SignatureHash)
	if delegate == (common.Address{}) || !proven {
		return FrameRefused
	}
	var newAccount uint64
	if evm.StateDB.Empty(sender) {
		newAccount = types.FrameNewAccountState
	}
	for _, c := range []struct{ state, exec uint64 }{{newAccount, 0}, {0, types.FrameSetDelegateWrite}, {types.FrameAuthBaseState, 0}} {
		if !f.recordFrameState(c.state) || !chargeExec(gas, c.exec) {
			return FrameHalt
		}
	}
	evm.StateDB.SetCode(sender, types.AddressToRetiredDelegation(delegate))
	return FrameGranted
}

// FrameDefaultVerify is EELS execute_default_verify_code: a VERIFY frame whose
// target has no code approves the frame's scope on a proven secp256k1 claim
// over the signature hash by the target; the frame's data must be empty.
func (evm *EVM) FrameDefaultVerify() FrameApproval {
	f := evm.Frame
	if f == nil {
		return FrameRefused
	}
	frame := f.frame()
	allowed := frame.Flags & types.FrameApproveScope
	if allowed == 0 {
		return FrameRefused
	}
	if len(frame.Data) != 0 || !f.hasClaimOf(types.FrameSecp256k1Verifier, f.Tx.Target(frame), f.SignatureHash) {
		return FrameRefused
	}
	return evm.FrameAttemptApproval(allowed)
}

func (f *FrameContext) hasClaimOf(verifier, key common.Address, msg common.Hash) bool {
	_, ok := f.Claims[FrameClaim{Verifier: verifier, Key: common.BytesToHash(key.Bytes()), Msg: msg}]
	return ok
}

// IsFramePrecompile reports whether addr is an active precompile.
func (evm *EVM) IsFramePrecompile(addr common.Address) bool {
	_, ok := evm.precompile(addr)
	return ok
}

// gasSStoreFrame is SSTORE under EIP-8037/8038 inside a frame transaction,
// as geth's gasSStore8037And8038 and xOneRS meter it: the execution part is
// returned, the state part of a new slot comes from the frame's reservoir
// (out of gas when it falls short), and a slot reset to its absent original
// value refills the reservoir.
func gasSStoreFrame(evm *EVM, contract *Contract) (uint64, error) {
	f := evm.Frame
	if contract.Gas <= params.SstoreSentryGasEIP2200 {
		return 0, errors.New("not enough gas for reentrancy sentry")
	}
	stack := evm.sstoreStack
	var (
		y, x     = stack.Back(1), stack.peek()
		slot     = common.Hash(x.Bytes32())
		stateSet = params.StorageCreationSize * params.CostPerStateByte
	)
	access := params.WarmStorageAccessAmsterdam
	_, slotPresent := evm.StateDB.SlotInAccessList(contract.Address(), slot)
	if !slotPresent {
		access = params.ColdStorageAccessAmsterdam
	}
	if contract.Gas < access {
		return 0, errors.New("not enough gas for slot access")
	}
	if !slotPresent {
		evm.StateDB.AddSlotToAccessList(contract.Address(), slot)
	}
	var (
		value             = common.Hash(y.Bytes32())
		current, original = evm.StateDB.GetStateAndCommittedState(contract.Address(), slot)
	)
	if current == value { // noop
		return access, nil
	}
	if original == current { // first change of the slot
		if original == (common.Hash{}) { // create slot
			if contract.Gas < access+params.StorageWriteAmsterdam || !f.recordFrameState(stateSet) {
				return 0, ErrOutOfGas
			}
			return access + params.StorageWriteAmsterdam, nil
		}
		if value == (common.Hash{}) { // delete slot
			evm.StateDB.AddRefund(params.StorageClearRefundAmsterdam)
		}
		return access + params.StorageWriteAmsterdam, nil // write existing slot
	}
	if original != (common.Hash{}) {
		if current == (common.Hash{}) { // recreate slot
			evm.StateDB.SubRefund(params.StorageClearRefundAmsterdam)
		} else if value == (common.Hash{}) { // delete slot
			evm.StateDB.AddRefund(params.StorageClearRefundAmsterdam)
		}
	}
	if original == value { // reset to original value
		if original == (common.Hash{}) { // reset to an absent original slot
			f.StateGas += stateSet
		}
		evm.StateDB.AddRefund(params.StorageWriteAmsterdam)
	}
	return access, nil // dirty update
}

// frameGuard wraps a dynamic gas function of the xOne Bogota table: inside a
// frame transaction SSTORE takes its state gas from the frame's reservoir,
// and the operations whose state gas this client does not split refuse the
// block (ErrFrameUnsupported); outside a frame the wrapped function runs.
func frameGuardSStore(inner gasFunc) gasFunc {
	return func(evm *EVM, contract *Contract, stack *Stack, mem *Memory, memorySize uint64) (uint64, error) {
		if evm.Frame == nil {
			return inner(evm, contract, stack, mem, memorySize)
		}
		if evm.readOnly {
			return 0, ErrWriteProtection
		}
		evm.sstoreStack = stack
		defer func() { evm.sstoreStack = nil }()
		return gasSStoreFrame(evm, contract)
	}
}

func frameGuardOp(what string, inner gasFunc) gasFunc {
	return func(evm *EVM, contract *Contract, stack *Stack, mem *Memory, memorySize uint64) (uint64, error) {
		if evm.Frame != nil {
			return 0, evm.Frame.unsupported(what)
		}
		return inner(evm, contract, stack, mem, memorySize)
	}
}

func opApprove(pc *uint64, evm *EVM, scope *ScopeContext) ([]byte, error) {
	offset, size, sc := scope.Stack.pop(), scope.Stack.pop(), scope.Stack.pop()
	f := evm.Frame
	if f == nil {
		return nil, &ErrInvalidOpCode{opcode: APPROVE}
	}
	if scope.Contract.Address() != f.Tx.Target(f.frame()) {
		return nil, ErrExecutionReverted
	}
	if !sc.IsUint64() || sc.Uint64() > 0xff || uint8(sc.Uint64())&^types.FrameApproveScope != 0 {
		return nil, ErrExecutionReverted
	}
	switch evm.FrameAttemptApproval(uint8(sc.Uint64())) {
	case FrameRefused:
		return nil, ErrExecutionReverted
	case FrameHalt:
		return nil, ErrOutOfGas
	}
	ret := scope.Memory.GetCopy(offset.Uint64(), size.Uint64())
	return ret, errStopToken
}

func opTxParam(pc *uint64, evm *EVM, scope *ScopeContext) ([]byte, error) {
	param := scope.Stack.pop()
	f := evm.Frame
	if f == nil {
		return nil, &ErrInvalidOpCode{opcode: TXPARAM}
	}
	p := uint64(gomath.MaxUint64)
	if param.IsUint64() {
		p = param.Uint64()
	}
	var v uint256.Int
	switch p {
	case 0:
		v.SetUint64(types.FrameTxType)
	case 1:
		v.SetUint64(f.Tx.Nonce)
	case 2:
		v.SetBytes(f.Tx.Sender.Bytes())
	case 3:
		v.Set(f.Tx.MaxPriorityFee())
	case 4:
		v.Set(f.Tx.MaxFee())
	case 7:
		v.SetUint64(uint64(len(f.Tx.BlobHashes)))
	case 8:
		v.SetBytes(f.SignatureHash.Bytes())
	case 9:
		v.SetUint64(uint64(len(f.Tx.Frames)))
	case 10:
		v.SetUint64(uint64(f.Current))
	case 11:
		v.SetUint64(f.StateGas)
	default:
		return nil, &ErrInvalidOpCode{opcode: TXPARAM}
	}
	scope.Stack.push(&v)
	return nil, nil
}

// frameDataIndex: neither the current frame nor the read one may be a proof frame.
func frameDataIndex(f *FrameContext, i *uint256.Int) (int, bool) {
	if !i.IsUint64() || i.Uint64() >= uint64(len(f.Tx.Frames)) {
		return 0, false
	}
	idx := int(i.Uint64())
	if f.frame().Mode == types.FrameModeProof || f.Tx.Frames[idx].Mode == types.FrameModeProof {
		return 0, false
	}
	return idx, true
}

func opFrameDataLoad(pc *uint64, evm *EVM, scope *ScopeContext) ([]byte, error) {
	offset, i := scope.Stack.pop(), scope.Stack.pop()
	f := evm.Frame
	if f == nil {
		return nil, &ErrInvalidOpCode{opcode: FRAMEDATALOAD}
	}
	idx, ok := frameDataIndex(f, &i)
	if !ok {
		return nil, &ErrInvalidOpCode{opcode: FRAMEDATALOAD}
	}
	data := f.Tx.Frames[idx].Data
	var word [32]byte
	if offset.IsUint64() && offset.Uint64() < uint64(len(data)) {
		o := offset.Uint64()
		copy(word[:], data[o:min(uint64(len(data)), o+32)])
	}
	var v uint256.Int
	v.SetBytes32(word[:])
	scope.Stack.push(&v)
	return nil, nil
}

func opFrameDataCopy(pc *uint64, evm *EVM, scope *ScopeContext) ([]byte, error) {
	memOffset, dataOffset, length := scope.Stack.pop(), scope.Stack.pop(), scope.Stack.pop()
	i := scope.Stack.pop()
	f := evm.Frame
	if f == nil {
		return nil, &ErrInvalidOpCode{opcode: FRAMEDATACOPY}
	}
	idx, ok := frameDataIndex(f, &i)
	if !ok {
		return nil, &ErrInvalidOpCode{opcode: FRAMEDATACOPY}
	}
	if length.IsZero() {
		return nil, nil
	}
	from, overflow := dataOffset.Uint64WithOverflow()
	if overflow {
		from = gomath.MaxUint64
	}
	scope.Memory.Set(memOffset.Uint64(), length.Uint64(), getData(f.Tx.Frames[idx].Data, from, length.Uint64()))
	return nil, nil
}

func opFrameParam(pc *uint64, evm *EVM, scope *ScopeContext) ([]byte, error) {
	i, param := scope.Stack.pop(), scope.Stack.pop()
	f := evm.Frame
	if f == nil || !i.IsUint64() || i.Uint64() >= uint64(len(f.Tx.Frames)) {
		return nil, &ErrInvalidOpCode{opcode: FRAMEPARAM}
	}
	idx := int(i.Uint64())
	frame := &f.Tx.Frames[idx]
	done := idx < f.Current && idx < len(f.Receipts)
	p := uint64(gomath.MaxUint64)
	if param.IsUint64() {
		p = param.Uint64()
	}
	var v uint256.Int
	switch p {
	case 0:
		v.SetBytes(f.Tx.Target(frame).Bytes())
	case 1:
		v.SetUint64(frame.Limits.Execution)
	case 2:
		v.SetUint64(uint64(frame.Mode))
	case 3:
		v.SetUint64(uint64(frame.Flags))
	case 4:
		v.SetUint64(uint64(len(frame.Data)))
	case 6:
		v.SetUint64(uint64(frame.Flags & types.FrameApproveScope))
	case 7:
		if frame.Flags&types.FrameAtomicBatch != 0 {
			v.SetOne()
		}
	case 8:
		if frame.Value != nil {
			v.Set(frame.Value)
		}
	case 9:
		v.SetUint64(frame.Limits.State)
	case 5, 10, 11:
		if !done {
			return nil, &ErrInvalidOpCode{opcode: FRAMEPARAM}
		}
		r := f.Receipts[idx]
		switch p {
		case 5:
			v.SetUint64(r.Status)
		case 10:
			v.SetUint64(r.GasUsed.Execution)
		default:
			v.SetUint64(r.GasUsed.State)
		}
	default:
		return nil, &ErrInvalidOpCode{opcode: FRAMEPARAM}
	}
	scope.Stack.push(&v)
	return nil, nil
}

func opHasClaim(pc *uint64, evm *EVM, scope *ScopeContext) ([]byte, error) {
	verifier, key := scope.Stack.pop(), scope.Stack.pop()
	msg := scope.Stack.peek()
	f := evm.Frame
	if f == nil {
		return nil, &ErrInvalidOpCode{opcode: HASCLAIM}
	}
	if f.HasClaim(&verifier, &key, msg) {
		msg.SetOne()
	} else {
		msg.Clear()
	}
	return nil, nil
}

func memoryApprove(stack *Stack) (uint64, bool) {
	return calcMemSize64(stack.Back(0), stack.Back(1))
}

func memoryFrameDataCopy(stack *Stack) (uint64, bool) {
	return calcMemSize64(stack.Back(0), stack.Back(2))
}

// enableXOneFrameOps adds the frame opcodes to a lab Bogota table and routes
// the state-gas operations through the frame guards. Outside a frame
// transaction every guarded operation is metered as before.
func enableXOneFrameOps(jt *JumpTable) {
	jt[APPROVE] = &operation{
		execute:     opApprove,
		constantGas: 0,
		dynamicGas:  pureMemoryGascost,
		minStack:    minStack(3, 0),
		maxStack:    maxStack(3, 0),
		memorySize:  memoryApprove,
	}
	jt[TXPARAM] = &operation{execute: opTxParam, constantGas: GasQuickStep, minStack: minStack(1, 1), maxStack: maxStack(1, 1)}
	jt[FRAMEDATALOAD] = &operation{execute: opFrameDataLoad, constantGas: GasFastestStep, minStack: minStack(2, 1), maxStack: maxStack(2, 1)}
	jt[FRAMEDATACOPY] = &operation{
		execute:     opFrameDataCopy,
		constantGas: GasFastestStep,
		dynamicGas:  gasCallDataCopy,
		minStack:    minStack(4, 0),
		maxStack:    maxStack(4, 0),
		memorySize:  memoryFrameDataCopy,
	}
	jt[FRAMEPARAM] = &operation{execute: opFrameParam, constantGas: GasQuickStep, minStack: minStack(2, 1), maxStack: maxStack(2, 1)}
	jt[HASCLAIM] = &operation{execute: opHasClaim, constantGas: GasFastestStep, minStack: minStack(3, 1), maxStack: maxStack(3, 1)}

	sstore := *jt[SSTORE]
	sstore.dynamicGas = frameGuardSStore(sstore.dynamicGas)
	jt[SSTORE] = &sstore
	for _, g := range []struct {
		op OpCode
		fn gasFunc
	}{
		{CALL, frameCallVariant(true, true)},
		{CALLCODE, frameCallVariant(false, true)},
		{DELEGATECALL, frameCallVariant(false, false)},
		{STATICCALL, frameCallVariant(false, false)},
		{BALANCE, frameAccountCheck},
		{EXTCODEHASH, frameAccountCheck},
		{EXTCODESIZE, frameExtCodeSize},
		{EXTCODECOPY, frameExtCodeCopy},
	} {
		op := *jt[g.op]
		op.dynamicGas = frameSwitch(g.fn, op.dynamicGas)
		jt[g.op] = &op
	}
	for _, g := range []struct {
		op   OpCode
		what string
	}{{CREATE, "CREATE"}, {CREATE2, "CREATE2"}, {SELFDESTRUCT, "SELFDESTRUCT"}} {
		op := *jt[g.op]
		op.dynamicGas = frameGuardOp(g.what, op.dynamicGas)
		jt[g.op] = &op
	}
}

// The xOne Bogota rules price account access as geth's Amsterdam (EIP-8038)
// does: a cold account costs 3,000, EXTCODESIZE and EXTCODECOPY add a warm
// read for the code, and a CALL or CALLCODE that moves value costs 11,300.
// XDPoSChain keeps the EIP-2929 prices for normal transactions; inside a
// frame transaction the frame* functions below apply, as xOneRS meters
// frames.

// frameSwitch runs inFrame inside a frame transaction and normal otherwise.
func frameSwitch(inFrame, normal gasFunc) gasFunc {
	return func(evm *EVM, contract *Contract, stack *Stack, mem *Memory, memorySize uint64) (uint64, error) {
		if evm.Frame != nil {
			return inFrame(evm, contract, stack, mem, memorySize)
		}
		return normal(evm, contract, stack, mem, memorySize)
	}
}

const frameColdAccountExtra = params.ColdAccountAccessAmsterdam - params.WarmStorageReadCostEIP2929

func frameAccountCheck(evm *EVM, contract *Contract, stack *Stack, mem *Memory, memorySize uint64) (uint64, error) {
	addr := common.Address(stack.peek().Bytes20())
	if !evm.StateDB.AddressInAccessList(addr) {
		evm.StateDB.AddAddressToAccessList(addr)
		return frameColdAccountExtra, nil
	}
	return 0, nil
}

func frameExtCodeSize(evm *EVM, contract *Contract, stack *Stack, mem *Memory, memorySize uint64) (uint64, error) {
	cost, err := frameAccountCheck(evm, contract, stack, mem, memorySize)
	if err != nil {
		return 0, err
	}
	return cost + params.WarmStorageReadCostEIP2929, nil
}

func frameExtCodeCopy(evm *EVM, contract *Contract, stack *Stack, mem *Memory, memorySize uint64) (uint64, error) {
	gas, err := gasExtCodeCopy(evm, contract, stack, mem, memorySize)
	if err != nil {
		return 0, err
	}
	addr := common.Address(stack.peek().Bytes20())
	var overflow bool
	if !evm.StateDB.AddressInAccessList(addr) {
		evm.StateDB.AddAddressToAccessList(addr)
		if gas, overflow = math.SafeAdd(gas, frameColdAccountExtra); overflow {
			return 0, ErrGasUintOverflow
		}
	}
	if gas, overflow = math.SafeAdd(gas, params.WarmStorageReadCostEIP2929); overflow {
		return 0, ErrGasUintOverflow
	}
	return gas, nil
}

// frameCallIntrinsic is the memory and value part of a call variant.
func frameCallIntrinsic(valueCost bool) func(evm *EVM, stack *Stack, mem *Memory, memorySize uint64) (uint64, error) {
	return func(evm *EVM, stack *Stack, mem *Memory, memorySize uint64) (uint64, error) {
		gas, err := memoryGasCost(mem, memorySize)
		if err != nil {
			return 0, err
		}
		if valueCost && !stack.Back(2).IsZero() {
			var overflow bool
			if gas, overflow = math.SafeAdd(gas, params.CallValueTransferAmsterdam); overflow {
				return 0, ErrGasUintOverflow
			}
		}
		return gas, nil
	}
}

// frameCallVariant is geth's Amsterdam call pricing (makeCallVariantGasCall
// EIP7702/EIP8037 with COLD_ACCOUNT_ACCESS 3000) on a single gas counter.
func frameCallVariant(isCall, valueCost bool) gasFunc {
	intrinsicFn := frameCallIntrinsic(valueCost)
	return func(evm *EVM, contract *Contract, stack *Stack, mem *Memory, memorySize uint64) (uint64, error) {
		addr := common.Address(stack.Back(1).Bytes20())
		if isCall {
			transfersValue := !stack.Back(2).IsZero()
			if evm.readOnly && transfersValue {
				return 0, ErrWriteProtection
			}
			if transfersValue && evm.StateDB.Empty(addr) {
				return 0, evm.Frame.unsupported("value call into an empty account")
			}
		}
		var coldCost, delegateCost uint64
		if !evm.StateDB.AddressInAccessList(addr) {
			evm.StateDB.AddAddressToAccessList(addr)
			coldCost = frameColdAccountExtra
			if !chargeExec(&contract.Gas, coldCost) {
				return 0, ErrOutOfGas
			}
		}
		intrinsic, err := intrinsicFn(evm, stack, mem, memorySize)
		if err != nil {
			return 0, err
		}
		if !chargeExec(&contract.Gas, intrinsic) {
			return 0, ErrOutOfGas
		}
		if target, ok := evm.ParseCallDelegation(evm.StateDB.GetCode(addr)); ok {
			if evm.StateDB.AddressInAccessList(target) {
				delegateCost = params.WarmAccountAccessAmsterdam
			} else {
				evm.StateDB.AddAddressToAccessList(target)
				delegateCost = params.ColdAccountAccessAmsterdam
			}
			if !chargeExec(&contract.Gas, delegateCost) {
				return 0, ErrOutOfGas
			}
		}
		evm.callGasTemp, err = callGas(evm.chainRules.IsEIP150, contract.Gas, 0, stack.Back(0))
		if err != nil {
			return 0, err
		}
		charged := coldCost + delegateCost + intrinsic
		contract.Gas += charged
		total, overflow := math.SafeAdd(charged, evm.callGasTemp)
		if overflow {
			return 0, ErrGasUintOverflow
		}
		return total, nil
	}
}
