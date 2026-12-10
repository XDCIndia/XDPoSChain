// Copyright (c) 2026 XDC Network
// XDC QNet 5051 PQ registry sub-commands: pq-register and pq-check.
// Key bytes never appear in logs or command-line flags.
package main

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"

	ethereum "github.com/XinFinOrg/XDPoSChain"
	"github.com/XinFinOrg/XDPoSChain/accounts"
	"github.com/XinFinOrg/XDPoSChain/accounts/keystore"
	"github.com/XinFinOrg/XDPoSChain/accounts/pqkeystore"
	"github.com/XinFinOrg/XDPoSChain/cmd/utils"
	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/crypto/pqsig"
	"github.com/XinFinOrg/XDPoSChain/ethclient"
	"github.com/urfave/cli/v2"
)

// pqRoleRegistryAddr is the registry predeploy on chain 5051.
var pqRoleRegistryAddr = common.HexToAddress("0x0000000000000000000000000000000000005051")

// Registry roles (pq-5051-format.md section 4.1).
const (
	pqRegRoleSeal    uint64 = 0
	pqRegRoleVote    uint64 = 1
	pqRegRoleTimeout uint64 = 2
)

const pqRegAlgMLDSA65 uint64 = 2 // alg_id for ML-DSA-65 in the registry

// pqRegRoleNames maps role id to name for display.
var pqRegRoleNames = map[uint64]string{
	pqRegRoleSeal:    "Seal",
	pqRegRoleVote:    "Vote",
	pqRegRoleTimeout: "Timeout",
}

// pqRegisterValidatorFlag is the validator address to register keys for.
var pqRegisterValidatorFlag = &cli.StringFlag{
	Name:  "validator",
	Usage: "Validator address to register (hex, 0x-prefixed)",
}

// pqRegisterFromEpochFlag is the first epoch the key is valid for.
var pqRegisterFromEpochFlag = &cli.Uint64Flag{
	Name:  "from-epoch",
	Usage: "Registry epoch from which the key is active",
	Value: 3,
}

// pqRegisterOutFlag is an optional output file (default: stdout).
var pqRegisterOutFlag = &cli.StringFlag{
	Name:  "out",
	Usage: "Write genesis storage patch JSON to this file (default: stdout)",
}

// pqSendFlag enables live-chain registration: sign PoP and send register() txs.
var pqSendFlag = &cli.BoolFlag{
	Name:  "send",
	Usage: "Sign ML-DSA-65 proofs of possession and send register() transactions to the live registry",
}

// pqDryRunFlag previews the live registration without signing or sending anything.
var pqDryRunFlag = &cli.BoolFlag{
	Name:  "dry-run",
	Usage: "Preview the live registration (chain, epoch, role state, gas, fee) and send nothing; implies the live mode, needs --rpc",
}

// pqFeeCapFlag is the highest fee, in XDC, of one register() transaction.
var pqFeeCapFlag = &cli.StringFlag{
	Name:  "fee-cap",
	Usage: "Refuse to send a register() transaction whose gas limit times gas price exceeds this many XDC",
	Value: "1",
}

// pqChainIDFlag is the chain the registry lives on.
var pqChainIDFlag = &cli.Uint64Flag{
	Name:  "chain-id",
	Usage: "Chain ID the RPC endpoint must report before anything is signed",
	Value: pqDefaultChainID,
}

// pqGasLimitFlag overrides the estimated gas limit.
var pqGasLimitFlag = &cli.Uint64Flag{
	Name:  "gas-limit",
	Usage: "Gas limit of each register() transaction (default: eth_estimateGas plus a margin)",
}

// pqCheckRPCFlag is the RPC endpoint to query.
var pqCheckRPCFlag = &cli.StringFlag{
	Name:  "rpc",
	Usage: "HTTP/WS JSON-RPC endpoint to query for registry state",
}

// pqCheckEpochFlag is the epoch to check the key in.
var pqCheckEpochFlag = &cli.Uint64Flag{
	Name:  "epoch",
	Usage: "Registry epoch to check the key for",
	Value: 3,
}

func init() {
	accountCommand.Subcommands = append(accountCommand.Subcommands, pqRegistrySubcommands...)
}

var pqRegistrySubcommands = []*cli.Command{
	{
		Name:   "pq-register",
		Usage:  "Build genesis storage slots to register ML-DSA-65 keys in the 0x...5051 registry",
		Action: pqRegister,
		Flags: []cli.Flag{
			utils.DataDirFlag,
			utils.PasswordFileFlag,
			utils.KeyStoreDirFlag,
			utils.PQKeyFileFlag,
			pqRegisterValidatorFlag,
			pqRegisterFromEpochFlag,
			pqRegisterOutFlag,
			pqSendFlag,
			pqDryRunFlag,
			pqFeeCapFlag,
			pqChainIDFlag,
			pqGasLimitFlag,
			pqCheckRPCFlag,
		},
		Description: `
    XDC account pq-register --validator <addr> --from-epoch <n> \
        [--pq.keyfile <file>] [--password <file>] \
        [--datadir <dir>] [--out <file>]

    XDC account pq-register --dry-run --validator <addr> --rpc <url> \
        [--pq.keyfile <file>] [--password <file>] [--datadir <dir>] \
        [--chain-id <id>] [--fee-cap <xdc>] [--gas-limit <gas>]

    XDC account pq-register --send --validator <addr> --rpc <url> \
        [--pq.keyfile <file>] [--password <file>] [--datadir <dir>] \
        [--keystore <dir>] [--chain-id <id>] [--fee-cap <xdc>] [--gas-limit <gas>]

Without --send: reads the ML-DSA-65 public key from the PQ keystore and prints
(or writes to --out) a JSON object of EVM storage slot key/value pairs for the
Seal (0), Vote (1) and Timeout (2) roles in the 0x...5051 registry. Merge into
genesis.json.

With --dry-run: reads the live registry and prints what --send would do (chain
ID, target epoch, the state of each role, the estimated gas, the gas price and the
fee against --fee-cap). Nothing is signed with the validator key and nothing is sent.

With --send: signs ML-DSA-65 proofs of possession for all three roles and sends
one register(role,key,pop) transaction each to the live registry. Each call uses
~7.1 M gas; at 625 gwei base fee that exceeds the default 1 XDC rpc.txfeecap, so
raise --rpc.txfeecap on the node and --fee-cap here. Before anything is signed the
RPC chain ID must equal --chain-id (default 5051). The gas limit is estimated with
eth_estimateGas plus a margin, and a transaction whose gas limit times gas price
exceeds --fee-cap (default 1 XDC) is refused. A role that already holds this key is
skipped, so a rerun after a partial send finishes the rest. The command waits at
most 2 minutes for each receipt, re-checks targetEpoch() before each send and runs
pq-check at the end.

Key bytes are not written to logs or command-line output.`,
	},
	{
		Name:   "pq-check",
		Usage:  "Verify that ML-DSA-65 keys in the 0x...5051 registry match the local keystore",
		Action: pqCheck,
		Flags: []cli.Flag{
			utils.DataDirFlag,
			utils.PQKeyFileFlag,
			pqCheckRPCFlag,
			pqRegisterValidatorFlag,
			pqCheckEpochFlag,
		},
		Description: `
    XDC account pq-check --validator <addr> --epoch <n> --rpc <url> \
        [--pq.keyfile <file>] [--datadir <dir>]

Reads registry storage for the given validator (Seal, Vote, Timeout) from the
RPC node and compares each key's keccak256 hash to the local PQ keystore.
Prints one status line per role.`,
	},
}

// pqRegRecordSlot computes the base storage slot for a (validator, role, k) record.
// Layout: docs/xdc/pq-5051-format.md section 4.1.
// base = keccak256(keccak256(pad32(validator) || u256(role)) || u256(k))
func pqRegRecordSlot(validator common.Address, role, k uint64) common.Hash {
	inner := crypto.Keccak256(
		common.LeftPadBytes(validator[:], 32),
		common.BigToHash(new(big.Int).SetUint64(role)).Bytes(),
	)
	return crypto.Keccak256Hash(
		inner,
		common.BigToHash(new(big.Int).SetUint64(k)).Bytes(),
	)
}

// pqRegHeaderValue encodes the header slot value for alg_id and valid_from epoch.
// val = alg_id<<128 | valid_from_epoch<<64 | valid_to_epoch (0 = open-ended).
func pqRegHeaderValue(algID, fromEpoch uint64) common.Hash {
	v := new(big.Int).SetUint64(algID)
	v.Lsh(v, 128)
	v.Or(v, new(big.Int).Lsh(new(big.Int).SetUint64(fromEpoch), 64))
	return common.BigToHash(v)
}

// pqRegKeyChunk returns the i-th 32-byte chunk of the public key (zero-padded at end).
func pqRegKeyChunk(pk []byte, i int) common.Hash {
	var chunk [32]byte
	start := i * 32
	end := start + 32
	if end > len(pk) {
		end = len(pk)
	}
	if start < len(pk) {
		copy(chunk[:], pk[start:end])
	}
	return chunk
}

// pqSlotInc returns slot+n as a Hash (treating the hash as a big-endian integer).
func pqSlotInc(base common.Hash, n int64) common.Hash {
	v := new(big.Int).SetBytes(base[:])
	v.Add(v, big.NewInt(n))
	return common.BigToHash(v)
}

// pqRegBuildSlots returns the storage slot map for (validator, role, k=0, fromEpoch, pk).
// 1 header slot + 61 key chunk slots = 62 entries per role.
func pqRegBuildSlots(validator common.Address, role, fromEpoch uint64, pk []byte) map[common.Hash]common.Hash {
	const chunks = pqsig.MLDSA65PublicKeySize / 32 // 61
	base := pqRegRecordSlot(validator, role, 0)
	out := make(map[common.Hash]common.Hash, 1+chunks)
	out[base] = pqRegHeaderValue(pqRegAlgMLDSA65, fromEpoch)
	for i := 0; i < chunks; i++ {
		out[pqSlotInc(base, int64(i+1))] = pqRegKeyChunk(pk, i)
	}
	return out
}

// loadPQPublicKey reads the public key bytes from --pq.keyfile or the datadir pqkeystore.
// Password is never required for Inspect (the public key is stored unencrypted).
func loadPQPublicKey(ctx *cli.Context) ([]byte, error) {
	path := ctx.Path(utils.PQKeyFileFlag.Name)
	if path == "" {
		dir := pqKeyDir(ctx)
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, fmt.Errorf("pq-register: no --pq.keyfile and cannot read %s: %w", dir, err)
		}
		for _, e := range entries {
			if !e.IsDir() && strings.HasPrefix(e.Name(), "UTC--") && strings.Contains(e.Name(), "--pq-") {
				path = dir + "/" + e.Name()
				break
			}
		}
		if path == "" {
			return nil, fmt.Errorf("pq-register: no PQ keystore file found in %s; use --pq.keyfile", dir)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("pq-register: %w", err)
	}
	_, pkHex, err := pqkeystore.Inspect(raw)
	if err != nil {
		return nil, fmt.Errorf("pq-register: %w", err)
	}
	pk, err := hex.DecodeString(pkHex)
	if err != nil {
		return nil, fmt.Errorf("pq-register: public key hex: %w", err)
	}
	if len(pk) != pqsig.MLDSA65PublicKeySize {
		return nil, fmt.Errorf("pq-register: public key is %d B, want %d", len(pk), pqsig.MLDSA65PublicKeySize)
	}
	return pk, nil
}

func pqRegister(ctx *cli.Context) error {
	validatorStr := ctx.String(pqRegisterValidatorFlag.Name)
	if validatorStr == "" {
		return fmt.Errorf("pq-register: --validator is required")
	}
	if !common.IsHexAddress(validatorStr) {
		return fmt.Errorf("pq-register: --validator %q is not a valid hex address", validatorStr)
	}
	validator := common.HexToAddress(validatorStr)

	if ctx.Bool(pqSendFlag.Name) || ctx.Bool(pqDryRunFlag.Name) {
		return pqSendRegistrations(ctx, validator, ctx.Bool(pqDryRunFlag.Name))
	}

	fromEpoch := ctx.Uint64(pqRegisterFromEpochFlag.Name)

	pk, err := loadPQPublicKey(ctx)
	if err != nil {
		return err
	}

	// Build slots for Seal, Vote, Timeout.
	all := make(map[string]string, 3*(1+pqsig.MLDSA65PublicKeySize/32))
	for _, role := range []uint64{pqRegRoleSeal, pqRegRoleVote, pqRegRoleTimeout} {
		for slot, val := range pqRegBuildSlots(validator, role, fromEpoch, pk) {
			all[slot.Hex()] = val.Hex()
		}
	}

	out, err := json.MarshalIndent(all, "", "  ")
	if err != nil {
		return fmt.Errorf("pq-register: %w", err)
	}

	outPath := ctx.String(pqRegisterOutFlag.Name)
	if outPath == "" {
		fmt.Println(string(out))
		return nil
	}
	if err := os.WriteFile(outPath, append(out, '\n'), 0600); err != nil {
		return fmt.Errorf("pq-register: write %s: %w", outPath, err)
	}
	fmt.Printf("Storage patch written to %s (%d slots for roles Seal/Vote/Timeout)\n", outPath, len(all))
	return nil
}

// pqBuildPopMsg builds the ML-DSA-65 proof-of-possession message for a role.
// Format (PqRoleRegistry.sol): u8(len(tag)) || tag || u64be(chain_id) ||
// abi.encode(registry, validator, role, op=0, target_epoch, 0, keccak256(key))
func pqBuildPopMsg(chainID uint64, validator common.Address, role, targetEpoch uint64, pkHash [32]byte) []byte {
	tag := []byte("xone/pq-role-pop")
	msg := make([]byte, 0, 1+len(tag)+8+7*32)
	msg = append(msg, byte(len(tag)))
	msg = append(msg, tag...)
	var be8 [8]byte
	binary.BigEndian.PutUint64(be8[:], chainID)
	msg = append(msg, be8[:]...)
	// abi.encode pads each value to 32 bytes
	msg = append(msg, common.LeftPadBytes(pqRoleRegistryAddr[:], 32)...)
	msg = append(msg, common.LeftPadBytes(validator[:], 32)...)
	msg = append(msg, common.BigToHash(new(big.Int).SetUint64(role)).Bytes()...)
	msg = append(msg, make([]byte, 32)...) // op = 0 (register)
	msg = append(msg, common.BigToHash(new(big.Int).SetUint64(targetEpoch)).Bytes()...)
	msg = append(msg, make([]byte, 32)...) // keccak256(current_key) = 0 (first register)
	msg = append(msg, pkHash[:]...)
	return msg
}

// pqRegisterCalldata encodes ABI calldata for register(uint8 role, bytes key, bytes pop).
func pqRegisterCalldata(role uint8, pk, pop []byte) []byte {
	sel := crypto.Keccak256([]byte("register(uint8,bytes,bytes)"))[:4]
	keyPad := (len(pk) + 31) / 32 * 32
	popPad := (len(pop) + 31) / 32 * 32
	// Head: role(32) + offset-key(32) + offset-pop(32) = 96 bytes
	offKey := uint64(3 * 32)
	offPop := offKey + uint64(32+keyPad)
	var buf []byte
	buf = append(buf, sel...)
	buf = append(buf, common.BigToHash(new(big.Int).SetUint64(uint64(role))).Bytes()...)
	buf = append(buf, common.BigToHash(new(big.Int).SetUint64(offKey)).Bytes()...)
	buf = append(buf, common.BigToHash(new(big.Int).SetUint64(offPop)).Bytes()...)
	buf = append(buf, common.BigToHash(new(big.Int).SetUint64(uint64(len(pk)))).Bytes()...)
	buf = append(buf, pk...)
	buf = append(buf, make([]byte, keyPad-len(pk))...)
	buf = append(buf, common.BigToHash(new(big.Int).SetUint64(uint64(len(pop)))).Bytes()...)
	buf = append(buf, pop...)
	buf = append(buf, make([]byte, popPad-len(pop))...)
	return buf
}

// pqDefaultChainID is QNet 5051, the chain of the registry predeploy.
const pqDefaultChainID = 5051

// pqGasFloor is the lowest gas limit of a register() transaction: the cost of the
// first transfer to a new account under EIP-8037 is about 204,600 gas, so nothing
// below this can run.
const pqGasFloor = 270_000

// pqGasMargin is added to the estimated gas, in percent.
const pqGasMargin = 25

// pqReceiptTimeout and pqReceiptInterval bound the wait for one receipt.
const (
	pqReceiptTimeout  = 2 * time.Minute
	pqReceiptInterval = time.Second
)

// pqCheckChainID refuses an RPC endpoint that is not on the expected chain.
func pqCheckChainID(got *big.Int, want uint64) error {
	if got == nil || !got.IsUint64() || got.Uint64() != want {
		return fmt.Errorf("the RPC endpoint reports chain ID %v, want %d (set --chain-id for another chain)", got, want)
	}
	return nil
}

// pqParseFeeCap converts a --fee-cap value in XDC (a decimal, for example "1" or
// "0.5") to wei. It must be positive.
func pqParseFeeCap(s string) (*big.Int, error) {
	r, ok := new(big.Rat).SetString(strings.TrimSpace(s))
	if !ok || r.Sign() <= 0 {
		return nil, fmt.Errorf("--fee-cap %q is not a positive number of XDC", s)
	}
	r.Mul(r, new(big.Rat).SetInt(big.NewInt(1e18)))
	if !r.IsInt() {
		return nil, fmt.Errorf("--fee-cap %q has more than 18 decimals", s)
	}
	return new(big.Int).Set(r.Num()), nil
}

// pqTxFee is the highest fee of a transaction with the given gas limit and price.
func pqTxFee(gasPrice *big.Int, gas uint64) *big.Int {
	return new(big.Int).Mul(gasPrice, new(big.Int).SetUint64(gas))
}

// pqCheckFeeCap refuses a transaction whose fee exceeds the cap.
func pqCheckFeeCap(gasPrice *big.Int, gas uint64, capWei *big.Int) error {
	if fee := pqTxFee(gasPrice, gas); fee.Cmp(capWei) > 0 {
		return fmt.Errorf("the fee of one register() transaction, %s XDC (%d gas at %s wei), exceeds --fee-cap %s XDC",
			pqFormatXDC(fee), gas, gasPrice, pqFormatXDC(capWei))
	}
	return nil
}

// pqFormatXDC prints wei as XDC with 4 decimals.
func pqFormatXDC(wei *big.Int) string {
	return new(big.Float).Quo(new(big.Float).SetInt(wei), new(big.Float).SetInt(big.NewInt(1e18))).Text('f', 4)
}

// pqGasLimit is the gas limit to send: the estimate plus pqGasMargin percent, and at
// least pqGasFloor. A non-zero override wins.
func pqGasLimit(estimate, override uint64) uint64 {
	if override != 0 {
		return override
	}
	gas := estimate + estimate*pqGasMargin/100
	if gas < pqGasFloor {
		gas = pqGasFloor
	}
	return gas
}

// pqRegistryClient is the part of ethclient.Client that the registration uses.
type pqRegistryClient interface {
	ChainID(ctx context.Context) (*big.Int, error)
	PendingNonceAt(ctx context.Context, account common.Address) (uint64, error)
	SuggestGasPrice(ctx context.Context) (*big.Int, error)
	EstimateGas(ctx context.Context, msg ethereum.CallMsg) (uint64, error)
	CallContract(ctx context.Context, msg ethereum.CallMsg, blockNumber *big.Int) ([]byte, error)
	StorageAt(ctx context.Context, account common.Address, key common.Hash, blockNumber *big.Int) ([]byte, error)
	SendTransaction(ctx context.Context, tx *types.Transaction) error
	TransactionReceipt(ctx context.Context, txHash common.Hash) (*types.Receipt, error)
}

// pqReadTargetEpoch calls targetEpoch() on the registry and returns the result.
func pqReadTargetEpoch(ctx context.Context, client pqRegistryClient) (uint64, error) {
	sel := crypto.Keccak256([]byte("targetEpoch()"))[:4]
	result, err := client.CallContract(ctx, ethereum.CallMsg{
		To:   &pqRoleRegistryAddr,
		Data: sel,
	}, nil)
	if err != nil {
		return 0, fmt.Errorf("pq-register: targetEpoch(): %w", err)
	}
	if len(result) < 32 {
		return 0, fmt.Errorf("pq-register: targetEpoch() returned %d bytes", len(result))
	}
	return new(big.Int).SetBytes(result[len(result)-32:]).Uint64(), nil
}

// pqRecordMatches reports whether a registry record (head word plus key words)
// is an open record that holds exactly pk.
func pqRecordMatches(head common.Hash, words []common.Hash, pk []byte) bool {
	if head == (common.Hash{}) {
		return false
	}
	if _, _, validTo := pqDecodeHeader(head); validTo != 0 {
		return false
	}
	for i := range words {
		if words[i] != pqRegKeyChunk(pk, i) {
			return false
		}
	}
	return true
}

// pqRoleState reads records k=0 and k=1 of (validator, role). It returns
// registered=true when an open record already holds pk, and an error when an
// open record holds a different key (that needs rotate, not register).
func pqRoleState(ctx context.Context, client pqRegistryClient, validator common.Address, role uint64, pk []byte) (bool, error) {
	nWords := (len(pk) + 31) / 32
	for k := uint64(0); k < 2; k++ {
		base := pqRegRecordSlot(validator, role, k)
		hb, err := client.StorageAt(ctx, pqRoleRegistryAddr, base, nil)
		if err != nil {
			return false, err
		}
		head := common.BytesToHash(hb)
		if head == (common.Hash{}) {
			continue
		}
		words := make([]common.Hash, nWords)
		for i := 0; i < nWords; i++ {
			b, err := client.StorageAt(ctx, pqRoleRegistryAddr, pqSlotInc(base, int64(i+1)), nil)
			if err != nil {
				return false, err
			}
			words[i] = common.BytesToHash(b)
		}
		if pqRecordMatches(head, words, pk) {
			return true, nil
		}
		if _, _, validTo := pqDecodeHeader(head); validTo == 0 {
			return false, fmt.Errorf("role %d already has a different open key: use rotate, not register", role)
		}
	}
	return false, nil
}

// pqSendRegistrations signs and sends register(role, key, pop) for roles 0-2, or,
// with dryRun, prints what it would send and sends nothing.
func pqSendRegistrations(ctx *cli.Context, validator common.Address, dryRun bool) error {
	cmdName := "pq-register --send"
	if dryRun {
		cmdName = "pq-register --dry-run"
	}
	rpcURL := ctx.String(pqCheckRPCFlag.Name)
	if rpcURL == "" {
		return fmt.Errorf("%s: --rpc is required", cmdName)
	}
	feeCap, err := pqParseFeeCap(ctx.String(pqFeeCapFlag.Name))
	if err != nil {
		return fmt.Errorf("%s: %w", cmdName, err)
	}
	client, err := ethclient.Dial(rpcURL)
	if err != nil {
		return fmt.Errorf("%s: dial %s: %w", cmdName, rpcURL, err)
	}
	defer client.Close()

	bg := context.Background()
	chainID, err := client.ChainID(bg)
	if err != nil {
		return fmt.Errorf("%s: get chainID: %w", cmdName, err)
	}
	if err := pqCheckChainID(chainID, ctx.Uint64(pqChainIDFlag.Name)); err != nil {
		return fmt.Errorf("%s: %w", cmdName, err)
	}

	// Load PQ key (need seed for signing; password required).
	pkPath := ctx.Path(utils.PQKeyFileFlag.Name)
	if pkPath == "" {
		dir := pqKeyDir(ctx)
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if !e.IsDir() && strings.HasPrefix(e.Name(), "UTC--") && strings.Contains(e.Name(), "--pq-") {
				pkPath = dir + "/" + e.Name()
				break
			}
		}
	}
	if pkPath == "" {
		return fmt.Errorf("%s: no PQ key found; use --pq.keyfile", cmdName)
	}
	raw, err := os.ReadFile(pkPath)
	if err != nil {
		return fmt.Errorf("%s: read PQ key: %w", cmdName, err)
	}
	password, ok := readPasswordFromFile(ctx.Path(utils.PasswordFileFlag.Name))
	if !ok {
		password = getPassPhrase("PQ key password", false, 0, nil)
	}
	dk, err := pqkeystore.Decrypt(raw, password)
	if err != nil {
		return fmt.Errorf("%s: decrypt PQ key: %w", cmdName, err)
	}
	var seed [pqsig.MLDSA65SeedSize]byte
	copy(seed[:], dk.Seed)
	for i := range dk.Seed {
		dk.Seed[i] = 0
	}
	defer func() {
		for i := range seed {
			seed[i] = 0
		}
	}()
	pk := dk.PublicKey
	pkHash := crypto.Keccak256Hash(pk)

	// Load validator ECDSA keystore for transaction signing. A dry run signs nothing
	// with it, so it does not unlock the account.
	var ks *keystore.KeyStore
	acct := accounts.Account{Address: validator}
	if !dryRun {
		am := makeAccountManager(ctx)
		ksBackends := am.Backends(keystore.KeyStoreType)
		if len(ksBackends) == 0 {
			return fmt.Errorf("%s: no ECDSA keystore available", cmdName)
		}
		ks = ksBackends[0].(*keystore.KeyStore)
		if err := ks.Unlock(acct, password); err != nil {
			return fmt.Errorf("%s: unlock validator account %s: %w", cmdName, validator.Hex(), err)
		}
		defer ks.Lock(validator)
	}

	nonce, err := client.PendingNonceAt(bg, validator)
	if err != nil {
		return fmt.Errorf("%s: get nonce: %w", cmdName, err)
	}
	gasPrice, err := client.SuggestGasPrice(bg)
	if err != nil {
		return fmt.Errorf("%s: get gas price: %w", cmdName, err)
	}
	fmt.Printf("Chain ID: %s  Validator: %s  Gas price: %s gwei  Fee cap: %s XDC\n",
		chainID, validator.Hex(), new(big.Int).Div(gasPrice, big.NewInt(1e9)), pqFormatXDC(feeCap))
	fmt.Println("NOTE: each register() uses ~7.1 M gas and may exceed your node's --rpc.txfeecap (default 1 XDC).")
	fmt.Println("      If the tx fails with 'tx fee exceeds cap', restart the node with a higher --rpc.txfeecap.")

	// Read initial targetEpoch: all three txs must land in the same epoch.
	targetEpoch, err := pqReadTargetEpoch(bg, client)
	if err != nil {
		return err
	}
	if dryRun {
		fmt.Printf("Target epoch: %d  Dry run: nothing is signed with the validator key or sent.\n", targetEpoch)
	} else {
		fmt.Printf("Target epoch: %d  Sending register() transactions...\n", targetEpoch)
	}

	for _, role := range []uint64{pqRegRoleSeal, pqRegRoleVote, pqRegRoleTimeout} {
		// Re-check target epoch before each send.
		te, err := pqReadTargetEpoch(bg, client)
		if err != nil {
			return err
		}
		if te != targetEpoch {
			return fmt.Errorf("%s: target epoch changed from %d to %d mid-send; restart", cmdName, targetEpoch, te)
		}

		// A role that already holds this key is skipped, so a rerun after a
		// partial send finishes the rest.
		if done, err := pqRoleState(bg, client, validator, role, pk); err != nil {
			return fmt.Errorf("%s: role %s: %w", cmdName, pqRegRoleNames[role], err)
		} else if done {
			fmt.Printf("Role %-8s already registered with this key, skipped\n", pqRegRoleNames[role])
			continue
		}
		msg := pqBuildPopMsg(chainID.Uint64(), validator, role, targetEpoch, pkHash)
		sig, ok := pqsig.MLDSA65Sign(seed, msg)
		if !ok {
			return fmt.Errorf("%s: ML-DSA-65 sign failed for role %d", cmdName, role)
		}

		data := pqRegisterCalldata(uint8(role), pk, sig)
		gasLimit := ctx.Uint64(pqGasLimitFlag.Name)
		if gasLimit == 0 {
			est, err := client.EstimateGas(bg, ethereum.CallMsg{From: validator, To: &pqRoleRegistryAddr, Data: data})
			if err != nil {
				return fmt.Errorf("%s: estimate gas for role %s (pass --gas-limit to set it by hand): %w",
					cmdName, pqRegRoleNames[role], err)
			}
			gasLimit = pqGasLimit(est, 0)
			fmt.Printf("Role %-8s estimated gas %d, gas limit %d\n", pqRegRoleNames[role], est, gasLimit)
		}
		if err := pqCheckFeeCap(gasPrice, gasLimit, feeCap); err != nil {
			return fmt.Errorf("%s: role %s: %w", cmdName, pqRegRoleNames[role], err)
		}
		fmt.Printf("Role %-8s fee up to %s XDC\n", pqRegRoleNames[role], pqFormatXDC(pqTxFee(gasPrice, gasLimit)))
		if dryRun {
			fmt.Printf("Role %-8s would be sent as nonce %d\n", pqRegRoleNames[role], nonce)
			nonce++
			continue
		}

		tx := types.NewTx(&types.LegacyTx{
			Nonce:    nonce,
			To:       &pqRoleRegistryAddr,
			Gas:      gasLimit,
			GasPrice: gasPrice,
			Data:     data,
		})
		signed, err := ks.SignTx(acct, tx, chainID)
		if err != nil {
			return fmt.Errorf("%s: sign tx role %d: %w", cmdName, role, err)
		}
		if err := client.SendTransaction(bg, signed); err != nil {
			return fmt.Errorf("%s: send tx role %d (%s): %w",
				cmdName, role, pqRegRoleNames[role], err)
		}
		fmt.Printf("Role %-8s tx sent: %s (nonce=%d)\n", pqRegRoleNames[role], signed.Hash().Hex(), nonce)
		nonce++

		// Wait for the receipt, for at most pqReceiptTimeout.
		receipt, err := waitMined(bg, client, signed.Hash(), pqReceiptInterval, pqReceiptTimeout)
		if err != nil {
			return fmt.Errorf("%s: wait receipt role %d: %w", cmdName, role, err)
		}
		if receipt.Status != types.ReceiptStatusSuccessful {
			return fmt.Errorf("%s: role %d tx %s reverted", cmdName, role, signed.Hash().Hex())
		}
		fmt.Printf("Role %-8s confirmed in block %d\n", pqRegRoleNames[role], receipt.BlockNumber.Uint64())
	}
	if dryRun {
		fmt.Println("\nDry run done. Rerun with --send to register.")
		return nil
	}

	// Run pq-check to confirm all three roles are MATCH in the target epoch.
	fmt.Println("\nRunning pq-check...")
	return pqCheckRegistry(client, validator, targetEpoch, pk)
}

// waitMined polls for the receipt of hash every interval until it exists, ctx ends or
// timeout passes. A transaction that was dropped from the pool never gets a receipt,
// so the wait is bounded and the error names the transaction.
func waitMined(ctx context.Context, client pqRegistryClient, hash common.Hash, interval, timeout time.Duration) (*types.Receipt, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var lastErr error
	for {
		r, err := client.TransactionReceipt(ctx, hash)
		if err == nil {
			return r, nil
		}
		lastErr = err
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("no receipt for %s after %s (the transaction may have been dropped or is still pending; last error: %v)",
				hash.Hex(), timeout, lastErr)
		case <-time.After(interval):
		}
	}
}

// pqDecodeHeader decodes the registry base slot into (algID, validFrom, validTo).
func pqDecodeHeader(h common.Hash) (algID, validFrom, validTo uint64) {
	v := new(big.Int).SetBytes(h[:])
	mask64 := new(big.Int).SetUint64(^uint64(0))
	validTo = new(big.Int).And(v, mask64).Uint64()
	validFrom = new(big.Int).And(new(big.Int).Rsh(v, 64), mask64).Uint64()
	algID = new(big.Int).Rsh(v, 128).Uint64()
	return
}

func pqCheck(ctx *cli.Context) error {
	validatorStr := ctx.String(pqRegisterValidatorFlag.Name)
	if validatorStr == "" {
		return fmt.Errorf("pq-check: --validator is required")
	}
	if !common.IsHexAddress(validatorStr) {
		return fmt.Errorf("pq-check: --validator %q is not a valid hex address", validatorStr)
	}
	validator := common.HexToAddress(validatorStr)
	epoch := ctx.Uint64(pqCheckEpochFlag.Name)

	rpcURL := ctx.String(pqCheckRPCFlag.Name)
	if rpcURL == "" {
		return fmt.Errorf("pq-check: --rpc is required")
	}

	pk, err := loadPQPublicKey(ctx)
	if err != nil {
		return err
	}
	client, err := ethclient.Dial(rpcURL)
	if err != nil {
		return fmt.Errorf("pq-check: dial %s: %w", rpcURL, err)
	}
	defer client.Close()
	return pqCheckRegistry(client, validator, epoch, pk)
}

// pqCheckRegistry prints, for each role, whether the registry holds pk for validator
// in epoch.
func pqCheckRegistry(client pqRegistryClient, validator common.Address, epoch uint64, pk []byte) error {
	localHash := hex.EncodeToString(crypto.Keccak256(pk))

	for _, role := range []uint64{pqRegRoleSeal, pqRegRoleVote, pqRegRoleTimeout} {
		name := pqRegRoleNames[role]
		found := false
		// Check record k=0 and k=1 (rotation support).
		for k := uint64(0); k <= 1; k++ {
			base := pqRegRecordSlot(validator, role, k)
			hdr, err := client.StorageAt(context.Background(), pqRoleRegistryAddr, base, nil)
			if err != nil {
				return fmt.Errorf("pq-check: StorageAt(role %s, k=%d): %w", name, k, err)
			}
			algID, validFrom, validTo := pqDecodeHeader(common.BytesToHash(hdr))
			if algID == 0 {
				continue // empty record
			}
			active := epoch >= validFrom && (validTo == 0 || epoch <= validTo)
			if !active {
				fmt.Printf("%-8s k=%d: registered (alg=%d epochs %d–%d) INACTIVE for epoch %d\n",
					name, k, algID, validFrom, validTo, epoch)
				found = true
				continue
			}
			// Read and verify key.
			const chunks = pqsig.MLDSA65PublicKeySize / 32
			regKey := make([]byte, 0, pqsig.MLDSA65PublicKeySize)
			for i := 0; i < chunks; i++ {
				chunkSlot := pqSlotInc(base, int64(i+1))
				data, err := client.StorageAt(context.Background(), pqRoleRegistryAddr, chunkSlot, nil)
				if err != nil {
					return fmt.Errorf("pq-check: StorageAt key chunk %d: %w", i, err)
				}
				regKey = append(regKey, data...)
			}
			if len(regKey) > pqsig.MLDSA65PublicKeySize {
				regKey = regKey[:pqsig.MLDSA65PublicKeySize]
			}
			regHash := hex.EncodeToString(crypto.Keccak256(regKey))
			match := "MATCH"
			if regHash != localHash {
				match = "MISMATCH (registry key differs from local keystore)"
			}
			fmt.Printf("%-8s k=%d: active alg=%d epochs %d– key-keccak256=%s %s\n",
				name, k, algID, validFrom, regHash[:16], match)
			found = true
		}
		if !found {
			fmt.Printf("%-8s      UNREGISTERED\n", name)
		}
	}
	return nil
}
