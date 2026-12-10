// Copyright (c) 2026 XDC Network
// XDC QNet 5051 PQ registry sub-commands: pq-register and pq-check (#2290 step 4, #2299).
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
		Name:  "pq-register",
		Usage: "Build genesis storage slots to register ML-DSA-65 keys in the 0x...5051 registry",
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
			pqCheckRPCFlag,
		},
		Description: `
    geth account pq-register --validator <addr> --from-epoch <n> \
        [--pq.keyfile <file>] [--password <file>] \
        [--datadir <dir>] [--out <file>]

    geth account pq-register --send --validator <addr> --rpc <url> \
        [--pq.keyfile <file>] [--password <file>] [--datadir <dir>] \
        [--keystore <dir>]

Without --send: reads the ML-DSA-65 public key from the PQ keystore and prints
(or writes to --out) a JSON object of EVM storage slot key/value pairs for the
Seal (0), Vote (1) and Timeout (2) roles in the 0x...5051 registry. Merge into
genesis.json.

With --send: signs ML-DSA-65 proofs of possession for all three roles and sends
one register(role,key,pop) transaction each to the live registry. Each call uses
~7.1 M gas; at 625 gwei base fee that exceeds the default 1 XDC rpc.txfeecap.
The command re-checks targetEpoch() before each send and runs pq-check at the end.

Key bytes are not written to logs or command-line output.`,
	},
	{
		Name:  "pq-check",
		Usage: "Verify that ML-DSA-65 keys in the 0x...5051 registry match the local keystore",
		Action: pqCheck,
		Flags: []cli.Flag{
			utils.DataDirFlag,
			utils.PQKeyFileFlag,
			pqCheckRPCFlag,
			pqRegisterValidatorFlag,
			pqCheckEpochFlag,
		},
		Description: `
    geth account pq-check --validator <addr> --epoch <n> --rpc <url> \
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

	if ctx.Bool(pqSendFlag.Name) {
		return pqSendRegistrations(ctx, validator)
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

// pqReadTargetEpoch calls targetEpoch() on the registry and returns the result.
func pqReadTargetEpoch(ctx context.Context, client *ethclient.Client) (uint64, error) {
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

// pqSendRegistrations signs and sends register(role, key, pop) for roles 0-2.
// #2299: live-chain PQ role key registration from the validator keystore.
func pqSendRegistrations(ctx *cli.Context, validator common.Address) error {
	rpcURL := ctx.String(pqCheckRPCFlag.Name)
	if rpcURL == "" {
		return fmt.Errorf("pq-register --send: --rpc is required")
	}
	client, err := ethclient.Dial(rpcURL)
	if err != nil {
		return fmt.Errorf("pq-register --send: dial %s: %w", rpcURL, err)
	}
	defer client.Close()

	bg := context.Background()
	chainID, err := client.ChainID(bg)
	if err != nil {
		return fmt.Errorf("pq-register --send: get chainID: %w", err)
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
		return fmt.Errorf("pq-register --send: no PQ key found; use --pq.keyfile")
	}
	raw, err := os.ReadFile(pkPath)
	if err != nil {
		return fmt.Errorf("pq-register --send: read PQ key: %w", err)
	}
	password, ok := readPasswordFromFile(ctx.Path(utils.PasswordFileFlag.Name))
	if !ok {
		password = getPassPhrase("PQ key password", false, 0, nil)
	}
	dk, err := pqkeystore.Decrypt(raw, password)
	if err != nil {
		return fmt.Errorf("pq-register --send: decrypt PQ key: %w", err)
	}
	var seed [pqsig.MLDSA65SeedSize]byte
	copy(seed[:], dk.Seed)
	pk := dk.PublicKey
	pkHash := crypto.Keccak256Hash(pk)

	// Load validator ECDSA keystore for transaction signing.
	am := makeAccountManager(ctx)
	ksBackends := am.Backends(keystore.KeyStoreType)
	if len(ksBackends) == 0 {
		return fmt.Errorf("pq-register --send: no ECDSA keystore available")
	}
	ks := ksBackends[0].(*keystore.KeyStore)
	acct := accounts.Account{Address: validator}
	if err := ks.Unlock(acct, password); err != nil {
		return fmt.Errorf("pq-register --send: unlock validator account %s: %w", validator.Hex(), err)
	}
	defer ks.Lock(validator)

	nonce, err := client.PendingNonceAt(bg, validator)
	if err != nil {
		return fmt.Errorf("pq-register --send: get nonce: %w", err)
	}
	gasPrice, err := client.SuggestGasPrice(bg)
	if err != nil {
		return fmt.Errorf("pq-register --send: get gas price: %w", err)
	}
	// Gas per register() call is ~7.1 M. At 625 gwei that is ~4.5 XDC,
	// which exceeds the typical 1 XDC rpc.txfeecap. Warn explicitly.
	const gasLimit = uint64(7_500_000)
	txFee := new(big.Int).Mul(gasPrice, new(big.Int).SetUint64(gasLimit))
	xdcFee := new(big.Float).Quo(new(big.Float).SetInt(txFee), new(big.Float).SetInt(big.NewInt(1e18)))
	fmt.Printf("Gas price: %s gwei  Estimated fee per tx: %.4f XDC\n",
		new(big.Int).Div(gasPrice, big.NewInt(1e9)).String(), xdcFee)
	fmt.Println("NOTE: each register() uses ~7.1 M gas and may exceed your node's --rpc.txfeecap (default 1 XDC).")
	fmt.Println("      If the tx fails with 'tx fee exceeds cap', restart the node with a higher --rpc.txfeecap.")

	// Read initial targetEpoch — all three txs must land in the same epoch.
	targetEpoch, err := pqReadTargetEpoch(bg, client)
	if err != nil {
		return err
	}
	fmt.Printf("Target epoch: %d  Sending 3 register() transactions...\n", targetEpoch)

	for _, role := range []uint64{pqRegRoleSeal, pqRegRoleVote, pqRegRoleTimeout} {
		// Re-check target epoch before each send.
		te, err := pqReadTargetEpoch(bg, client)
		if err != nil {
			return err
		}
		if te != targetEpoch {
			return fmt.Errorf("pq-register --send: target epoch changed from %d to %d mid-send; restart", targetEpoch, te)
		}

		msg := pqBuildPopMsg(chainID.Uint64(), validator, role, targetEpoch, pkHash)
		sig, ok := pqsig.MLDSA65Sign(seed, msg)
		if !ok {
			return fmt.Errorf("pq-register --send: ML-DSA-65 sign failed for role %d", role)
		}

		data := pqRegisterCalldata(uint8(role), pk, sig)
		tx := types.NewTx(&types.LegacyTx{
			Nonce:    nonce,
			To:       &pqRoleRegistryAddr,
			Gas:      gasLimit,
			GasPrice: gasPrice,
			Data:     data,
		})
		signed, err := ks.SignTx(acct, tx, chainID)
		if err != nil {
			return fmt.Errorf("pq-register --send: sign tx role %d: %w", role, err)
		}
		if err := client.SendTransaction(bg, signed); err != nil {
			return fmt.Errorf("pq-register --send: send tx role %d (%s): %w",
				role, pqRegRoleNames[role], err)
		}
		fmt.Printf("Role %-8s tx sent: %s (nonce=%d)\n", pqRegRoleNames[role], signed.Hash().Hex(), nonce)
		nonce++

		// Wait for receipt.
		receipt, err := waitMined(bg, client, signed.Hash())
		if err != nil {
			return fmt.Errorf("pq-register --send: wait receipt role %d: %w", role, err)
		}
		if receipt.Status != types.ReceiptStatusSuccessful {
			return fmt.Errorf("pq-register --send: role %d tx %s reverted", role, signed.Hash().Hex())
		}
		fmt.Printf("Role %-8s confirmed in block %d\n", pqRegRoleNames[role], receipt.BlockNumber.Uint64())
	}

	// Run pq-check to confirm all three roles are MATCH.
	fmt.Println("\nRunning pq-check...")
	return pqCheck(ctx)
}

// waitMined polls for a transaction receipt with a simple backoff.
func waitMined(ctx context.Context, client *ethclient.Client, hash common.Hash) (*types.Receipt, error) {
	for {
		r, err := client.TransactionReceipt(ctx, hash)
		if err == nil {
			return r, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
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
	localHash := hex.EncodeToString(crypto.Keccak256(pk))

	client, err := ethclient.Dial(rpcURL)
	if err != nil {
		return fmt.Errorf("pq-check: dial %s: %w", rpcURL, err)
	}
	defer client.Close()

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
