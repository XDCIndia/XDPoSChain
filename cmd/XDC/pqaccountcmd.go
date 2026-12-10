// Copyright (c) 2026 XDC Network
// XDC QNet 5051 PQ account sub-commands (#2290 step 2).
// Key bytes never appear in logs or command-line flags.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/XinFinOrg/XDPoSChain/accounts/pqkeystore"
	"github.com/XinFinOrg/XDPoSChain/cmd/utils"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/crypto/pqsig"
	"github.com/urfave/cli/v2"
)

// readPasswordFromFile reads the first line of path, trims line endings.
// Returns ("", false) when path is empty.
func readPasswordFromFile(path string) (string, bool) {
	if path == "" {
		return "", false
	}
	text, err := os.ReadFile(path)
	if err != nil {
		utils.Fatalf("Failed to read password file: %v", err)
	}
	lines := strings.Split(string(text), "\n")
	if len(lines) == 0 {
		return "", false
	}
	return strings.TrimRight(lines[0], "\r"), true
}

// pqSubcommands is appended to accountCommand.Subcommands in init().
var pqSubcommands = []*cli.Command{
	{
		Name:   "pq-keygen",
		Usage:  "Generate a new ML-DSA-65 PQ key and store it in the PQ keystore",
		Action: pqKeyGen,
		Flags: []cli.Flag{
			utils.DataDirFlag,
			utils.PasswordFileFlag,
			utils.LightKDFFlag,
		},
		Description: `
    geth account pq-keygen [--datadir <dir>] [--password <file>] [--lightkdf]

Generates a fresh ML-DSA-65 key and writes an xone-pq-1 keystore file to
<datadir>/pqkeystore/. The public key hash (keccak256 of the 1,952-byte key)
is printed. Use it to register the key in the 0x…5051 registry (step 4).

The password protects the stored seed. Use --password to supply it from a
file (non-interactive). Never pass the key seed or password on the command
line or in log output.`,
	},
	{
		Name:      "pq-inspect",
		Usage:     "Show algorithm name and public key hash of a PQ keystore file",
		ArgsUsage: "<keyfile>",
		Action:    pqInspect,
		Description: `
    geth account pq-inspect <keyfile>

Reads an xone-pq-1 PQ keystore file and prints the algorithm name and the
keccak256 hash of the public key. The file is not decrypted; no password is
required. The key bytes are not printed.`,
	},
}

func init() {
	accountCommand.Subcommands = append(accountCommand.Subcommands, pqSubcommands...)
}

// pqKeyDir returns the PQ keystore directory for the given datadir.
func pqKeyDir(ctx *cli.Context) string {
	datadir := utils.MakeDataDir(ctx)
	return filepath.Join(datadir, "pqkeystore")
}

func pqKeyGen(ctx *cli.Context) error {
	light := ctx.Bool(utils.LightKDFFlag.Name)

	password, ok := readPasswordFromFile(ctx.Path(utils.PasswordFileFlag.Name))
	if !ok {
		password = getPassPhrase("Your new PQ key is locked with a password. Please give a password. Do not forget this password.", true, 0, nil)
	}

	seed, pk, err := pqsig.MLDSA65GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("pq-keygen: %w", err)
	}

	keyjson, err := pqkeystore.Encrypt(0x0002, seed[:], pk, password, light)
	if err != nil {
		return fmt.Errorf("pq-keygen: %w", err)
	}

	dir := pqKeyDir(ctx)
	path := pqkeystore.KeyFilePath(dir, "seal", pk)
	if err := pqkeystore.WriteKeyFile(path, keyjson); err != nil {
		return fmt.Errorf("pq-keygen: %w", err)
	}

	pkHash := hex.EncodeToString(crypto.Keccak256(pk))
	fmt.Printf("PQ keystore written: %s\n", path)
	fmt.Printf("Public key hash:     %s\n", pkHash)
	return nil
}

func pqInspect(ctx *cli.Context) error {
	if ctx.NArg() < 1 {
		return fmt.Errorf("usage: geth account pq-inspect <keyfile>")
	}
	path := ctx.Args().First()
	keyjson, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("pq-inspect: %w", err)
	}
	name, pkHex, err := pqkeystore.Inspect(keyjson)
	if err != nil {
		return fmt.Errorf("pq-inspect: %w", err)
	}
	pk, err := hex.DecodeString(pkHex)
	if err != nil {
		return fmt.Errorf("pq-inspect: public_key: %w", err)
	}
	pkHash := hex.EncodeToString(crypto.Keccak256(pk))
	fmt.Printf("Algorithm:       %s\n", name)
	fmt.Printf("Public key hash: %s\n", pkHash)
	return nil
}
