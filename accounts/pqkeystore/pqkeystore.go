// Copyright (c) 2026 XDC Network
// XDC QNet 5051 PQ keystore: xone-pq-1 format compatible with xOneRS
// crates/xone-signer/src/pq_keystore.rs (#2290 step 2).
//
// The file is not an EIP-55 v3 keystore: `version` is "xone-pq-1" (a
// string), so the v3 reader rejects it. The MAC binds version, algorithm id
// and public key so a re-labelled file fails to open. KDF and cipher are
// those of v3 (scrypt, AES-128-CTR), not weakened.
//
// MAC = keccak256(dk[16:32] || ciphertext || "xone-pq-1" || algorithm(u16 BE) || public_key)
package pqkeystore

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/XinFinOrg/XDPoSChain/crypto"
	"golang.org/x/crypto/scrypt"
)

// version is the fixed version string of this format.
const version = "xone-pq-1"

// algorithm names and sizes (seed, public key) for the reserved PQ ids.
// Only ML-DSA-65 (id 2) is active on chain 5051, but the format supports all
// storable ids (matching xOneRS pq_keystore.rs).
var algNames = map[uint16]string{
	0x0002: "ML-DSA-65",
	0x0003: "ML-DSA-87",
	0x0004: "SLH-DSA-SHA2-128s",
	0x0005: "ML-KEM-768",
}

// algSizes returns (seedLen, pkLen) for id, or false when id is not storable.
func algSizes(id uint16) (seedLen, pkLen int, ok bool) {
	switch id {
	case 0x0002:
		return 32, 1952, true
	case 0x0003:
		return 32, 2592, true
	case 0x0004:
		return 64, 32, true
	case 0x0005:
		return 64, 1184, true
	}
	return 0, 0, false
}

// KDF parameters.  Standard matches the existing keystore's StandardScryptN.
// Light matches xOneRS Kdf::Light (n=4096, p=1).
const (
	StandardN = 1 << 18 // 262144
	LightN    = 1 << 12 // 4096
	scryptR   = 8
	scryptP   = 1
	dkLen     = 32
)

type cryptoJSON struct {
	Cipher       string        `json:"cipher"`
	CipherText   string        `json:"ciphertext"`
	CipherParams cipherParamsJ `json:"cipherparams"`
	KDF          string        `json:"kdf"`
	KDFParams    kdfParamsJ    `json:"kdfparams"`
	MAC          string        `json:"mac"`
}

type cipherParamsJ struct {
	IV string `json:"iv"`
}

type kdfParamsJ struct {
	DKLen int    `json:"dklen"`
	N     int    `json:"n"`
	R     int    `json:"r"`
	P     int    `json:"p"`
	Salt  string `json:"salt"`
}

type pqKeyFile struct {
	Version       string     `json:"version"`
	ID            string     `json:"id,omitempty"`
	Algorithm     uint16     `json:"algorithm"`
	AlgorithmName string     `json:"algorithm_name"`
	PublicKey     string     `json:"public_key"`
	Crypto        cryptoJSON `json:"crypto"`
}

// computeMAC matches xOneRS: keccak256(dk[16:32] || ciphertext || version || algorithm(u16 BE) || public_key).
func computeMAC(dkMACHalf, ct []byte, algorithm uint16, pk []byte) []byte {
	var alg [2]byte
	binary.BigEndian.PutUint16(alg[:], algorithm)
	// assemble in one allocation
	msg := make([]byte, 0, 16+len(ct)+len(version)+2+len(pk))
	msg = append(msg, dkMACHalf...)
	msg = append(msg, ct...)
	msg = append(msg, []byte(version)...)
	msg = append(msg, alg[:]...)
	msg = append(msg, pk...)
	return crypto.Keccak256(msg)
}

func aesCTR(key, data, iv []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(data))
	cipher.NewCTR(block, iv).XORKeyStream(out, data)
	return out, nil
}

func readRandom(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return nil, fmt.Errorf("crypto/rand read: %w", err)
	}
	return b, nil
}

// Encrypt stores seed of PQ algorithm id with its public key pk, encrypted
// under password with scrypt. light selects the lighter KDF parameters.
// The output JSON matches xOneRS xone-pq-1 format.
func Encrypt(id uint16, seed, pk []byte, password string, light bool) ([]byte, error) {
	name, ok := algNames[id]
	if !ok {
		return nil, fmt.Errorf("pqkeystore: algorithm id 0x%04x is not storable", id)
	}
	seedLen, pkLen, _ := algSizes(id)
	if len(seed) != seedLen || len(pk) != pkLen {
		return nil, errors.New("pqkeystore: seed or public key has wrong length")
	}

	n := StandardN
	if light {
		n = LightN
	}
	salt, err := readRandom(32)
	if err != nil {
		return nil, err
	}
	iv, err := readRandom(16)
	if err != nil {
		return nil, err
	}
	dk, err := scrypt.Key([]byte(password), salt, n, scryptR, scryptP, dkLen)
	if err != nil {
		return nil, fmt.Errorf("pqkeystore: scrypt: %w", err)
	}
	ct, err := aesCTR(dk[:16], seed, iv)
	if err != nil {
		return nil, fmt.Errorf("pqkeystore: encrypt: %w", err)
	}
	mac := computeMAC(dk[16:32], ct, id, pk)

	f := pqKeyFile{
		Version:       version,
		Algorithm:     id,
		AlgorithmName: name,
		PublicKey:     hex.EncodeToString(pk),
		Crypto: cryptoJSON{
			Cipher:       "aes-128-ctr",
			CipherText:   hex.EncodeToString(ct),
			CipherParams: cipherParamsJ{IV: hex.EncodeToString(iv)},
			KDF:          "scrypt",
			KDFParams: kdfParamsJ{
				DKLen: dkLen,
				N:     n,
				R:     scryptR,
				P:     scryptP,
				Salt:  hex.EncodeToString(salt),
			},
			MAC: hex.EncodeToString(mac),
		},
	}
	return json.MarshalIndent(f, "", "  ")
}

// DecryptedKey holds the decrypted contents of a PQ keystore file.
type DecryptedKey struct {
	Algorithm uint16
	PublicKey []byte
	Seed      []byte // zero-out after use
}

// Decrypt reads an xone-pq-1 PQ keystore file and returns the decrypted key.
// The KDF runs first (scrypt); the MAC is verified against the KDF output
// before the seed is decrypted. A wrong password is detected at the MAC check.
func Decrypt(keyjson []byte, password string) (*DecryptedKey, error) {
	var f pqKeyFile
	if err := json.Unmarshal(keyjson, &f); err != nil {
		return nil, fmt.Errorf("pqkeystore: %w", err)
	}
	if f.Version == versionV2 {
		return decryptV2(&f, password)
	}
	if f.Version != version {
		return nil, fmt.Errorf("pqkeystore: version %q is not %q", f.Version, version)
	}
	name, ok := algNames[f.Algorithm]
	if !ok {
		return nil, fmt.Errorf("pqkeystore: unknown algorithm id 0x%04x", f.Algorithm)
	}
	if f.AlgorithmName != name {
		return nil, fmt.Errorf("pqkeystore: algorithm id and name disagree")
	}
	seedLen, pkLen, _ := algSizes(f.Algorithm)
	if f.Crypto.KDF != "scrypt" {
		return nil, fmt.Errorf("pqkeystore: unsupported KDF %q", f.Crypto.KDF)
	}
	if f.Crypto.Cipher != "aes-128-ctr" {
		return nil, fmt.Errorf("pqkeystore: unsupported cipher %q", f.Crypto.Cipher)
	}
	salt, err := hex.DecodeString(f.Crypto.KDFParams.Salt)
	if err != nil {
		return nil, fmt.Errorf("pqkeystore: salt: %w", err)
	}
	iv, err := hex.DecodeString(f.Crypto.CipherParams.IV)
	if err != nil {
		return nil, fmt.Errorf("pqkeystore: iv: %w", err)
	}
	ct, err := hex.DecodeString(f.Crypto.CipherText)
	if err != nil {
		return nil, fmt.Errorf("pqkeystore: ciphertext: %w", err)
	}
	pk, err := hex.DecodeString(f.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("pqkeystore: public_key: %w", err)
	}
	storedMAC, err := hex.DecodeString(f.Crypto.MAC)
	if err != nil {
		return nil, fmt.Errorf("pqkeystore: mac: %w", err)
	}
	// Length checks before the KDF (cheap).
	if len(ct) != seedLen {
		return nil, errors.New("pqkeystore: PQ secret or public key length")
	}
	if len(pk) != pkLen {
		return nil, errors.New("pqkeystore: PQ secret or public key length")
	}

	kp := f.Crypto.KDFParams
	dk, err := scrypt.Key([]byte(password), salt, kp.N, kp.R, kp.P, kp.DKLen)
	if err != nil {
		return nil, fmt.Errorf("pqkeystore: scrypt: %w", err)
	}

	mac := computeMAC(dk[16:32], ct, f.Algorithm, pk)
	if subtle.ConstantTimeCompare(mac, storedMAC) != 1 {
		return nil, errors.New("pqkeystore: could not decrypt key with given password")
	}
	seed, err := aesCTR(dk[:16], ct, iv)
	if err != nil {
		return nil, fmt.Errorf("pqkeystore: decrypt: %w", err)
	}
	return &DecryptedKey{Algorithm: f.Algorithm, PublicKey: pk, Seed: seed}, nil
}

// Inspect returns the algorithm name and public key (hex) from a PQ keystore
// file without decrypting it. No password is required.
func Inspect(keyjson []byte) (algorithmName, publicKeyHex string, err error) {
	var f pqKeyFile
	if err := json.Unmarshal(keyjson, &f); err != nil {
		return "", "", fmt.Errorf("pqkeystore: %w", err)
	}
	if f.Version != version && f.Version != versionV2 {
		return "", "", fmt.Errorf("pqkeystore: version %q is not %q", f.Version, version)
	}
	if _, ok := algNames[f.Algorithm]; !ok {
		if _, ok := storableRow(f.Algorithm); !ok {
			return "", "", fmt.Errorf("pqkeystore: unknown algorithm id 0x%04x", f.Algorithm)
		}
	}
	return f.AlgorithmName, f.PublicKey, nil
}

// KeyFilePath returns the conventional path for a PQ keystore file for the
// given role in keyDir: UTC--<timestamp>--pq-<role>-<pubkeyHash>.json.
func KeyFilePath(keyDir, role string, pk []byte) string {
	hash := hex.EncodeToString(crypto.Keccak256(pk))[:16]
	ts := time.Now().UTC().Format("2006-01-02T15-04-05")
	name := fmt.Sprintf("UTC--%s--pq-%s-%s.json", ts, role, hash)
	return filepath.Join(keyDir, name)
}

// WriteKeyFile writes keyjson to path atomically (write temp, rename).
func WriteKeyFile(path string, keyjson []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".pqkeystore-")
	if err != nil {
		return err
	}
	if _, err := f.Write(keyjson); err != nil {
		f.Close()
		os.Remove(f.Name())
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(f.Name())
		return err
	}
	if err := os.Chmod(f.Name(), 0600); err != nil {
		os.Remove(f.Name())
		return err
	}
	return os.Rename(f.Name(), path)
}
