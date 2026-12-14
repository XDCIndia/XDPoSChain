// Copyright (c) 2026 XDC Network
//
// xone-pq-2 key files. xone-pq-1 is still read and is not written by EncryptV2.
// MAC = keccak256(dk[32:64] || iv || ciphertext || "xone-pq-2" || u16be(id) || public_key).
// The MAC is checked before the secret is decrypted. The public key is then
// derived from the secret and compared with the file.

package pqkeystore

import (
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/crypto/pqsig"
	"github.com/google/uuid"
	"golang.org/x/crypto/scrypt"
)

const versionV2 = "xone-pq-2"

const (
	v2DKLen = 64
	v2MinN  = 1 << 12
	v2MaxN  = 1 << 18
)

// EncryptV2 writes an xone-pq-2 file for a storable signature id.
// secret is the 32-byte ML-DSA seed or the full SLH-DSA private key.
func EncryptV2(id uint16, secret, pk []byte, password string, light bool) ([]byte, error) {
	row, ok := storableRow(id)
	if !ok {
		return nil, fmt.Errorf("pqkeystore: algorithm id 0x%04x is not storable", id)
	}
	if len(secret) != secretLen(row) || len(pk) != row.PublicKeySize {
		return nil, errors.New("pqkeystore: secret or public key has wrong length")
	}
	derived, ok := pqsig.PublicFromSecret(id, secret)
	if !ok || subtle.ConstantTimeCompare(derived, pk) != 1 {
		return nil, errors.New("pqkeystore: public key does not match the secret")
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
	dk, err := scrypt.Key([]byte(password), salt, n, scryptR, scryptP, v2DKLen)
	if err != nil {
		return nil, fmt.Errorf("pqkeystore: scrypt: %w", err)
	}
	ct, err := aesCTR(dk[:32], secret, iv)
	if err != nil {
		return nil, fmt.Errorf("pqkeystore: encrypt: %w", err)
	}
	mac := macV2(dk[32:64], iv, ct, id, pk)
	f := pqKeyFile{
		Version:       versionV2,
		ID:            uuid.NewString(),
		Algorithm:     id,
		AlgorithmName: row.Name,
		PublicKey:     hex.EncodeToString(pk),
		Crypto: cryptoJSON{
			Cipher:       "aes-256-ctr",
			CipherText:   hex.EncodeToString(ct),
			CipherParams: cipherParamsJ{IV: hex.EncodeToString(iv)},
			KDF:          "scrypt",
			KDFParams: kdfParamsJ{
				DKLen: v2DKLen,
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

func decryptV2(f *pqKeyFile, password string) (*DecryptedKey, error) {
	row, ok := storableRow(f.Algorithm)
	if !ok {
		return nil, fmt.Errorf("pqkeystore: algorithm id 0x%04x is not storable", f.Algorithm)
	}
	if f.AlgorithmName != row.Name {
		return nil, errors.New("pqkeystore: algorithm id and name disagree")
	}
	if f.Crypto.KDF != "scrypt" || f.Crypto.Cipher != "aes-256-ctr" {
		return nil, errors.New("pqkeystore: unsupported kdf or cipher")
	}
	kp := f.Crypto.KDFParams
	if kp.N < v2MinN || kp.N > v2MaxN || kp.DKLen != v2DKLen || kp.R != scryptR || kp.P != scryptP {
		return nil, errors.New("pqkeystore: kdf parameters out of range")
	}
	salt, err := hex.DecodeString(kp.Salt)
	if err != nil || len(salt) != 32 {
		return nil, errors.New("pqkeystore: salt")
	}
	iv, err := hex.DecodeString(f.Crypto.CipherParams.IV)
	if err != nil || len(iv) != 16 {
		return nil, errors.New("pqkeystore: iv")
	}
	ct, err := hex.DecodeString(f.Crypto.CipherText)
	if err != nil {
		return nil, errors.New("pqkeystore: ciphertext")
	}
	pk, err := hex.DecodeString(f.PublicKey)
	if err != nil || len(pk) != row.PublicKeySize || len(ct) != secretLen(row) {
		return nil, errors.New("pqkeystore: secret or public key length")
	}
	storedMAC, err := hex.DecodeString(f.Crypto.MAC)
	if err != nil {
		return nil, errors.New("pqkeystore: mac")
	}
	dk, err := scrypt.Key([]byte(password), salt, kp.N, kp.R, kp.P, kp.DKLen)
	if err != nil {
		return nil, fmt.Errorf("pqkeystore: scrypt: %w", err)
	}
	mac := macV2(dk[32:64], iv, ct, f.Algorithm, pk)
	if subtle.ConstantTimeCompare(mac, storedMAC) != 1 {
		return nil, errors.New("pqkeystore: could not decrypt key with given password")
	}
	secret, err := aesCTR(dk[:32], ct, iv)
	if err != nil {
		return nil, fmt.Errorf("pqkeystore: decrypt: %w", err)
	}
	derived, ok := pqsig.PublicFromSecret(f.Algorithm, secret)
	if !ok || subtle.ConstantTimeCompare(derived, pk) != 1 {
		return nil, errors.New("pqkeystore: public key does not match the secret")
	}
	return &DecryptedKey{Algorithm: f.Algorithm, PublicKey: pk, Seed: secret}, nil
}

func storableRow(id uint16) (pqsig.Row, bool) {
	row, ok := pqsig.Lookup(id)
	if !ok || row.Stateful || !row.Account {
		return pqsig.Row{}, false
	}
	switch row.Family {
	case pqsig.FamilyMLDSA, pqsig.FamilySLHDSA:
		return row, true
	default:
		return pqsig.Row{}, false
	}
}

func secretLen(row pqsig.Row) int {
	if row.Family == pqsig.FamilyMLDSA {
		return 32
	}
	return row.SLHSecretSize
}

func macV2(dkMAC, iv, ct []byte, algorithm uint16, pk []byte) []byte {
	var alg [2]byte
	binaryPut(alg[:], algorithm)
	msg := make([]byte, 0, len(dkMAC)+len(iv)+len(ct)+len(versionV2)+2+len(pk))
	msg = append(msg, dkMAC...)
	msg = append(msg, iv...)
	msg = append(msg, ct...)
	msg = append(msg, versionV2...)
	msg = append(msg, alg[:]...)
	msg = append(msg, pk...)
	return crypto.Keccak256(msg)
}

func binaryPut(dst []byte, v uint16) {
	dst[0] = byte(v >> 8)
	dst[1] = byte(v)
}
