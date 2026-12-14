// Copyright (c) 2026 XDC Network

package pqkeystore

import (
	"encoding/binary"

	"golang.org/x/crypto/sha3"
)

// DeriveMaterial is KMAC256(key = root, data = u16be(id) || u32be(index),
// L = outLen bytes, S = "xone-pq-key-v1"). The published vectors use 64 bytes.
func DeriveMaterial(root []byte, id uint16, index uint32, outLen int) []byte {
	var data [6]byte
	binary.BigEndian.PutUint16(data[:2], id)
	binary.BigEndian.PutUint32(data[2:], index)
	return kmac256(root, data[:], outLen, "xone-pq-key-v1")
}

// kmac256 is NIST SP 800-185 KMAC256. outLen is in bytes.
func kmac256(key, data []byte, outLen int, custom string) []byte {
	const rate = 136
	msg := bytepad(encodeString(key), rate)
	msg = append(msg, data...)
	msg = append(msg, rightEncode(uint64(outLen*8))...)
	h := sha3.NewCShake256([]byte("KMAC"), []byte(custom))
	_, _ = h.Write(msg)
	out := make([]byte, outLen)
	_, _ = h.Read(out)
	return out
}

func encodeString(s []byte) []byte {
	out := leftEncode(uint64(len(s) * 8))
	return append(out, s...)
}

func bytepad(x []byte, w int) []byte {
	z := append(leftEncode(uint64(w)), x...)
	if rem := len(z) % w; rem != 0 {
		z = append(z, make([]byte, w-rem)...)
	}
	return z
}

func leftEncode(x uint64) []byte {
	b := encodeBE(x)
	return append([]byte{byte(len(b))}, b...)
}

func rightEncode(x uint64) []byte {
	b := encodeBE(x)
	return append(b, byte(len(b)))
}

func encodeBE(x uint64) []byte {
	if x == 0 {
		return []byte{0}
	}
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], x)
	i := 0
	for i < 8 && buf[i] == 0 {
		i++
	}
	return append([]byte(nil), buf[i:]...)
}
