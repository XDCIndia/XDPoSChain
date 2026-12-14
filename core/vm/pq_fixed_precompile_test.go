// Copyright (c) 2026 XDC Network

package vm

import (
	"crypto/rand"
	"slices"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/crypto/pqsig"
	"github.com/XinFinOrg/XDPoSChain/params"
)

func TestFixedPQPrecompilesStayOffWithoutTheRow(t *testing.T) {
	off := params.Rules{IsPQBlock: true, IsPQTx: true}
	set := activePrecompiledContracts(off)
	if _, ok := set[pqFixedMLDSA87Addr]; ok {
		t.Fatal("0x0026 active without pqFixedVerifyBlock")
	}
	if _, ok := set[pqFixedMLDSA44Addr]; ok {
		t.Fatal("0x0101 active without pqFixedVerifyBlock")
	}
	if slices.Contains(ActivePrecompiles(off), pqFixedMLDSA87Addr) || slices.Contains(ActivePrecompiles(off), pqFixedMLDSA44Addr) {
		t.Fatal("warm set lists a fixed verifier without the row")
	}

	on := params.Rules{IsPQBlock: true, IsPQTx: true, IsPQFixedVerify: true}
	set = activePrecompiledContracts(on)
	if _, ok := set[pqFixedMLDSA87Addr]; !ok {
		t.Fatal("0x0026 missing")
	}
	if _, ok := set[pqFixedMLDSA44Addr]; !ok {
		t.Fatal("0x0101 missing")
	}
	warm := ActivePrecompiles(on)
	if !slices.Contains(warm, pqFixedMLDSA87Addr) || !slices.Contains(warm, pqFixedMLDSA44Addr) {
		t.Fatal("warm set missing a fixed verifier")
	}
	if _, ok := set[common.BytesToAddress([]byte{0x01, 0x13})]; !ok {
		t.Fatal("0x0113 dropped when the fixed verifiers turn on")
	}
}

func TestFixedPQPrecompileGasAndLayout(t *testing.T) {
	m87 := pqFixedMLDSA87()
	m44 := pqFixedMLDSA44()
	if m87.RequiredGas(nil) != 30000 || m87.total != 7251 {
		t.Fatalf("87 gas %d len %d", m87.RequiredGas(nil), m87.total)
	}
	if m44.RequiredGas(nil) != 13000 || m44.total != 3764 {
		t.Fatalf("44 gas %d len %d", m44.RequiredGas(nil), m44.total)
	}
	for _, p := range []*pqFixedVerify{m87, m44} {
		short := make([]byte, p.total-1)
		out, err := p.Run(short)
		if err != nil || out[31] != 0 {
			t.Fatalf("short input out %x err %v", out, err)
		}
		wrong := make([]byte, p.total)
		out, err = p.Run(wrong)
		if err != nil || out[31] != 0 {
			t.Fatalf("zero input out %x err %v", out, err)
		}
	}

	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil {
		t.Fatal(err)
	}
	msg := bytesRepeat(32, 0x11)
	check := func(p *pqFixedVerify, id uint16) {
		t.Helper()
		pk := pqsig.PublicKeyMLDSA(id, seed[:])
		sig, ok := pqsig.SignMLDSA(id, seed[:], msg)
		if !ok {
			t.Fatalf("%04x sign", id)
		}
		input := make([]byte, p.total)
		copy(input[p.msgAt:], msg)
		copy(input[p.sigAt:], sig)
		copy(input[p.pkAt:], pk)
		out, err := p.Run(input)
		if err != nil || out[31] != 1 {
			t.Fatalf("%04x verify out %x err %v", id, out, err)
		}
		input[p.msgAt] ^= 1
		out, err = p.Run(input)
		if err != nil || out[31] != 0 {
			t.Fatalf("%04x bad message out %x err %v", id, out, err)
		}
	}
	check(m87, pqsig.AlgMLDSA87)
	check(m44, pqsig.AlgMLDSA44)
}

func bytesRepeat(n int, b byte) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}
