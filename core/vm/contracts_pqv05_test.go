// Copyright (c) 2026 XDC Network

package vm

import (
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/holiman/uint256"
)

// loadPQV05Config reads the chain config of a network's own genesis file
// (core/testdata/pqv05, copied from the network's nodes).
func loadPQV05Config(t *testing.T, chain string) *params.ChainConfig {
	t.Helper()
	data, err := os.ReadFile("../testdata/pqv05/genesis-" + chain + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var g struct {
		Config *params.ChainConfig `json:"config"`
	}
	if err := json.Unmarshal(data, &g); err != nil {
		t.Fatal(err)
	}
	return g.Config
}

type pqV05Net struct {
	chain                                            string
	pq, restricted, measured, extMeasured, freezeBlk int64
}

var pqV05Nets = []pqV05Net{
	{"5150", 540, 720, 1260, 1440, 2880},
	{"5051", 5400, 7200, 12600, 14400, 28800},
}

func rulesAt(c *params.ChainConfig, n int64) params.Rules { return c.Rules(big.NewInt(n)) }

func TestPQV05RowsLoad(t *testing.T) {
	for _, net := range pqV05Nets {
		c := loadPQV05Config(t, net.chain)
		if !c.IsPQV05Chain() || c.PQVerifyBlock.Int64() != net.pq || c.PQMeasuredGasBlock.Int64() != net.measured ||
			c.PQExtendedMeasuredGasBlock.Int64() != net.extMeasured || c.RestrictedEcrecoverBlock.Int64() != net.restricted ||
			c.PQEcdsaFreezeBlock.Int64() != net.freezeBlk || c.PQRegistryV2UpgradeBlock.Int64() != net.pq {
			t.Fatalf("%s: rows not loaded: %+v", net.chain, c.PQV05Rows)
		}
		if p := c.PQV05EquivocationPolicy; p == nil || p.Penalty != "exclude" || p.ActivationBlock.Cmp(c.PQConsensusBlock) != 0 {
			t.Fatalf("%s: equivocation policy %+v", net.chain, p)
		}
		clone := c.Clone()
		if !clone.Equal(c) || clone.PQMeasuredGasBlock == c.PQMeasuredGasBlock {
			t.Fatalf("%s: clone is not a deep equal copy", net.chain)
		}
		clone.PQMeasuredGasBlock = big.NewInt(1)
		if clone.Equal(c) {
			t.Fatalf("%s: Equal ignores a v0.5 row", net.chain)
		}
		out, err := json.Marshal(c)
		if err != nil || !strings.Contains(string(out), `"pqMeasuredGasBlock":`+strconv.FormatInt(net.measured, 10)) {
			t.Fatalf("%s: marshal drops the rows: %v", net.chain, err)
		}
	}
}

func TestPQV05PrecompileBoundaries(t *testing.T) {
	slh128f := pqVerifyInput(0x000b, make([]byte, 32), make([]byte, 32), make([]byte, 17088))
	lean := pqVerifyInput(0x0006, make([]byte, 32), make([]byte, 32), make([]byte, 2404))
	for _, net := range pqV05Nets {
		c := loadPQV05Config(t, net.chain)
		// pqBlock = pqFixedVerifyBlock = pqVerifyBlock = pqVerifyExtendedBlock
		for _, n := range []int64{net.pq - 1, net.pq, net.pq + 1} {
			set := activePrecompiledContracts(rulesAt(c, n))
			on := n >= net.pq
			_, generic := set[pqGenericVerifyAddr].(*pqGenericVerify)
			_, ml44 := set[pqV05MLDSA44Addr].(*pqFixedVerify)
			_, ml87 := set[pqFixedMLDSA87Addr].(*pqFixedVerify)
			_, ml65 := set[pqMLDSA65Addr]
			_, slh := set[pqSLHDSA128sAddr]
			if generic != on || ml44 != on || ml87 != on || ml65 != on || slh != on {
				t.Fatalf("%s@%d: generic %v 0x0114 %v 0x0026 %v 0x0113 %v 0x0115 %v, want %v", net.chain, n, generic, ml44, ml87, ml65, slh, on)
			}
			if _, fixed44 := set[pqGenericVerifyAddr].(*pqFixedVerify); fixed44 {
				t.Fatalf("%s@%d: 0x0101 is the lab fixed ML-DSA-44 verifier", net.chain, n)
			}
			if len(ActivePrecompiles(rulesAt(c, n))) != len(set) {
				t.Fatalf("%s@%d: warm set and set differ", net.chain, n)
			}
		}
		for _, n := range []int64{net.measured - 1, net.measured, net.measured + 1} {
			set := activePrecompiledContracts(rulesAt(c, n))
			want65, want115, wantLean := uint64(16000), uint64(60000), uint64(25000)
			if n >= net.measured {
				want65, want115, wantLean = 20000, 105000, 5000
			}
			if g := set[pqMLDSA65Addr].RequiredGas(make([]byte, 1952+3309+32)); g != want65+6 {
				t.Fatalf("%s@%d: 0x0113 gas %d", net.chain, n, g)
			}
			if g := set[pqSLHDSA128sAddr].RequiredGas(make([]byte, 32+7856+32)); g != want115+6 {
				t.Fatalf("%s@%d: 0x0115 gas %d", net.chain, n, g)
			}
			if g := set[pqGenericVerifyAddr].RequiredGas(lean); g != wantLean+6 {
				t.Fatalf("%s@%d: 0x0101 leanXMSS gas %d", net.chain, n, g)
			}
			if g := set[pqFixedMLDSA87Addr].RequiredGas(nil); g != 30000 {
				t.Fatalf("%s@%d: 0x0026 gas %d", net.chain, n, g)
			}
			if g := set[pqV05MLDSA44Addr].RequiredGas(nil); g != 13000 {
				t.Fatalf("%s@%d: 0x0114 gas %d", net.chain, n, g)
			}
		}
		for _, n := range []int64{net.extMeasured - 1, net.extMeasured, net.extMeasured + 1} {
			set := activePrecompiledContracts(rulesAt(c, n))
			want := uint64(170000)
			if n >= net.extMeasured {
				want = 300000
			}
			if g := set[pqGenericVerifyAddr].RequiredGas(slh128f); g != want+6 {
				t.Fatalf("%s@%d: 0x0101 SLH-DSA-SHA2-128f gas %d, want %d", net.chain, n, g, want+6)
			}
		}
		for _, n := range []int64{net.restricted - 1, net.restricted, net.restricted + 1} {
			if got := rulesAt(c, n).IsRestrictedEcrecover; got != (n >= net.restricted) {
				t.Fatalf("%s@%d: restricted ECRECOVER %v", net.chain, n, got)
			}
		}
	}
}

func TestPQV05LabChainsKeepTheirSet(t *testing.T) {
	// A lab chain with pqTxBlock and pqFixedVerifyBlock and no v0.5 row keeps
	// the fixed ML-DSA-44 verifier at 0x0101 and has no 0x0114.
	lab := params.Rules{ChainId: big.NewInt(5052), IsOsaka: true, IsPQBlock: true, IsPQTx: true, IsPQFixedVerify: true}
	set := activePrecompiledContracts(lab)
	if _, ok := set[pqGenericVerifyAddr].(*pqFixedVerify); !ok {
		t.Fatal("lab 0x0101 changed")
	}
	if _, ok := set[pqV05MLDSA44Addr]; ok {
		t.Fatal("lab chain got 0x0114")
	}
	if g := set[pqMLDSA65Addr].RequiredGas(make([]byte, 1952+3309)); g != 16000 {
		t.Fatalf("lab 0x0113 gas %d", g)
	}
}

// pqVerifyInput is abi.encode(uint256 id, bytes pk, bytes msg, bytes sig).
func pqVerifyInput(id uint16, pk, msg, sig []byte) []byte {
	word := func(v int) []byte { return common.LeftPadBytes(big.NewInt(int64(v)).Bytes(), 32) }
	tail := func(b []byte) []byte { return append(word(len(b)), common.RightPadBytes(b, (len(b)+31)/32*32)...) }
	tpk, tmsg, tsig := tail(pk), tail(msg), tail(sig)
	out := append(word(int(id)), word(128)...)
	out = append(out, word(128+len(tpk))...)
	out = append(out, word(128+len(tpk)+len(tmsg))...)
	return append(append(append(out, tpk...), tmsg...), tsig...)
}

// TestPQV05Campaign runs the 23 eth_call vectors of the 5051 live validation
// campaign (xOneGo pkg/precompile/pq/testdata/campaign.tsv, sha256
// bcd68cf5...): each valid input returns 1 and its tampered input 0 in the
// set of 5051 past pqExtendedMeasuredGasBlock.
func TestPQV05Campaign(t *testing.T) {
	data, err := os.ReadFile("testdata/pq_campaign_5051.tsv")
	if err != nil {
		t.Fatal(err)
	}
	c := loadPQV05Config(t, "5051")
	set := activePrecompiledContracts(rulesAt(c, 40000))
	n := 0
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		raw, _ := hex.DecodeString(f[1])
		p, ok := set[common.BytesToAddress(raw)]
		if !ok {
			t.Fatalf("%s: no precompile at %s", f[0], f[1])
		}
		input, _ := hex.DecodeString(f[2])
		at, _ := strconv.Atoi(f[3])
		out, err := p.Run(input)
		if err != nil || out[31] != 1 {
			t.Errorf("%s at %s: valid input gives %x %v", f[0], f[1], out, err)
		}
		bad := append([]byte{}, input...)
		bad[at] ^= 1
		if out, _ := p.Run(bad); out[31] != 0 {
			t.Errorf("%s at %s: tampered input verifies", f[0], f[1])
		}
		n++
	}
	if n != 23 {
		t.Fatalf("%d vectors, want 23", n)
	}
}

func TestPQVerifyABIRejects(t *testing.T) {
	g := &pqGenericVerify{}
	good := pqVerifyInput(0x0008, make([]byte, 1312), make([]byte, 32), make([]byte, 2420))
	if g.RequiredGas(good) != 13000+6 {
		t.Fatalf("ML-DSA-44 gas %d", g.RequiredGas(good))
	}
	for name, in := range map[string][]byte{
		"empty":    nil,
		"short":    good[:127],
		"high id":  append([]byte{1}, good[1:]...),
		"unknown":  pqVerifyInput(0x0007, nil, nil, nil),
		"extended": pqVerifyInput(0x0009, make([]byte, 897), nil, make([]byte, 666)),
		"oversize": pqVerifyInput(0x0002, make([]byte, 24*1024), nil, nil),
		"padding":  append(append([]byte{}, good[:len(good)-1]...), 1),
	} {
		if g.RequiredGas(in) != pqRejectGas {
			t.Errorf("%s: gas %d", name, g.RequiredGas(in))
		}
		if out, err := g.Run(in); err != nil || out[31] != 0 {
			t.Errorf("%s: %x %v", name, out, err)
		}
	}
}

func TestPQV05RestrictedEcrecover(t *testing.T) {
	key, _ := crypto.GenerateKey()
	signer := crypto.PubkeyToAddress(key.PublicKey)
	hash := crypto.Keccak256([]byte("msg"))
	sig, _ := crypto.Sign(hash, key)
	input := make([]byte, 128)
	copy(input, hash)
	input[63] = sig[64] + 27
	copy(input[64:], sig[:64])

	c := loadPQV05Config(t, "5150")
	run := func(n int64, code []byte, warm bool) ([]byte, uint64, error) {
		statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
		if code != nil {
			statedb.SetCode(signer, code)
		}
		if warm {
			statedb.AddAddressToAccessList(signer)
		}
		ctx := BlockContext{
			CanTransfer: func(StateDB, common.Address, *uint256.Int) bool { return true },
			Transfer:    func(StateDB, common.Address, common.Address, *uint256.Int) {},
			BlockNumber: big.NewInt(n),
		}
		evm := NewEVM(ctx, statedb, nil, c, Config{})
		out, left, err := RunPrecompiledContract(evm, &ecrecover{}, input, 10_000, nil)
		return out, 10_000 - left, err
	}
	want := common.LeftPadBytes(signer.Bytes(), 32)
	if out, gas, err := run(719, []byte{0x60}, false); err != nil || gas != 3000 || string(out) != string(want) {
		t.Fatalf("719: %x %d %v", out, gas, err)
	}
	for _, n := range []int64{720, 721} {
		if out, gas, err := run(n, nil, false); err != nil || gas != 3000+2600+100 || string(out) != string(want) {
			t.Fatalf("%d EOA cold: %x %d %v", n, out, gas, err)
		}
		if out, gas, err := run(n, nil, true); err != nil || gas != 3000+200 || string(out) != string(want) {
			t.Fatalf("%d EOA warm: %x %d %v", n, out, gas, err)
		}
		if out, _, err := run(n, []byte{0x60, 0x00}, false); err != nil || len(out) != 0 {
			t.Fatalf("%d contract: %x %v", n, out, err)
		}
		if out, _, err := run(n, types.AddressToDelegation(common.Address{1}), false); err != nil || string(out) != string(want) {
			t.Fatalf("%d 7702 delegation: %x %v", n, out, err)
		}
		if out, _, err := run(n, types.AddressToRetiredDelegation(common.Address{1}), false); err != nil || len(out) != 0 {
			t.Fatalf("%d retired 0xef0101: %x %v", n, out, err)
		}
	}
	// Out of gas after the recovery: all gas spent.
	statedb, _ := state.New(types.EmptyRootHash, state.NewDatabase(rawdb.NewMemoryDatabase()))
	evm := NewEVM(BlockContext{BlockNumber: big.NewInt(720)}, statedb, nil, c, Config{})
	if _, left, err := RunPrecompiledContract(evm, &ecrecover{}, input, 3000+2699, nil); err != ErrOutOfGas || left != 0 {
		t.Fatalf("short gas: left %d %v", left, err)
	}
}
