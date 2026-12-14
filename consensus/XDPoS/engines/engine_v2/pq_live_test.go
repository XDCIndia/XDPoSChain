// Copyright (c) 2026 XDC Network

package engine_v2

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/hexutil"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto/pqsig"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// liveSeal is one header whose hybrid seal was checked against the role-key
// registry of a public network.
type liveSeal struct {
	Chain   uint64        `json:"chain"`
	Alg     uint16        `json:"alg"`
	Genesis common.Hash   `json:"genesis"`
	Header  *types.Header `json:"header"`
	Key     hexutil.Bytes `json:"key"`
}

func TestLiveHybridSeals(t *testing.T) {
	seals := loadLiveSeals(t)
	if len(seals) < 4 {
		t.Fatalf("have %d seals, want at least one each for 5056, 5057, 5058 and 5059", len(seals))
	}
	seen := map[uint64]bool{}
	for _, s := range seals {
		seen[s.Chain] = true
		msg := hybridMessage("xone/seal-v2", s.Alg, s.Chain, s.Genesis, sigHash(s.Header).Bytes())
		keys := map[common.Address][]byte{s.Header.Coinbase: s.Key}
		row, ok := pqsig.Lookup(s.Alg)
		if !ok {
			t.Fatalf("chain %d unknown alg %d", s.Chain, s.Alg)
		}
		who, err := hybridSignerAlg("seal", s.Header.Validator, sigHash(s.Header), msg, keys, s.Alg, 65+row.SignatureSize)
		if err != nil {
			t.Fatalf("chain %d block %s: %v", s.Chain, s.Header.Number, err)
		}
		if who != s.Header.Coinbase {
			t.Fatalf("chain %d signer %s coinbase %s", s.Chain, who.Hex(), s.Header.Coinbase.Hex())
		}
		bad := append([]byte(nil), s.Header.Validator...)
		bad[len(bad)-1] ^= 1
		if _, err := hybridSignerAlg("seal", bad, sigHash(s.Header), msg, keys, s.Alg, 65+row.SignatureSize); err == nil {
			t.Fatalf("chain %d accepted a flipped seal", s.Chain)
		}
		// The policy accessor must name the same algorithm the fixture used.
		cfg := &params.ChainConfig{ChainID: new(big.Int).SetUint64(s.Chain)}
		if s.Alg == pqsig.AlgMLDSA87 {
			cfg.XonePQPolicy = &params.PQPolicy{Consensus: params.PQConsensusPolicy{Pair: "ecdsa+mldsa87"}}
		}
		if got := cfg.ConsensusAlg(); got != s.Alg {
			t.Fatalf("chain %d consensus alg %d, fixture %d", s.Chain, got, s.Alg)
		}
	}
	for _, id := range []uint64{5056, 5057, 5058, 5059} {
		if !seen[id] {
			t.Fatalf("missing chain %d", id)
		}
	}
}

func loadLiveSeals(t *testing.T) []liveSeal {
	t.Helper()
	path := filepath.Join("testdata", "live-seals.json")
	if os.Getenv("PQ_LIVE") == "1" {
		seals, err := fetchLiveSeals()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.MarshalIndent(seals, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		return seals
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var seals []liveSeal
	if err := json.Unmarshal(raw, &seals); err != nil {
		t.Fatal(err)
	}
	return seals
}

func fetchLiveSeals() ([]liveSeal, error) {
	client := &http.Client{Timeout: 40 * time.Second}
	type job struct {
		chain uint64
		block uint64
		alg   uint16
	}
	jobs := []job{
		{5056, 2700, pqsig.AlgMLDSA65},
		{5057, 2700, pqsig.AlgMLDSA87},
		{5058, 2700, pqsig.AlgMLDSA65},
		{5059, 2700, pqsig.AlgMLDSA65},
	}
	var out []liveSeal
	for _, job := range jobs {
		header, err := rpcHeader(client, job.chain, job.block)
		if err != nil {
			return nil, err
		}
		genesis, err := rpcHeader(client, job.chain, 0)
		if err != nil {
			return nil, err
		}
		key, err := rpcRoleKey(client, job.chain, header.Coinbase, pqRoleSeal, job.alg, "latest")
		if err != nil {
			return nil, fmt.Errorf("chain %d: %w", job.chain, err)
		}
		out = append(out, liveSeal{
			Chain:   job.chain,
			Alg:     job.alg,
			Genesis: genesis.Hash(),
			Header:  header,
			Key:     key,
		})
	}
	return out, nil
}

func rpcHeader(client *http.Client, chain, number uint64) (*types.Header, error) {
	var header types.Header
	if err := rpcCall(client, chain, "eth_getBlockByNumber", []any{hexutil.EncodeUint64(number), false}, &header); err != nil {
		return nil, fmt.Errorf("chain %d block %d: %w", chain, number, err)
	}
	if header.Number == nil {
		return nil, fmt.Errorf("chain %d block %d: empty header", chain, number)
	}
	return &header, nil
}

func rpcRoleKey(client *http.Client, chain uint64, validator common.Address, role uint64, alg uint16, block string) ([]byte, error) {
	row, ok := pqsig.Lookup(alg)
	if !ok {
		return nil, fmt.Errorf("alg %d", alg)
	}
	for k := uint64(0); k < 2; k++ {
		base := pqRecordSlot(validator, role, k)
		var head common.Hash
		if err := rpcCall(client, chain, "eth_getStorageAt", []any{pqRoleRegistry, base, block}, &head); err != nil {
			return nil, err
		}
		if head == (common.Hash{}) {
			continue
		}
		gotAlg := binary.BigEndian.Uint16(head[14:16])
		if gotAlg != alg {
			continue
		}
		key := make([]byte, 0, row.PublicKeySize)
		baseN := new(big.Int).SetBytes(base[:])
		for i := 0; i < row.KeyWords(); i++ {
			slot := common.BigToHash(new(big.Int).Add(baseN, big.NewInt(int64(1+i))))
			var word common.Hash
			if err := rpcCall(client, chain, "eth_getStorageAt", []any{pqRoleRegistry, slot, block}, &word); err != nil {
				return nil, err
			}
			key = append(key, word[:]...)
		}
		return key[:row.PublicKeySize], nil
	}
	return nil, fmt.Errorf("no %s seal key for %s", row.Name, validator.Hex())
}

func rpcCall(client *http.Client, chain uint64, method string, params []any, out any) error {
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  method,
		"params":  params,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, fmt.Sprintf("https://rpc.xone.sh/%d", chain), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("content-type", "application/json")
	req.Header.Set("user-agent", "curl/8.0")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	var envelope struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return fmt.Errorf("%s: %w", method, err)
	}
	if envelope.Error != nil {
		return fmt.Errorf("%s: %s", method, envelope.Error.Message)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(envelope.Result, out); err != nil {
		return fmt.Errorf("%s decode: %w", method, err)
	}
	return nil
}
