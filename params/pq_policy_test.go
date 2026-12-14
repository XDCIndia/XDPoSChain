// Copyright (c) 2026 XDC Network

package params

import (
	"encoding/json"
	"math/big"
	"strings"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
)

func TestPQPolicyAcceptsNetworkRows(t *testing.T) {
	raws := []string{
		`{"version":1,"consensus":{"pair":"ecdsa+mldsa65","mode":"hybrid","aggregate":"none"},"accounts":{"schemes":[8],"mode":"hybrid"},"minCategory":2,"activation":{"registration":1800,"hybrid":3600,"pqOnly":null}}`,
		`{"version":1,"consensus":{"pair":"ecdsa+mldsa87","mode":"hybrid","aggregate":"none"},"accounts":{"schemes":[3],"mode":"hybrid"},"minCategory":5,"activation":{"registration":null,"hybrid":null}}`,
		`{"version":1,"consensus":{"pair":"ecdsa+mldsa65","mode":"hybrid","aggregate":"none"},"accounts":{"schemes":[4],"mode":"hybrid"},"minCategory":1,"activation":{}}`,
		`{"version":1,"consensus":{"pair":"ecdsa+mldsa65","mode":"hybrid","aggregate":"none"},"accounts":{"schemes":[4,11,12,13,14,15,16,17,18,19,20,21],"mode":"hybrid"},"minCategory":1,"activation":{}}`,
	}
	for _, raw := range raws {
		var p PQPolicy
		if err := json.Unmarshal([]byte(raw), &p); err != nil {
			t.Fatalf("unmarshal: %v\n%s", err, raw)
		}
		if err := p.validate(); err != nil {
			t.Fatalf("validate: %v\n%s", err, raw)
		}
	}
}

func TestPQPolicyRefusesBadRows(t *testing.T) {
	cases := []string{
		`{"version":1,"consensus":{"pair":"ecdsa+falcon512","mode":"hybrid","aggregate":"none"},"accounts":{"schemes":[9],"mode":"hybrid"},"minCategory":1,"activation":{}}`,
		`{"version":1,"consensus":{"pair":"ecdsa+mldsa65","mode":"hybrid","aggregate":"none"},"accounts":{"schemes":[8],"mode":"hybrid"},"minCategory":5,"activation":{}}`,
		`{"version":1,"consensus":{"pair":"ecdsa+mldsa65","mode":"hybrid","aggregate":"none"},"accounts":{"schemes":[6],"mode":"hybrid"},"minCategory":0,"activation":{}}`,
		`{"version":1,"consensus":{"pair":"ecdsa+mldsa65","mode":"pq","aggregate":"none"},"accounts":{"schemes":[2],"mode":"hybrid"},"minCategory":1,"activation":{"pqOnly":1}}`,
		`{"version":2,"consensus":{"pair":"ecdsa+mldsa65","mode":"hybrid","aggregate":"none"},"accounts":{"schemes":[2],"mode":"hybrid"},"minCategory":1,"activation":{}}`,
		`{"version":1,"consensus":{"pair":"ecdsa+mldsa65","mode":"hybrid","aggregate":"none"},"accounts":{"schemes":[2],"mode":"hybrid"},"minCategory":1,"activation":{},"extra":true}`,
	}
	for _, raw := range cases {
		var p PQPolicy
		err := json.Unmarshal([]byte(raw), &p)
		if err == nil {
			err = p.validate()
		}
		if err == nil {
			t.Fatalf("accepted bad policy %s", raw)
		}
	}
}

func TestPQPolicyHashIgnoresKeyOrder(t *testing.T) {
	a := `{"activation":{"hybrid":3600,"registration":1800},"accounts":{"mode":"hybrid","schemes":[4,8]},"consensus":{"aggregate":"none","mode":"hybrid","pair":"ecdsa+mldsa65"},"minCategory":1,"version":1}`
	b := `{"version":1,"minCategory":1,"consensus":{"pair":"ecdsa+mldsa65","aggregate":"none","mode":"hybrid"},"accounts":{"schemes":[8,4],"mode":"hybrid"},"activation":{"registration":1800,"hybrid":3600,"pqOnly":null}}`
	var pa, pb PQPolicy
	if err := json.Unmarshal([]byte(a), &pa); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(b), &pb); err != nil {
		t.Fatal(err)
	}
	// Scheme order is part of equality of the object, but the hash sorts ids.
	if pa.Hash() != pb.Hash() {
		t.Fatalf("hash %x != %x", pa.Hash(), pb.Hash())
	}
	if pa.Hash() == (common.Hash{}) {
		t.Fatal("empty hash")
	}
}

func TestPQRowsValidation(t *testing.T) {
	base := qnet5051Config(t)
	if err := base.CheckConfigForkOrder(); err != nil {
		t.Fatal(err)
	}
	withTx := base.Clone()
	withTx.PQTxBlock = big.NewInt(1802)
	reg := uint64(1800)
	hyb := uint64(3600)
	withTx.XonePQPolicy = &PQPolicy{
		Version:     1,
		Consensus:   PQConsensusPolicy{Pair: "ecdsa+mldsa65", Mode: "hybrid", Aggregate: "none"},
		Accounts:    PQAccountsPolicy{Schemes: schemeIDList{8}, Mode: "hybrid"},
		MinCategory: 2,
		Activation:  PQActivation{Registration: &reg, Hybrid: &hyb},
	}
	if err := withTx.CheckConfigForkOrder(); err != nil {
		t.Fatal(err)
	}
	if !withTx.AccountSchemeAllowed(8) || withTx.AccountSchemeAllowed(3) {
		t.Fatal("account scheme gate")
	}
	if withTx.ConsensusAlg() != 2 {
		t.Fatal("pair")
	}
	early := withTx.Clone()
	early.PQTxBlock = big.NewInt(1801)
	if err := early.CheckConfigForkOrder(); err == nil || !strings.Contains(err.Error(), "pqTxBlock") {
		t.Fatalf("pqTxBlock not after pqBlock: %v", err)
	}
	fixed := withTx.Clone()
	fixed.PQFixedVerifyBlock = big.NewInt(1800)
	if err := fixed.CheckConfigForkOrder(); err == nil {
		t.Fatal("fixed verify before pqTxBlock")
	}
	forbidden := withTx.Clone()
	forbidden.ChainID = big.NewInt(50)
	if err := forbidden.CheckConfigForkOrder(); err == nil || !strings.Contains(err.Error(), "chain id") {
		t.Fatalf("chain 50 PQ row: %v", err)
	}
	backup := withTx.Clone()
	backup.PQBackupSwitchBlock = big.NewInt(5400)
	if err := backup.CheckConfigForkOrder(); err != nil {
		t.Fatal(err)
	}
	if alg := (&ChainConfig{XonePQPolicy: &PQPolicy{Consensus: PQConsensusPolicy{Pair: "ecdsa+mldsa87"}}}).ConsensusAlg(); alg != 3 {
		t.Fatalf("87 pair alg %d", alg)
	}
}

func TestFrameFeeRule(t *testing.T) {
	cfg := qnet5051Config(t)
	bogota := uint64(1)
	cfg.BogotaTime = &bogota
	cfg.XDCFrameFeeRule = "burn"
	if err := cfg.CheckConfigForkOrder(); err != nil {
		t.Fatal(err)
	}
	if cfg.FrameFeeCoinbase() {
		t.Fatal("burn rule")
	}
	cfg.XDCFrameFeeRule = ""
	if !cfg.FrameFeeCoinbase() {
		t.Fatal("absent rule is coinbase")
	}
	cfg.XDCFrameFeeRule = "burn"
	cfg.BogotaTime = nil
	if err := cfg.CheckConfigForkOrder(); err == nil {
		t.Fatal("fee rule without bogotaTime")
	}
	forbidden := qnet5051Config(t)
	forbidden.ChainID = big.NewInt(51)
	forbidden.BogotaTime = &bogota
	if err := forbidden.CheckConfigForkOrder(); err == nil || !strings.Contains(err.Error(), "chain id") {
		t.Fatalf("bogota on chain 51: %v", err)
	}
}
