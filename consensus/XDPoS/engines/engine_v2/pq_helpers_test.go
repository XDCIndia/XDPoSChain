// Copyright (c) 2026 XDC Network
// Helpers of the PQ tests.

package engine_v2

import (
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// pqRoleSignTx is registry role 3 of the 5051 format; no engine code reads it, the
// tests only check that it is unregistered.
const pqRoleSignTx = 3

// newIsolated returns an engine for chainConfig on db that the test owns.
func newIsolated(chainConfig *params.ChainConfig, db ethdb.Database, minePeriodCh chan int, newRoundCh chan types.Round) *XDPoS_v2 {
	x, err := New(chainConfig, db, minePeriodCh, newRoundCh)
	if err != nil {
		panic(err)
	}
	return x
}
