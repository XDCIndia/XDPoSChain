// Copyright (c) 2026 XDC Network

package core

import (
	"errors"
	"fmt"
	"math/big"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// ErrECDSAFrozen is a classical ECDSA transaction (types 0x00 to 0x04) under
// the WP v0.5 Stage 3/4 freeze.
var ErrECDSAFrozen = errors.New("classical ECDSA transaction frozen in post-quantum Stage 3/4")

// PQV05RefusesECDSA is the WP v0.5 Stage 3/4 freeze (xOneGo
// pkg/core/execution RefusesECDSAFrozen, xOneRS run_block admit check): with
// freeze, a transaction of type 0x00 to 0x04 is refused, except the 0x89 sign
// transaction of a candidate of the 0x88 contract (one with an owner) in
// view. A frame transaction (0x06) always passes. Blocks pass freeze from
// IsECDSAFreezeBlock (Stage 3/4 and pqEcdsaFreezeBlock), the pool from
// IsECDSAFreezePool (the stage alone).
func PQV05RefusesECDSA(cfg *params.ChainConfig, number *big.Int, view interface {
	GetState(common.Address, common.Hash) common.Hash
}, tx *types.Transaction, from common.Address, freeze bool) error {
	if !freeze || tx.Type() > types.SetCodeTxType {
		return nil
	}
	if routeTransaction(cfg, number, tx) == routeSign && view != nil &&
		view.GetState(common.MasternodeVotingSMCBinary, pqCandidateOwnerSlot(from)) != (common.Hash{}) {
		return nil
	}
	return fmt.Errorf("%w: %w: type 0x%02x from %s", ErrTxTypeNotSupported, ErrECDSAFrozen, tx.Type(), from)
}
