package params

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"github.com/XinFinOrg/XDPoSChain/common"
)

// PQFundAmount is the wei amount of the pqDevnetTreasuryFund row. Its JSON form is
// a decimal string, a 0x hex string or an integer of at most 64 bits, as the
// reference (xOneRS xone-chainspec, parse_pq_devnet_treasury_fund) reads it.
type PQFundAmount struct{ big.Int }

var maxUint256 = new(big.Int).Sub(new(big.Int).Lsh(common.Big1, 256), common.Big1)

func (a *PQFundAmount) UnmarshalJSON(data []byte) error {
	var v any
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return err
	}
	ok := false
	switch t := v.(type) {
	case json.Number:
		if u, err := strconv.ParseUint(t.String(), 10, 64); err == nil {
			a.SetUint64(u)
			ok = true
		}
	case string:
		h, isHex := strings.CutPrefix(t, "0x")
		if !isHex {
			h, isHex = strings.CutPrefix(t, "0X")
		}
		base := 10
		if isHex {
			base = 16
		}
		if h != "" && !strings.HasPrefix(h, "+") && !strings.HasPrefix(h, "-") {
			_, ok = a.SetString(h, base)
			ok = ok && a.Cmp(maxUint256) <= 0
		}
	}
	if !ok {
		return fmt.Errorf("invalid pqDevnetTreasuryFundAmount %s", data)
	}
	return nil
}

func (a *PQFundAmount) MarshalJSON() ([]byte, error) { return json.Marshal(a.String()) }

func (a *PQFundAmount) clone() *PQFundAmount {
	if a == nil {
		return nil
	}
	c := new(PQFundAmount)
	c.Set(&a.Int)
	return c
}

func cloneAddress(a *common.Address) *common.Address {
	if a == nil {
		return nil
	}
	c := *a
	return &c
}

// PQDevnetTreasuryFund returns the transfer of the pqDevnetTreasuryFundBlock row
// at num, or ok=false.
func (c *ChainConfig) PQDevnetTreasuryFund(num *big.Int) (from, to common.Address, amount *big.Int, ok bool) {
	if c == nil || num == nil || c.PQDevnetTreasuryFundBlock == nil || c.PQDevnetTreasuryFundBlock.Cmp(num) != 0 ||
		c.PQDevnetTreasuryFundFrom == nil || c.PQDevnetTreasuryFundTo == nil || c.PQDevnetTreasuryFundAmount == nil {
		return common.Address{}, common.Address{}, nil, false
	}
	return *c.PQDevnetTreasuryFundFrom, *c.PQDevnetTreasuryFundTo, &c.PQDevnetTreasuryFundAmount.Int, true
}

// validatePQDevnetTreasuryFund applies the reference rules: the three
// parameters are required with the block and refused without it; from and to
// differ; the amount is not zero.
func (c *ChainConfig) validatePQDevnetTreasuryFund() error {
	given := c.PQDevnetTreasuryFundFrom != nil || c.PQDevnetTreasuryFundTo != nil || c.PQDevnetTreasuryFundAmount != nil
	if c.PQDevnetTreasuryFundBlock == nil {
		if given {
			return errors.New("invalid chain config: pqDevnetTreasuryFundBlock missing, but a pqDevnetTreasuryFund transfer parameter is set")
		}
		return nil
	}
	switch {
	case c.PQDevnetTreasuryFundFrom == nil:
		return errors.New("invalid chain config: pqDevnetTreasuryFundFrom missing (required with pqDevnetTreasuryFundBlock)")
	case c.PQDevnetTreasuryFundTo == nil:
		return errors.New("invalid chain config: pqDevnetTreasuryFundTo missing (required with pqDevnetTreasuryFundBlock)")
	case *c.PQDevnetTreasuryFundFrom == *c.PQDevnetTreasuryFundTo:
		return errors.New("invalid chain config: pqDevnetTreasuryFundTo is the same address as pqDevnetTreasuryFundFrom")
	case c.PQDevnetTreasuryFundAmount == nil:
		return errors.New("invalid chain config: pqDevnetTreasuryFundAmount missing (required with pqDevnetTreasuryFundBlock)")
	case c.PQDevnetTreasuryFundAmount.Sign() == 0:
		return errors.New("invalid chain config: pqDevnetTreasuryFundAmount 0 (must be > 0)")
	}
	return nil
}

func pqFundEqual(a, b *ChainConfig) bool {
	addrEq := func(x, y *common.Address) bool { return (x == nil) == (y == nil) && (x == nil || *x == *y) }
	x, y := a.PQDevnetTreasuryFundAmount, b.PQDevnetTreasuryFundAmount
	return addrEq(a.PQDevnetTreasuryFundFrom, b.PQDevnetTreasuryFundFrom) && addrEq(a.PQDevnetTreasuryFundTo, b.PQDevnetTreasuryFundTo) &&
		(x == nil) == (y == nil) && (x == nil || x.Cmp(&y.Int) == 0)
}
