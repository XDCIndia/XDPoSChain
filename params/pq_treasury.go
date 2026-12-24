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

// PQTreasuryFund is one entry of the pqDevnetTreasuryFunds list: at Block,
// before the first transaction and after the single row, Amount wei move from
// From to To (devnet only). Its JSON form is an object with exactly the
// lowercase fields block (a JSON integer), from, to and amount (as
// pqDevnetTreasuryFundAmount).
type PQTreasuryFund struct {
	Block    uint64
	From, To common.Address
	Amount   *big.Int
}

var pqTreasuryFundFields = []string{"block", "from", "to", "amount"}

func (f *PQTreasuryFund) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil || raw == nil {
		return fmt.Errorf("invalid pqDevnetTreasuryFunds entry %s: not an object", data)
	}
	if len(raw) != len(pqTreasuryFundFields) {
		return fmt.Errorf("invalid pqDevnetTreasuryFunds entry %s: want exactly the fields %v", data, pqTreasuryFundFields)
	}
	for _, k := range pqTreasuryFundFields {
		v, ok := raw[k]
		if !ok || string(v) == "null" {
			return fmt.Errorf("invalid pqDevnetTreasuryFunds entry %s: missing %s", data, k)
		}
	}
	var amount PQFundAmount
	if err := json.Unmarshal(raw["block"], &f.Block); err != nil {
		return fmt.Errorf("invalid pqDevnetTreasuryFunds block %s", raw["block"])
	}
	if err := json.Unmarshal(raw["from"], &f.From); err != nil {
		return fmt.Errorf("invalid pqDevnetTreasuryFunds from %s", raw["from"])
	}
	if err := json.Unmarshal(raw["to"], &f.To); err != nil {
		return fmt.Errorf("invalid pqDevnetTreasuryFunds to %s", raw["to"])
	}
	if err := json.Unmarshal(raw["amount"], &amount); err != nil {
		return err
	}
	f.Amount = new(big.Int).Set(&amount.Int)
	return nil
}

func (f PQTreasuryFund) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]any{"block": f.Block, "from": f.From, "to": f.To, "amount": f.Amount.String()})
}

// PQDevnetTreasuryFundsAt returns the pqDevnetTreasuryFunds entries of block
// num (at most one: the blocks are strictly increasing).
func (c *ChainConfig) PQDevnetTreasuryFundsAt(num *big.Int) []PQTreasuryFund {
	if c == nil || num == nil || !num.IsUint64() {
		return nil
	}
	var out []PQTreasuryFund
	for _, f := range c.PQDevnetTreasuryFunds {
		if f.Block == num.Uint64() {
			out = append(out, f)
		}
	}
	return out
}

// validatePQDevnetTreasuryFunds applies the reference rules of the list:
// every block >= 1 and strictly increasing, from != to, a non-zero amount.
func (c *ChainConfig) validatePQDevnetTreasuryFunds() error {
	var prev uint64
	for i, f := range c.PQDevnetTreasuryFunds {
		switch {
		case f.Block == 0:
			return fmt.Errorf("invalid chain config: pqDevnetTreasuryFunds[%d] block 0 (must be >= 1)", i)
		case i > 0 && f.Block <= prev:
			return fmt.Errorf("invalid chain config: pqDevnetTreasuryFunds[%d] block %d is not above %d", i, f.Block, prev)
		case f.From == f.To:
			return fmt.Errorf("invalid chain config: pqDevnetTreasuryFunds[%d] from and to are the same address", i)
		case f.Amount == nil || f.Amount.Sign() <= 0:
			return fmt.Errorf("invalid chain config: pqDevnetTreasuryFunds[%d] amount must be > 0", i)
		}
		prev = f.Block
	}
	return nil
}

func clonePQTreasuryFunds(l []PQTreasuryFund) []PQTreasuryFund {
	if l == nil {
		return nil
	}
	out := make([]PQTreasuryFund, len(l))
	for i, f := range l {
		out[i] = f
		out[i].Amount = new(big.Int).Set(f.Amount)
	}
	return out
}

func pqTreasuryFundsEqual(a, b []PQTreasuryFund) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Block != b[i].Block || a[i].From != b[i].From || a[i].To != b[i].To || a[i].Amount.Cmp(b[i].Amount) != 0 {
			return false
		}
	}
	return true
}
