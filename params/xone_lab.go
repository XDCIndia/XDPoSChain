package params

import "math/big"

// The xOne signature networks are lab chains: 5051 (QNet) and 5052 to 5059.
// Their genesis files come from the xOne fleet and keep the fork numbers of the
// live chains, so a client that follows them has to accept those numbers as they
// are. Nothing here applies to any other chain id: mainnet (50), Apothem (51) and
// every other custom network keep the strict fork order.
const (
	xoneLabChainIDFirst = 5051
	xoneLabChainIDLast  = 5059
)

// IsXOneLabChainID reports whether chainID is one of the xOne signature lab
// networks, 5051 to 5059.
func IsXOneLabChainID(chainID *big.Int) bool {
	if chainID == nil || !chainID.IsUint64() {
		return false
	}
	id := chainID.Uint64()
	return id >= xoneLabChainIDFirst && id <= xoneLabChainIDLast
}

// xoneLabForkOrderExempt reports whether the linear fork order scan skips the
// named fork for this chain. The lab genesis files schedule the standard forks
// (Constantinople, Petersburg, Istanbul) at block 600 but TIPTRC21FeeBlock at 400,
// because the live lab chains were started that way. The fork is still held to
// the rest of the XDC order: it may not precede TIPXDCXCancellationFeeBlock and it
// may not follow Gas50xBlock (the special-case rule).
func (c *ChainConfig) xoneLabForkOrderExempt(name string) bool {
	return name == "TIPTRC21FeeBlock" && IsXOneLabChainID(c.ChainID)
}
