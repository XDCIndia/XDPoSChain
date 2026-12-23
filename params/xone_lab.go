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
	return name == "TIPTRC21FeeBlock" && (IsXOneLabChainID(c.ChainID) || IsXOneFalcon1024LabChainID(c.ChainID))
}

// xoneFalcon1024LabChainID is the Falcon-1024 profile lab chain (ecdsa+falcon1024,
// genesis from xone network init --upgrades private-latest --switch-block 900,
// the schedule of 5052 to 5059). It shares only the fork order exemption above:
// it is not an IsXOneLabChainID chain, so the 5051 to 5059 rules (frame
// transactions, Bogota pricing) do not apply to it.
const xoneFalcon1024LabChainID = 5061

// IsXOneFalcon1024LabChainID reports whether chainID is the Falcon-1024 lab chain.
func IsXOneFalcon1024LabChainID(chainID *big.Int) bool {
	return chainID != nil && chainID.IsUint64() && chainID.Uint64() == xoneFalcon1024LabChainID
}

// xonePQV06ChainID is the WP v0.6 post-quantum network 5150. It is not a lab
// chain: only the frame transaction gate, which sees no chain config, names it
// by id; every other rule keys on its v0.5 rows (IsPQV05Chain).
const xonePQV06ChainID = 5150

// IsXOnePQV06ChainID reports whether chainID is the WP v0.6 network 5150.
func IsXOnePQV06ChainID(chainID *big.Int) bool {
	return chainID != nil && chainID.IsUint64() && chainID.Uint64() == xonePQV06ChainID
}
