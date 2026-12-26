package core

import (
	stdsha256 "crypto/sha256"
	"encoding/binary"
	stdmath "math"
	"math/big"
	"sort"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/params"
)

// chainConfigDigestVersion identifies the canonical semantic encoding used by
// hashChainConfigSemantic. Bump this when the encoding changes, and update the
// pinned digest expectations in core/chainconfig_equal_test.go at the same time.
// The digest is computed in-process for each comparison and is never persisted
// or exchanged, so the version byte has no cross-version path to fall back from:
// a mixed version pair can only arise when a test injects its own encoder.
const chainConfigDigestVersion byte = 6

func defaultHashChainConfigSemanticVersioned(cfg *params.ChainConfig) (byte, [32]byte) {
	return chainConfigDigestVersion, hashChainConfigSemantic(cfg)
}

func defaultChainConfigSemanticEqual(a, b *params.ChainConfig) bool {
	return a.Equal(b)
}

// chainConfigJSONEqual compares two chain configs, using the semantic digest
// fast path before falling back to field-level semantic comparison.
func chainConfigJSONEqual(a, b *params.ChainConfig) (bool, error) {
	return chainConfigJSONEqualWith(a, b, defaultHashChainConfigSemanticVersioned, defaultChainConfigSemanticEqual)
}

// chainConfigJSONEqualWith exists for focused tests around digest/fallback behavior.
func chainConfigJSONEqualWith(a, b *params.ChainConfig, hashSemanticVersioned func(*params.ChainConfig) (byte, [32]byte), semanticEqual func(*params.ChainConfig, *params.ChainConfig) bool) (bool, error) {
	if a == b {
		return true, nil
	}
	if a == nil || b == nil {
		return a == nil && b == nil, nil
	}
	if fastEqual, ok := fastChainConfigJSONEqual(a, b, hashSemanticVersioned); ok {
		if !fastEqual {
			return false, nil
		}
		return semanticEqual(a, b), nil
	}
	return semanticEqual(a, b), nil
}

// fastChainConfigJSONEqual returns semantic equality and whether no fallback is needed.
func fastChainConfigJSONEqual(a, b *params.ChainConfig, hashSemanticVersioned func(*params.ChainConfig) (byte, [32]byte)) (bool, bool) {
	if a == b {
		return true, true
	}
	if a == nil || b == nil {
		return a == nil && b == nil, true
	}
	if !equalBigInt(a.ChainID, b.ChainID) {
		return false, true
	}
	if !equalChainConfigForkFields(a, b) {
		return false, true
	}
	aVersion, aDigest := hashSemanticVersioned(a)
	bVersion, bDigest := hashSemanticVersioned(b)
	if aVersion != bVersion {
		return false, false
	}
	return aDigest == bDigest, true
}

// equalChainConfigForkFields reports whether all fork activation blocks match.
func equalChainConfigForkFields(a, b *params.ChainConfig) bool {
	if a == nil || b == nil {
		return a == b
	}
	equal := true
	params.ForEachChainConfigForkBlockPair(a, b, func(_ string, aValue, bValue *big.Int) {
		if equal && !equalBigInt(aValue, bValue) {
			equal = false
		}
	})
	return equal
}

// hashChainConfigSemantic hashes the semantic contents of cfg into a stable digest.
func hashChainConfigSemantic(cfg *params.ChainConfig) [32]byte {
	var digest chainConfigDigest
	digest.reset()
	digest.writeChainConfig(cfg)
	return digest.sum()
}

type chainConfigDigest struct {
	buf       []byte
	bootstrap [2048]byte
	tmp32     [32]byte
}

// reset prepares the encoder for a fresh semantic config hash without pooling.
func (d *chainConfigDigest) reset() {
	d.buf = d.bootstrap[:0]
}

// sum returns the SHA-256 digest of the encoded config buffer.
func (d *chainConfigDigest) sum() [32]byte {
	return stdsha256.Sum256(d.buf)
}

// writeChainConfig appends cfg to the digest buffer in canonical field order.
func (d *chainConfigDigest) writeChainConfig(cfg *params.ChainConfig) {
	d.writeByte(chainConfigDigestVersion)
	if !d.writeNilMarker(cfg == nil) {
		return
	}
	d.writeBigInt(cfg.ChainID)
	wroteDAOForkSupport := false
	params.ForEachChainConfigForkBlock(cfg, func(name string, value *big.Int) {
		if !wroteDAOForkSupport && name == "EIP150Block" {
			d.writeBool(cfg.DAOForkSupport)
			wroteDAOForkSupport = true
		}
		d.writeBigInt(value)
	})
	if !wroteDAOForkSupport {
		d.writeBool(cfg.DAOForkSupport)
	}
	params.ForEachChainConfigXDCSystemContract(cfg, func(_ string, value common.Address) {
		d.writeAddress(value)
	})
	d.writeBool(cfg.Ethash != nil)
	d.writeClique(cfg.Clique)
	d.writeXDPoS(cfg.XDPoS)
	d.writePQPolicy(cfg.XonePQPolicy)
	d.writePQProfile(cfg.XonePQProfileLab)
	d.writeOptionalUint64(cfg.BogotaTime)
	d.writeString(cfg.XDCFrameFeeRule)
	if p := cfg.PQV05EquivocationPolicy; d.writeNilMarker(p == nil) {
		d.writeBigInt(p.ActivationBlock)
		d.writeString(p.Penalty)
		d.writeBool(p.RetireKeyOrDefault())
	}
	for _, a := range []*common.Address{cfg.PQDevnetTreasuryFundFrom, cfg.PQDevnetTreasuryFundTo} {
		if d.writeNilMarker(a == nil) {
			d.writeAddress(*a)
		}
	}
	if a := cfg.PQDevnetTreasuryFundAmount; d.writeNilMarker(a == nil) {
		d.writeBigInt(&a.Int)
	}
	// written only when set, so a config without the list keeps its digest
	if len(cfg.PQDevnetTreasuryFunds) > 0 {
		d.writeUint64(uint64(len(cfg.PQDevnetTreasuryFunds)))
	}
	for _, f := range cfg.PQDevnetTreasuryFunds {
		d.writeUint64(f.Block)
		d.writeAddress(f.From)
		d.writeAddress(f.To)
		d.writeBigInt(f.Amount)
	}
}

func (d *chainConfigDigest) writePQPolicy(p *params.PQPolicy) {
	if !d.writeNilMarker(p == nil) {
		return
	}
	d.writeUint64(p.Version)
	d.writeString(p.Consensus.Pair)
	d.writeString(p.Consensus.Mode)
	d.writeString(p.Consensus.Aggregate)
	d.writeUint64(uint64(len(p.Accounts.Schemes)))
	for _, id := range p.Accounts.Schemes {
		d.writeUint64(uint64(id))
	}
	d.writeString(p.Accounts.Mode)
	d.writeInt(p.MinCategory)
	d.writeOptionalUint64(p.Activation.Registration)
	d.writeOptionalUint64(p.Activation.Hybrid)
	d.writeOptionalUint64(p.Activation.PQOnly)
}

func (d *chainConfigDigest) writePQProfile(p *params.PQProfileLab) {
	if !d.writeNilMarker(p == nil) {
		return
	}
	d.writeUint64(uint64(p.ProfileID))
	d.writeUint64(uint64(p.ForkID))
	d.writeString(p.Pair)
	d.writeString(p.TimeoutForm)
	d.writeString(p.LeafRule.Kind)
	d.writeUint64(p.LeafRule.OriginRound)
	d.writeUint64(uint64(p.LeafRule.Stride))
	d.writeString(p.SwitchCommittee)
	d.writeString(p.RosterCheck)
	d.writeString(p.MissingInputs)
	d.writeUint64(uint64(p.KeysetVersion))
	d.buf = append(d.buf, p.KeysetHash[:]...)
	d.writeProfileKeys(p.Keys)
	d.writeUint64(uint64(len(p.NextKeysets)))
	for _, k := range p.NextKeysets {
		d.writeUint64(uint64(k.KeysetVersion))
		d.writeUint64(k.FromEpoch)
		d.buf = append(d.buf, k.KeysetHash[:]...)
		d.writeOptionalUint64(k.OriginRound)
		d.writeProfileKeys(k.Keys)
	}
}

func (d *chainConfigDigest) writeProfileKeys(keys []params.PQProfileKey) {
	d.writeUint64(uint64(len(keys)))
	for _, k := range keys {
		d.writeAddress(k.Address)
		d.writeString(string(k.PublicKey))
		if d.writeNilMarker(k.Leaves == nil) {
			d.writeUint64(uint64(k.Leaves[0]))
			d.writeUint64(uint64(k.Leaves[1]))
		}
		d.writeString(string(k.Pop))
	}
}

func (d *chainConfigDigest) writeOptionalUint64(v *uint64) {
	if !d.writeNilMarker(v == nil) {
		return
	}
	d.writeUint64(*v)
}

func (d *chainConfigDigest) writeString(s string) {
	d.writeUint64(uint64(len(s)))
	d.buf = append(d.buf, s...)
}

// writeClique appends the Clique subsection to the digest buffer.
func (d *chainConfigDigest) writeClique(cfg *params.CliqueConfig) {
	if !d.writeNilMarker(cfg == nil) {
		return
	}
	d.writeUint64(cfg.Period)
	d.writeUint64(cfg.Epoch)
}

// writeXDPoS appends the XDPoS subsection to the digest buffer.
func (d *chainConfigDigest) writeXDPoS(cfg *params.XDPoSConfig) {
	if !d.writeNilMarker(cfg == nil) {
		return
	}
	d.writeUint64(cfg.Period)
	d.writeUint64(cfg.Epoch)
	d.writeUint64(cfg.Reward)
	d.writeUint64(cfg.RewardCheckpoint)
	d.writeUint64(cfg.Gap)
	d.writeAddress(cfg.FoundationWalletAddr)
	if cfg.NewFoundationWalletAddr != nil { // absent for every chain without the row: its digest is unchanged
		d.writeAddress(*cfg.NewFoundationWalletAddr)
	}
	d.writeInt(cfg.MaxMasternodesV2)
	d.writeBool(cfg.SkipV1Validation)
	d.writeV2(cfg.V2)
}

// writeV2 appends the V2 scheduling and config state to the digest buffer.
func (d *chainConfigDigest) writeV2(v2 *params.V2) {
	if !d.writeNilMarker(v2 == nil) {
		return
	}
	v2.WithReadOnlyView(func(switchEpoch uint64, switchBlock *big.Int, currentConfig *params.V2Config, allConfigs map[uint64]*params.V2Config, configIndex []uint64) {
		d.writeUint64(switchEpoch)
		d.writeBigInt(switchBlock)
		d.writeV2Config(currentConfig)
		if !d.writeNilMarker(allConfigs == nil) {
			return
		}
		if len(configIndex) == len(allConfigs) {
			orderedKeys := append([]uint64(nil), configIndex...)
			sort.Slice(orderedKeys, func(i, j int) bool { return orderedKeys[i] < orderedKeys[j] })
			stableIndex := true
			for idx, key := range orderedKeys {
				if _, ok := allConfigs[key]; !ok {
					stableIndex = false
					break
				}
				if idx > 0 && orderedKeys[idx-1] == key {
					stableIndex = false
					break
				}
			}
			if stableIndex {
				d.writeUint64(uint64(len(orderedKeys)))
				for _, key := range orderedKeys {
					d.writeUint64(key)
					d.writeV2Config(allConfigs[key])
				}
				return
			}
		}
		keys := make([]uint64, 0, len(allConfigs))
		for key := range allConfigs {
			keys = append(keys, key)
		}
		sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
		d.writeUint64(uint64(len(keys)))
		for _, key := range keys {
			d.writeUint64(key)
			d.writeV2Config(allConfigs[key])
		}
	})
}

// writeV2Config appends a V2Config value to the digest buffer.
func (d *chainConfigDigest) writeV2Config(cfg *params.V2Config) {
	if !d.writeNilMarker(cfg == nil) {
		return
	}
	d.writeInt(cfg.MaxMasternodes)
	d.writeInt(cfg.MaxProtectorNodes)
	d.writeInt(cfg.MaxObserverNodes)
	d.writeUint64(cfg.SwitchRound)
	d.writeInt(cfg.MinePeriod)
	d.writeInt(cfg.TimeoutSyncThreshold)
	d.writeInt(cfg.TimeoutPeriod)
	d.writeFloat64(cfg.CertThreshold)
	d.writeFloat64(cfg.MasternodeReward)
	d.writeFloat64(cfg.ProtectorReward)
	d.writeFloat64(cfg.ObserverReward)
	d.writeInt(cfg.MinimumMinerBlockPerEpoch)
	d.writeInt(cfg.LimitPenaltyEpoch)
	d.writeInt(cfg.MinimumSigningTx)
	d.writeExpTimeout(&cfg.ExpTimeoutConfig)
}

// writeExpTimeout appends an exponential-timeout config to the digest buffer.
func (d *chainConfigDigest) writeExpTimeout(cfg *params.ExpTimeoutConfig) {
	if !d.writeNilMarker(cfg == nil) {
		return
	}
	d.writeFloat64(cfg.Base)
	d.writeByte(cfg.MaxExponent)
}

// writeBigInt appends a length-prefixed big.Int encoding to the digest buffer.
func (d *chainConfigDigest) writeBigInt(n *big.Int) {
	if !d.writeNilMarker(n == nil) {
		return
	}
	byteLen := (n.BitLen() + 7) / 8
	d.writeUint64(uint64(byteLen))
	if byteLen == 0 {
		return
	}
	if byteLen <= len(d.tmp32) {
		encoded := n.FillBytes(d.tmp32[:])
		d.buf = append(d.buf, encoded[len(encoded)-byteLen:]...)
		return
	}
	d.buf = append(d.buf, n.Bytes()...)
}

// writeAddress appends addr bytes to the digest buffer.
func (d *chainConfigDigest) writeAddress(addr common.Address) {
	d.buf = append(d.buf, addr[:]...)
}

// writeBool appends a canonical boolean byte to the digest buffer.
func (d *chainConfigDigest) writeBool(v bool) {
	if v {
		d.writeByte(1)
		return
	}
	d.writeByte(0)
}

// writeInt appends v as a uint64 to the digest buffer.
func (d *chainConfigDigest) writeInt(v int) {
	d.writeUint64(uint64(v))
}

// writeUint64 appends v as big-endian bytes to the digest buffer.
func (d *chainConfigDigest) writeUint64(v uint64) {
	start := len(d.buf)
	d.buf = append(d.buf, 0, 0, 0, 0, 0, 0, 0, 0)
	binary.BigEndian.PutUint64(d.buf[start:], v)
}

// writeFloat64 appends v using IEEE-754 bit encoding.
func (d *chainConfigDigest) writeFloat64(v float64) {
	d.writeUint64(stdmath.Float64bits(v))
}

// writeByte appends a single byte to the digest buffer.
func (d *chainConfigDigest) writeByte(v byte) {
	d.buf = append(d.buf, v)
}

// writeNilMarker appends a presence marker and reports whether encoding should continue.
func (d *chainConfigDigest) writeNilMarker(isNil bool) bool {
	if isNil {
		d.writeByte(0)
		return false
	}
	d.writeByte(1)
	return true
}

// equalBigInt reports whether a and b are numerically equal.
func equalBigInt(a, b *big.Int) bool {
	if a == b {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return a.Cmp(b) == 0
}
