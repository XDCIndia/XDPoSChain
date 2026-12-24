// Copyright (c) 2026 XDC Network
// Checks of this node's own PQ key against the role-key registry.
//
// A hybrid epoch accepts a 65 B classical signature only from a signer with no
// registered key for the role, and a 3,374 B hybrid one only if its ML-DSA half
// verifies under the registered key. A node whose loaded key is missing or differs
// from the registry therefore signs messages that every peer refuses. These checks turn
// that into an error on the sender.

package engine_v2

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/log"
)

// States of one role in a PQSignerRegistryReport.
const (
	PQKeyMatch        = "match"        // the registered key is the loaded key
	PQKeyMismatch     = "mismatch"     // a key is registered and it is not the loaded key
	PQKeyUnregistered = "unregistered" // no key is registered for this signer and role
)

// PQRoleKeyStatus compares the loaded PQ key with the registry for one role.
type PQRoleKeyStatus struct {
	Role       string // seal, vote or timeout
	Epoch      uint64 // registry epoch index
	State      string // PQKeyMatch, PQKeyMismatch or PQKeyUnregistered
	Registered string // short id of the registered key, empty if none
	Loaded     string // short id of the loaded key
}

// pqKeyID is a short id of a public key for logs: the first 4 bytes of its hash.
// Empty for an empty key.
func pqKeyID(key []byte) string {
	if len(key) == 0 {
		return ""
	}
	h := crypto.Keccak256(key)
	return hex.EncodeToString(h[:4])
}

// pqSignMode decides how this node signs a message of role in the epoch whose gap block
// is gap and whose registry epoch index is index, which must be a hybrid epoch.
// It returns true for a hybrid signature and false for a classical one. An error means
// the node must not send the message:
//   - a key is registered for the signer and role but no PQ signer is loaded: a 65 B
//     signature would be refused;
//   - a key is registered and it is not the loaded key: the hybrid signature would not
//     verify;
//   - the registry cannot be read.
//
// A signer with no registered key signs classically, as peers accept it, except in
// post-quantum Stage 4 (pure): no classical signature counts there, and a signer that wrote
// its safety record first would burn the round, so it refuses before signing.
func (x *XDPoS_v2) pqSignMode(chain consensus.ChainReader, role, gap, index uint64, pure bool) (bool, error) {
	x.signLock.RLock()
	signer, pqs := x.signer, x.pqSigner
	x.signLock.RUnlock()

	keys, err := x.pqKeysAt(chain, gap, index, role)
	if err != nil {
		return false, fmt.Errorf("cannot check the PQ %s key of %s: %w", pqRoleNames[role], signer, err)
	}
	registered, ok := keys[signer]
	if !ok && pure {
		return false, fmt.Errorf("post-quantum Stage 4 needs a registered %s key for %s in epoch %d (gap %d): "+
			"refusing a classical signature that no peer counts", pqRoleNames[role], signer, index, gap)
	}
	if !ok {
		if x.pqWarn.allow("unregistered-"+pqRoleNames[role], time.Now()) {
			log.Warn("[PQ signer] no key registered for this role in this epoch, signing classically",
				"role", pqRoleNames[role], "epoch", index, "signer", signer)
		}
		return false, nil
	}
	if pqs == nil {
		return false, fmt.Errorf("signer %s has a registered %s key in epoch %d but no PQ signer is loaded "+
			"(start with --pq.keyfile and --pq.password): a classical 65 B %s would be refused by peers",
			signer, pqRoleNames[role], index, pqRoleNames[role])
	}
	if !bytes.Equal(registered, pqs.pk) {
		return false, fmt.Errorf("the loaded PQ key (%s) is not the registered %s key (%s) of signer %s in epoch %d: "+
			"a hybrid %s with it would be refused by peers",
			pqKeyID(pqs.pk), pqRoleNames[role], pqKeyID(registered), signer, index, pqRoleNames[role])
	}
	return true, nil
}

// PQSignerRegistryReport compares the loaded PQ key with the key registered for the
// signer in the current epoch of chain, for each of the Seal, Vote and Timeout roles.
// It returns nil, nil when the current epoch is not hybrid.
func (x *XDPoS_v2) PQSignerRegistryReport(chain consensus.ChainReader, signer common.Address) ([]PQRoleKeyStatus, error) {
	x.signLock.RLock()
	pqs := x.pqSigner
	x.signLock.RUnlock()
	if pqs == nil {
		return nil, fmt.Errorf("no PQ signer loaded")
	}
	head := chain.CurrentHeader()
	if head == nil {
		return nil, fmt.Errorf("no chain head")
	}
	info, err := x.getEpochSwitchInfo(chain, []*types.Header{head}, head.Hash())
	if err != nil {
		return nil, fmt.Errorf("epoch of block %d: %w", head.Number, err)
	}
	gap, index, hybrid := x.pqCertEpoch(info)
	if !hybrid {
		return nil, nil
	}
	var out []PQRoleKeyStatus
	for _, role := range []uint64{pqRoleSeal, pqRoleVote, pqRoleTimeout} {
		keys, err := x.pqKeysAt(chain, gap, index, role)
		if err != nil {
			return nil, err
		}
		st := PQRoleKeyStatus{Role: pqRoleNames[role], Epoch: index, Loaded: pqKeyID(pqs.pk)}
		registered, ok := keys[signer]
		switch {
		case !ok:
			st.State = PQKeyUnregistered
		case bytes.Equal(registered, pqs.pk):
			st.State, st.Registered = PQKeyMatch, pqKeyID(registered)
		default:
			st.State, st.Registered = PQKeyMismatch, pqKeyID(registered)
		}
		out = append(out, st)
	}
	return out, nil
}

// warnInterval is the shortest time between two warnings with the same key.
const warnInterval = time.Minute

// warnLimiter allows one log line per key and warnInterval. The zero value is ready.
type warnLimiter struct {
	mu   sync.Mutex
	last map[string]time.Time
}

// allow reports whether a line for key may be logged at now, and records it if so.
func (l *warnLimiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if last, ok := l.last[key]; ok && now.Sub(last) < warnInterval {
		return false
	}
	if l.last == nil {
		l.last = make(map[string]time.Time)
	}
	l.last[key] = now
	return true
}
