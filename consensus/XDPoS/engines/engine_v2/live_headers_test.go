//go:build live

// Live header check of the xOne lab networks against their public RPC:
//
//	LIVE_NETS=5051,5054 LIVE_TO=3000 LIVE_RLP_DIR=/path go test -tags live -run TestLiveHeaders -v -timeout 60m
//
// For each block 0..LIVE_TO it checks the recomputed header hash, the parent
// link, and the seal; for V2 blocks it also checks the QC signers and the
// leader. ECDSA halves of hybrid items are checked; their ML-DSA halves need
// the registry keys from state and are not. Profile items (5052/5053) need the
// genesis profile row (keyset hash, keys) and are only measured for shape.
// With LIVE_RLP_DIR it writes blocks 1..LIVE_TO (header + transactions, after
// checking they hash to txRoot) as RLP for an import once the genesis is known.
// V1 blocks carry a zero coinbase; their signer is checked against block 0.
package engine_v2

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/crypto/pqsig"
	"github.com/XinFinOrg/XDPoSChain/rlp"
	"github.com/XinFinOrg/XDPoSChain/trie"
	"golang.org/x/crypto/sha3"
)

func liveV1SigHash(h *types.Header) common.Hash {
	enc := []interface{}{h.ParentHash, h.UncleHash, h.Coinbase, h.Root, h.TxHash, h.ReceiptHash, h.Bloom, h.Difficulty, h.Number,
		h.GasLimit, h.GasUsed, h.Time, h.Extra[:len(h.Extra)-65], h.MixDigest, h.Nonce}
	if h.BaseFee != nil {
		enc = append(enc, h.BaseFee)
	}
	hw := sha3.NewLegacyKeccak256()
	_ = rlp.Encode(hw, enc)
	var out common.Hash
	hw.Sum(out[:0])
	return out
}

type liveBlock struct {
	header *types.Header
	hash   common.Hash
	txs    types.Transactions
}

func liveFetch(url string, from, to int) ([]liveBlock, error) {
	var req []map[string]any
	for n := from; n <= to; n++ {
		req = append(req, map[string]any{"jsonrpc": "2.0", "id": n, "method": "eth_getBlockByNumber", "params": []any{"0x" + strconv.FormatInt(int64(n), 16), true}})
	}
	body, _ := json.Marshal(req)
	var lastErr error
	for try := 0; try < 6; try++ {
		resp, err := http.Post(url, "application/json", bytes.NewReader(body))
		if err != nil {
			lastErr = err
			time.Sleep(time.Second << try)
			continue
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		var out []struct {
			ID     int             `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  any             `json:"error"`
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			lastErr = fmt.Errorf("status %d: %v", resp.StatusCode, err)
			time.Sleep(time.Second << try)
			continue
		}
		blocks := make([]liveBlock, to-from+1)
		limited := false
		for _, o := range out {
			if o.Error != nil && strings.Contains(fmt.Sprint(o.Error), "limit") {
				limited = true
				break
			}
			if o.Error != nil || len(o.Result) == 0 || string(o.Result) == "null" {
				return nil, fmt.Errorf("block %d: %v", o.ID, o.Error)
			}
			var h types.Header
			if err := json.Unmarshal(o.Result, &h); err != nil {
				return nil, fmt.Errorf("block %d header: %v", o.ID, err)
			}
			var extra struct {
				Hash common.Hash          `json:"hash"`
				Txs  []*types.Transaction `json:"transactions"`
			}
			if err := json.Unmarshal(o.Result, &extra); err != nil {
				return nil, fmt.Errorf("block %d transactions: %v", o.ID, err)
			}
			blocks[o.ID-from] = liveBlock{header: &h, hash: extra.Hash, txs: extra.Txs}
		}
		if limited {
			lastErr = fmt.Errorf("rate limited")
			time.Sleep(2 * time.Second << try)
			continue
		}
		return blocks, nil
	}
	return nil, lastErr
}

type liveStats struct {
	hashBad, linkBad, txs, txRootBad          int
	v1Ok, v1Bad                               int
	sealKinds                                 map[int]int
	sealOk, sealBad, sealShapeOnly, leaderBad int
	qcChecked, qcBad, qcMinSigners, qcMaxN    int
	leanLeafOffsets                           map[int64]int
	firstErr                                  []string
}

func (s *liveStats) fail(format string, a ...any) {
	if len(s.firstErr) < 5 {
		s.firstErr = append(s.firstErr, fmt.Sprintf(format, a...))
	}
}

func TestLiveHeaders(t *testing.T) {
	nets := strings.Split(os.Getenv("LIVE_NETS"), ",")
	if os.Getenv("LIVE_NETS") == "" {
		nets = []string{"5051", "5052", "5053", "5054", "5055", "5056", "5057", "5058"}
	}
	upTo := 3000
	if v := os.Getenv("LIVE_TO"); v != "" {
		upTo, _ = strconv.Atoi(v)
	}
	const epoch, switchBlock = 900, 900
	for _, net := range nets {
		chainID, _ := strconv.ParseUint(net, 10, 64)
		url := "https://rpc.xone.sh/" + net
		var blocks []liveBlock
		batch := 20
		if v := os.Getenv("LIVE_BATCH"); v != "" {
			batch, _ = strconv.Atoi(v)
		}
		for from := 0; from <= upTo; from += batch {
			to := min(from+batch-1, upTo)
			b, err := liveFetch(url, from, to)
			if err != nil {
				t.Errorf("%s: fetch %d-%d: %v", net, from, to, err)
				break
			}
			blocks = append(blocks, b...)
		}
		if len(blocks) != upTo+1 {
			continue
		}
		genesis := blocks[0].hash
		s := &liveStats{sealKinds: map[int]int{}, leanLeafOffsets: map[int64]int{}, qcMinSigners: math.MaxInt}
		var masternodes []common.Address
		epochOf := make([][]common.Address, len(blocks))
		var rlpBuf bytes.Buffer
		for n, b := range blocks {
			h := b.header
			s.txs += len(b.txs)
			if types.DeriveSha(b.txs, trie.NewStackTrie(nil)) != h.TxHash {
				s.txRootBad++
				s.fail("block %d: transactions do not hash to txRoot", n)
			}
			if h.Hash() != b.hash {
				s.hashBad++
				s.fail("block %d: recomputed hash %s, RPC %s", n, h.Hash(), b.hash)
			}
			if n > 0 && h.ParentHash != blocks[n-1].hash {
				s.linkBad++
				s.fail("block %d: parent %s, block %d is %s", n, h.ParentHash, n-1, blocks[n-1].hash)
			}
			if n == 0 || n == switchBlock {
				masternodes = decodeMasternodesFromHeaderExtra(h)
			}
			if n == 0 {
				epochOf[n] = masternodes
				goto export
			}
			if n <= switchBlock {
				pub, err := crypto.Ecrecover(liveV1SigHash(h).Bytes(), h.Extra[len(h.Extra)-65:])
				var who common.Address
				if err == nil {
					copy(who[:], crypto.Keccak256(pub[1:])[12:])
				}
				if err != nil || !slices.Contains(epochOfPrev(epochOf, n), who) {
					s.v1Bad++
					s.fail("V1 block %d: signer %s coinbase %s err %v", n, who, h.Coinbase, err)
				} else {
					s.v1Ok++
				}
				epochOf[n] = masternodes
				goto export
			}
			{
				var extra types.ExtraFields_v2
				if err := utils.DecodeBytesExtraFields(h.Extra, &extra); err != nil {
					s.fail("block %d extra: %v", n, err)
					s.sealBad++
					goto export
				}
				if len(h.Validators) > 0 {
					masternodes = common.ExtractAddressFromBytes(h.Validators)
				}
				epochOf[n] = masternodes
				sl := len(h.Validator)
				s.sealKinds[sl]++
				var alg uint16
				switch sl {
				case 65:
				case 65 + 3309:
					alg = pqsig.AlgMLDSA65
				case 65 + 4627:
					alg = pqsig.AlgMLDSA87
				case 1959:
					// leanXMSS half: LE32 leaf first. Fixed stride 3, seal slot 2:
					// leaf - 3*round is constant over a key set.
					leaf := binary.LittleEndian.Uint32(h.Validator[65:69])
					s.leanLeafOffsets[int64(leaf)-3*int64(extra.Round)]++
					s.sealShapeOnly++
				default:
					s.sealShapeOnly++
				}
				if sl == 65 || alg != 0 {
					digest := sigHash(h)
					if alg != 0 {
						digest = crypto.Keccak256Hash(hybridMessage("xone/seal-v2", alg, chainID, genesis, digest.Bytes()))
					}
					pub, err := crypto.SigToPub(digest[:], h.Validator[:65])
					var who common.Address
					if err == nil {
						who = crypto.PubkeyToAddress(*pub)
					}
					if err != nil || who != h.Coinbase || !slices.Contains(masternodes, who) {
						s.sealBad++
						s.fail("block %d seal (%d B): signer %s coinbase %s err %v", n, sl, who, h.Coinbase, err)
					} else {
						s.sealOk++
						if mn := masternodes; len(mn) > 0 && mn[uint64(extra.Round)%epoch%uint64(len(mn))] != who {
							s.leaderBad++
							s.fail("block %d round %d: proposer %s is not the leader", n, extra.Round, who)
						}
					}
				}
				// QC of the block: signers of the QC block's epoch.
				qc := extra.QuorumCert
				if qc == nil || qc.ProposedBlockInfo.Round == 0 {
					goto export
				}
				qn := qc.ProposedBlockInfo.Number.Uint64()
				if qn >= uint64(n) || blocks[qn].hash != qc.ProposedBlockInfo.Hash {
					s.qcBad++
					s.fail("block %d: QC names block %d %s, not in this chain", n, qn, qc.ProposedBlockInfo.Hash)
					goto export
				}
				mns := epochOf[qn]
				signers := map[common.Address]bool{}
				shapeOnly := false
				for _, sig := range qc.Signatures {
					var digest common.Hash
					switch len(sig) {
					case 65:
						digest = types.VoteSigHash(&types.VoteForSign{ProposedBlockInfo: qc.ProposedBlockInfo, GapNumber: qc.GapNumber})
					case 65 + 3309, 65 + 4627:
						a := uint16(pqsig.AlgMLDSA65)
						if len(sig) == 65+4627 {
							a = pqsig.AlgMLDSA87
						}
						payload, _ := rlp.EncodeToBytes(&types.VoteForSign{ProposedBlockInfo: qc.ProposedBlockInfo, GapNumber: qc.GapNumber})
						digest = crypto.Keccak256Hash(hybridMessage("xone/vote-v2", a, chainID, genesis, payload))
					default:
						shapeOnly = true
						continue
					}
					pub, err := crypto.SigToPub(digest[:], sig[:65])
					if err != nil {
						s.fail("block %d QC sig: %v", n, err)
						continue
					}
					if who := crypto.PubkeyToAddress(*pub); slices.Contains(mns, who) {
						signers[who] = true
					} else {
						s.fail("block %d QC signer %s not in the masternodes of block %d", n, who, qn)
					}
				}
				if shapeOnly {
					goto export
				}
				s.qcChecked++
				need := int(math.Ceil(float64(len(mns)) * 2 / 3))
				if len(signers) < need {
					s.qcBad++
					s.fail("block %d: QC has %d distinct masternode signers of %d, need %d", n, len(signers), len(mns), need)
				}
				s.qcMinSigners = min(s.qcMinSigners, len(signers))
				s.qcMaxN = max(s.qcMaxN, len(mns))
			}
		export:
			if dir := os.Getenv("LIVE_RLP_DIR"); dir != "" && n > 0 {
				_ = rlp.Encode(&rlpBuf, types.NewBlockWithHeader(h).WithBody(types.Body{Transactions: b.txs}))
			}
		}
		if dir := os.Getenv("LIVE_RLP_DIR"); dir != "" {
			_ = os.WriteFile(filepath.Join(dir, fmt.Sprintf("xone-%s-1-%d.rlp", net, upTo)), rlpBuf.Bytes(), 0o644)
		}
		if s.hashBad+s.linkBad+s.txRootBad+s.v1Bad+s.sealBad+s.leaderBad+s.qcBad > 0 {
			t.Errorf("%s: %d header checks failed: %q", net, s.hashBad+s.linkBad+s.txRootBad+s.v1Bad+s.sealBad+s.leaderBad+s.qcBad, s.firstErr)
		}
		if s.qcMinSigners == math.MaxInt {
			s.qcMinSigners = 0
		}
		t.Logf("RESULT %s genesis=%s blocks=0..%d txs=%d txRootMismatch=%d hashMismatch=%d parentMismatch=%d v1Seals ok=%d bad=%d v2SealSizes=%v v2Seals ok=%d bad=%d shapeOnly=%d leaderBad=%d qcChecked=%d qcBad=%d qcMinSigners=%d maxMasternodes=%d leanLeafMinus3Round=%v errors=%q",
			net, genesis, upTo, s.txs, s.txRootBad, s.hashBad, s.linkBad, s.v1Ok, s.v1Bad, s.sealKinds, s.sealOk, s.sealBad, s.sealShapeOnly, s.leaderBad, s.qcChecked, s.qcBad, s.qcMinSigners, s.qcMaxN, s.leanLeafOffsets, s.firstErr)
	}
}

// epochOfPrev is the signer set a V1 block is checked against: block 0's.
func epochOfPrev(epochOf [][]common.Address, n int) []common.Address {
	return epochOf[0]
}
