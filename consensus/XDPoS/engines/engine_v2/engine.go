package engine_v2

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/countdown"
	"github.com/XinFinOrg/XDPoSChain/common/lru"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
	"github.com/XinFinOrg/XDPoSChain/consensus/clique"
	"github.com/XinFinOrg/XDPoSChain/consensus/misc"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/trie"
	"golang.org/x/sync/errgroup"
)

type XDPoS_v2 struct {
	config       *params.XDPoSConfig         // Consensus engine configuration parameters
	chainConfig  *params.ChainConfig         // Full chain config (fork rows, PQ blocks)
	db           ethdb.Database              // Database to store and retrieve snapshot checkpoints
	genesis      atomic.Pointer[common.Hash] // Block-0 hash, cached after first read
	isInitilised bool                        // status of v2 variables
	whosTurn     common.Address              // Record waiting for who to mine

	snapshots       *lru.Cache[common.Hash, *SnapshotV2]            // Snapshots for gap block
	signatures      *utils.SigLRU                                   // Signatures of recent blocks to speed up mining
	epochSwitches   *lru.Cache[common.Hash, *types.EpochSwitchInfo] // infos of epoch: master nodes, epoch switch block info, parent of that info
	verifiedHeaders *lru.Cache[common.Hash, struct{}]

	// only contains epoch switch block info
	// input: round, output: infos of epoch switch block and next epoch switch block info
	round2epochBlockInfo *lru.Cache[types.Round, *types.BlockInfo]

	signer   common.Address  // Ethereum address of the signing key
	signFn   clique.SignerFn // Signer function to authorize hashes with
	pqSigner *pqSignerState  // nil when PQ signing is not configured
	safety   *SafetyRecord   // anti-double-signing record; nil: none (tests, followers)
	pqWarn   warnLimiter     // rate limit of the PQ signer warning lines
	lock     sync.RWMutex    // Protects the signer fields
	signLock sync.RWMutex    // Protects the signer fields

	BroadcastCh  chan interface{}
	minePeriodCh chan int
	newRoundCh   chan types.Round

	timeoutWorker *countdown.CountdownTimer // Timer to generate broadcast timeout msg if threashold reached
	timeoutCount  int                       // number of timeout being sent

	timeoutPool           *utils.Pool
	votePool              *utils.Pool
	currentRound          types.Round
	highestSelfMinedRound types.Round
	highestVotedRound     types.Round
	highestQuorumCert     *types.QuorumCert
	// lockQuorumCert in XDPoS Consensus 2.0, used in voting rule
	lockQuorumCert     *types.QuorumCert
	highestTimeoutCert *types.TimeoutCert
	highestCommitBlock *types.BlockInfo

	latestReward         map[string]interface{}
	latestRewardBlocknum uint64

	HookReward  func(chain consensus.ChainReader, state vm.StateDB, parentState *state.StateDB, header *types.Header) (map[string]interface{}, error)
	HookPenalty func(chain consensus.ChainReader, number *big.Int, parentHash common.Hash, candidates []common.Address) ([]common.Address, error)

	// HookSyncing reports whether the node is currently downloading the chain.
	// Wired from the eth backend, where the downloader is reachable. May be nil
	// in contexts without a downloader (e.g. unit tests); treat nil as "not syncing".
	HookSyncing func() bool

	// HookPeerHead returns the highest block number peers announced; nil: unknown. A node
	// whose head is behind it neither proposes nor votes (lagging).
	HookPeerHead func() uint64

	ForensicsProcessor *Forensics

	// sidecars is the v0.6 consensus sidecar store (SetSidecarSource).
	sidecars atomic.Pointer[sidecarSourceBox]

	votePoolCollectionTime time.Time
}

func New(chainConfig *params.ChainConfig, db ethdb.Database, minePeriodCh chan int, newRoundCh chan types.Round) (*XDPoS_v2, error) {
	if chainConfig == nil {
		return nil, errors.New("engine_v2.New requires startup-validated XDPoS V2 config")
	}
	config := chainConfig.XDPoS
	// Startup paths validate external chain config before constructing engine_v2.
	// Keep this guard for direct internal callers so invalid state fails fast
	// instead of nil-dereferencing deeper in constructor setup.
	if config == nil || config.V2 == nil || config.V2.SwitchBlock == nil || config.V2.CurrentConfig == nil || len(config.V2.AllConfigs) == 0 {
		return nil, errors.New("engine_v2.New requires startup-validated XDPoS V2 config")
	}
	// Setup timeoutTimer
	duration := time.Duration(config.V2.CurrentConfig.TimeoutPeriod) * time.Second
	timeoutTimer, err := countdown.NewExpCountDown(duration, config.V2.CurrentConfig.ExpTimeoutConfig.Base, config.V2.CurrentConfig.ExpTimeoutConfig.MaxExponent)
	if err != nil {
		log.Crit("create exp countdown", "err", err)
	}

	timeoutPool := utils.NewPool()
	votePool := utils.NewPool()
	engine := &XDPoS_v2{
		config:       config,
		chainConfig:  chainConfig,
		db:           db,
		isInitilised: false,

		signatures: lru.NewCache[common.Hash, common.Address](utils.InMemorySnapshots),

		verifiedHeaders: lru.NewCache[common.Hash, struct{}](utils.InMemorySnapshots),
		snapshots:       lru.NewCache[common.Hash, *SnapshotV2](utils.InMemorySnapshots),
		epochSwitches:   lru.NewCache[common.Hash, *types.EpochSwitchInfo](int(utils.InMemoryEpochs)),
		timeoutWorker:   timeoutTimer,
		BroadcastCh:     make(chan interface{}),
		minePeriodCh:    minePeriodCh,
		newRoundCh:      newRoundCh,

		round2epochBlockInfo: lru.NewCache[types.Round, *types.BlockInfo](utils.InMemoryRound2Epochs),

		timeoutPool: timeoutPool,
		votePool:    votePool,

		highestSelfMinedRound: types.Round(0),

		highestTimeoutCert: &types.TimeoutCert{
			Round:      types.Round(0),
			Signatures: []types.Signature{},
		},
		highestQuorumCert: &types.QuorumCert{
			ProposedBlockInfo: &types.BlockInfo{
				Hash:   common.Hash{},
				Round:  types.Round(0),
				Number: big.NewInt(0),
			},
			Signatures: []types.Signature{},
			GapNumber:  0,
		},
		highestVotedRound:  types.Round(0),
		highestCommitBlock: nil,
		ForensicsProcessor: NewForensics(),
	}
	// Add callback to the timer
	timeoutTimer.OnTimeoutFn = engine.OnCountdownTimeout

	engine.periodicJob()
	config.V2.BuildConfigIndex()

	return engine, nil
}

func (x *XDPoS_v2) UpdateParams(header *types.Header) {
	_, round, _, err := x.getExtraFields(header)
	if err != nil {
		log.Error("[UpdateParams] retrieve round failed", "block", header.Number.Uint64(), "err", err)
	}
	x.config.V2.UpdateConfig(uint64(round))

	// Setup timeoutTimer
	currentConfig := x.config.V2.GetCurrentConfig()
	duration := time.Duration(currentConfig.TimeoutPeriod) * time.Second
	err = x.timeoutWorker.SetParams(duration, currentConfig.ExpTimeoutConfig.Base, currentConfig.ExpTimeoutConfig.MaxExponent)
	if err != nil {
		log.Error("[UpdateParams] set params failed", "err", err)
	}
	// avoid deadlock
	go func() {
		x.minePeriodCh <- currentConfig.MinePeriod
	}()
}

/*
	V2 Block

SignerFn is a signer callback function to request a hash to be signed by a
backing account.
type SignerFn func(accounts.Account, []byte) ([]byte, error)

sigHash returns the hash which is used as input for the delegated-proof-of-stake
signing. It is the hash of the entire header apart from the 65 byte signature
contained at the end of the extra data.
*/
func (x *XDPoS_v2) SignHash(header *types.Header) (hash common.Hash) {
	return x.sealHash(header)
}

// sealHash is the digest the V2 proposer seal signs: sigHash, bound to the
// v0.6 epoch proof hash from pqV06SealProofBlock (sealProofDigest).
func (x *XDPoS_v2) sealHash(header *types.Header) common.Hash {
	return sealProofDigest(x.chainConfig, header, sigHash(header))
}

// sealProofDigest binds the v0.6 epoch proof hash into the seal (xOneRS #6723,
// v06_proposer_seal_digest): from pqV06SealProofBlock a header with an
// epochProofHash p seals keccak256(digest || p); otherwise digest is unchanged.
func sealProofDigest(cfg *params.ChainConfig, header *types.Header, digest common.Hash) common.Hash {
	p, err := header.EpochProofHash()
	if err != nil || p == nil || !cfg.IsPQV06SealProof(header.Number) {
		return digest
	}
	return crypto.Keccak256Hash(digest[:], p[:])
}

// Initial V2 related parameters
func (x *XDPoS_v2) Initial(chain consensus.ChainReader, header *types.Header) error {
	x.lock.Lock()
	defer x.lock.Unlock()

	if err := x.initial(chain, header); err != nil {
		return err
	}
	// Startup-only repair, skipped for chain readers that cannot open state.
	// Runs under x.lock, which is safe here: Initial is only reached from the
	// startup path before the protocol starts, and the historical state reads
	// do not take any chain locks.
	if gapChain, ok := chain.(GapStateReader); ok {
		x.RepairGapSnapshots(gapChain)
	}
	return nil
}

// initial sets the v2 parameters from the chain. It must only be called while
// holding x.lock, from either the startup path (Initial) or header verification.
// The startup-only gap snapshot repair is deliberately kept in Initial, not here.
func (x *XDPoS_v2) initial(chain consensus.ChainReader, header *types.Header) error {
	log.Warn("[initial] initial v2 related parameters")

	if x.highestQuorumCert.ProposedBlockInfo.Hash != (common.Hash{}) { // already initialized
		log.Info("[initial] Already initialized", "x.highestQuorumCert.ProposedBlockInfo.Hash", x.highestQuorumCert.ProposedBlockInfo.Hash)
		x.isInitilised = true
		return nil
	}

	var quorumCert *types.QuorumCert
	var err error

	if header.Number.Cmp(x.config.V2.SwitchBlock) == 0 {
		log.Info("[initial] highest QC for consensus v2 first block")
		blockInfo := &types.BlockInfo{
			Hash:   header.Hash(),
			Round:  types.Round(0),
			Number: header.Number,
		}
		quorumCert = &types.QuorumCert{
			ProposedBlockInfo: blockInfo,
			Signatures:        nil,
			GapNumber:         header.Number.Uint64() - x.config.Gap,
		}
		// prevent overflow
		if header.Number.Uint64() < x.config.Gap {
			quorumCert.GapNumber = 0
		}
		// can not call processQC because round is equal to default
		x.currentRound = 1
		x.highestQuorumCert = quorumCert
	} else {
		log.Info("[initial] highest QC from current header")
		quorumCert, _, _, err = x.getExtraFields(header)
		if err != nil {
			return err
		}
		err = x.processQC(chain, quorumCert)
		if err != nil {
			return err
		}
	}

	// Initial first v2 snapshot
	lastGapNum := uint64(0)
	if x.config.V2.SwitchBlock.Uint64() > x.config.Gap {
		lastGapNum = x.config.V2.SwitchBlock.Uint64() - x.config.Gap
	}
	lastGapHeader := chain.GetHeaderByNumber(lastGapNum)

	snap, _ := loadSnapshot(x.db, lastGapHeader.Hash())

	if snap == nil {
		checkpointHeader := chain.GetHeaderByNumber(x.config.V2.SwitchBlock.Uint64())

		log.Info("[initial] init first snapshot")
		_, _, masternodes, err := x.getExtraFields(checkpointHeader)
		if err != nil {
			log.Error("[initial] Error while get masternodes", "error", err)
			return err
		}

		if len(masternodes) == 0 {
			log.Error("[initial] masternodes are empty", "v2switch", x.config.V2.SwitchBlock.Uint64())
			return fmt.Errorf("masternodes are empty v2 switch number: %d", x.config.V2.SwitchBlock.Uint64())
		}

		snap := NewSnapshot(lastGapNum, lastGapHeader.Hash(), masternodes)
		x.snapshots.Add(snap.Hash, snap)
		err = StoreSnapshot(snap, x.db)
		if err != nil {
			log.Error("[initial] Error while store snapshot", "error", err)
			return err
		}
	}

	// Initial timeout
	currentConfig := x.config.V2.GetCurrentConfig()
	log.Warn("[initial] miner wait period", "period", currentConfig.MinePeriod)
	// avoid deadlock
	go func() {
		x.minePeriodCh <- currentConfig.MinePeriod
	}()

	// Kick-off the countdown timer
	// Only kick-off if it is V2 switch block
	// Otherwise it is a lagging node, already kick-off in `processQC`
	if header.Number.Cmp(x.config.V2.SwitchBlock) == 0 {
		x.timeoutWorker.Reset(chain, 0, 0)
	}
	x.isInitilised = true

	log.Warn("[initial] finish initialisation")

	return nil
}

// Check if it's my turn to mine a block. Note: The second return value `preIndex` is useless in V2 engine
func (x *XDPoS_v2) YourTurn(chain consensus.ChainReader, parent *types.Header, signer common.Address) (bool, error) {
	x.lock.RLock()
	defer x.lock.RUnlock()

	if !x.isInitilised {
		err := x.initial(chain, parent)
		if err != nil {
			log.Error("[YourTurn] Error while initialising last v2 variables", "ParentBlockHash", parent.Hash(), "Error", err)
			return false, err
		}
	}

	if x.lagging(chain, chain.CurrentHeader()) {
		return false, nil
	}

	waitedTime := time.Now().Unix() - int64(parent.Time)
	minePeriod := x.config.V2.Config(uint64(x.currentRound)).MinePeriod
	if waitedTime < int64(minePeriod) {
		log.Trace("[YourTurn] wait after mine period", "minePeriod", minePeriod, "waitedTime", waitedTime)
		return false, nil
	}

	round := x.currentRound
	isMyTurn, err := x.yourturn(chain, round, parent, signer)
	if err != nil {
		log.Warn("[Yourturn] Error while checking if i am qualified to mine", "round", round, "error", err)
	}

	return isMyTurn, err
}

// Prepare implements consensus.Engine, preparing all the consensus fields of the
// header for running the transactions on top.
func (x *XDPoS_v2) Prepare(chain consensus.ChainReader, header *types.Header) error {
	x.lock.RLock()
	currentRound := x.currentRound
	highestQC := x.highestQuorumCert
	x.lock.RUnlock()

	if header.ParentHash != highestQC.ProposedBlockInfo.Hash {
		log.Warn("[Prepare] parent hash and QC hash does not match", "blockNum", header.Number, "QCNumber", highestQC.ProposedBlockInfo.Number, "blockHash", header.ParentHash, "QCHash", highestQC.ProposedBlockInfo.Hash)
		return consensus.ErrNotReadyToPropose
	}

	extra := types.ExtraFields_v2{
		Round:      currentRound,
		QuorumCert: highestQC,
	}

	extraBytes, err := extra.EncodeToBytes()
	if err != nil {
		return err
	}
	header.Extra = extraBytes
	if x.chainConfig.IsPQV06Sidecar(header.Number) {
		// WP v0.6 slot 9: zero, the producer carries no body epoch proof.
		header.SetEpochProofHash(&common.Hash{})
	}

	header.Nonce = types.BlockNonce{}

	number := header.Number.Uint64()
	parent := chain.GetHeader(header.ParentHash, number-1)

	if parent == nil {
		return consensus.ErrUnknownAncestor
	}

	// Ensure gas settings are bounded
	err = misc.VerifyGaslimit(parent.GasLimit, header.GasLimit)
	if err != nil && parent.Number.Sign() != 0 { // skip genesis block
		return err
	}

	if header.GasUsed > header.GasLimit {
		return fmt.Errorf("gas used exceeded gaslimit, gas used: %d, gas limit: %d", header.GasUsed, header.GasLimit)
	}

	log.Info("Preparing new block!", "Number", number, "Parent Hash", parent.Hash())
	x.signLock.RLock()
	signer := x.signer
	x.signLock.RUnlock()

	isMyTurn, err := x.yourturn(chain, currentRound, parent, signer)
	if err != nil {
		log.Error("[Prepare] Error while checking if it's still my turn to mine", "currentRound", currentRound, "ParentHash", parent.Hash().Hex(), "ParentNumber", parent.Number.Uint64(), "error", err)
		return err
	}
	if !isMyTurn {
		return consensus.ErrNotReadyToMine
	}
	// Set the correct difficulty
	header.Difficulty = x.calcDifficulty(chain, parent, signer)
	log.Debug("CalcDifficulty ", "number", header.Number, "difficulty", header.Difficulty)

	isEpochSwitchBlock, _, err := x.IsEpochSwitch(header)
	if err != nil {
		log.Error("[Prepare] Error while trying to determine if header is an epoch switch during Prepare", "header", header, "Error", err)
		return err
	}
	if isEpochSwitchBlock {
		masterNodes, penalties, err := x.calcMasternodes(chain, header.Number, header.ParentHash, currentRound)
		if err != nil {
			return err
		}
		for _, v := range masterNodes {
			header.Validators = append(header.Validators, v[:]...)
		}
		for _, v := range penalties {
			header.Penalties = append(header.Penalties, v[:]...)
		}
	}

	// Mix digest is reserved for now, set to empty
	header.MixDigest = common.Hash{}

	// Ensure the timestamp has the correct delay
	// TODO: Proper deal with time
	// TODO: if timestamp > current time, how to deal with future timestamp
	header.Time = parent.Time + x.config.Period
	if timeNow := uint64(time.Now().Unix()); header.Time < timeNow {
		header.Time = timeNow
	}

	if header.Coinbase != signer {
		log.Error("[Prepare] The mined blocker header coinbase address mismatch with wallet address", "headerCoinbase", header.Coinbase.Hex(), "WalletAddress", signer.Hex())
		return consensus.ErrCoinbaseMismatch
	}

	return nil
}

// Finalize implements consensus.Engine, ensuring no uncles are set, nor block
// rewards given, and returns the final block.
func (x *XDPoS_v2) Finalize(chain consensus.ChainReader, header *types.Header, state vm.StateDB, parentState *state.StateDB, txs []*types.Transaction, uncles []*types.Header, receipts []*types.Receipt) (*types.Block, error) {
	// set block reward

	isEpochSwitch, _, err := x.IsEpochSwitch(header)
	if err != nil {
		log.Error("[Finalize] IsEpochSwitch bug!", "err", err)
		return nil, err
	}
	if x.HookReward != nil && isEpochSwitch {
		rewards, err := x.HookReward(chain, state, parentState, header)
		if err != nil {
			return nil, err
		}

		x.signLock.RLock()
		signer := x.signer
		x.signLock.RUnlock()
		x.lock.Lock()
		x.latestRewardBlocknum = header.Number.Uint64()
		x.latestReward, err = deepCloneJSON(rewards)
		x.lock.Unlock()
		if err != nil {
			log.Error("[Finalize] Error deep cloning latest reward", "err", err, "rewards", rewards)
			return nil, err
		}

		var decodedExtraField types.ExtraFields_v2
		err = utils.DecodeBytesExtraFields(header.Extra, &decodedExtraField)
		if err != nil {
			log.Error("[Finalize] Error when decode extra field to get the round number", "Hash", header.Hash().Hex(), "Number", header.Number.Uint64(), "Error", err)
		}

		parentHeader := chain.GetHeaderByHash(header.ParentHash)
		isMyTurn, err := x.yourturn(chain, decodedExtraField.Round, parentHeader, signer)
		if err != nil {
			log.Error("[Finalize] Error checking myturn", "err", err, "round", decodedExtraField.Round, "signer", signer, "parentHeader", parentHeader)
			return nil, err
		}

		if !isMyTurn { // if myturn use Seal to save file
			x.saveRewardToFile(header.Hash(), header.Number.Uint64())
		}
	}
	parentHeader := chain.GetHeader(header.ParentHash, header.Number.Uint64()-1)
	if parentHeader == nil {
		return nil, consensus.ErrUnknownAncestor
	}

	// Ensure gas settings are bounded
	err = misc.VerifyGaslimit(parentHeader.GasLimit, header.GasLimit)
	if err != nil && parentHeader.Number.Sign() != 0 { // skip genesis block
		return nil, err
	}

	if header.GasUsed > header.GasLimit {
		return nil, fmt.Errorf("gas used exceeded gaslimit, gas used: %d, gas limit: %d", header.GasUsed, header.GasLimit)
	}

	// the state remains as is and uncles are dropped
	header.Root = state.IntermediateRoot(chain.Config().IsEIP158(header.Number))
	header.UncleHash = types.CalcUncleHash(nil)

	// Assemble and return the final block for sealing
	return types.NewBlock(header, &types.Body{Transactions: txs}, receipts, trie.NewStackTrie(nil)), nil
}

// Authorize injects a private key into the consensus engine to mint new blocks with.
func (x *XDPoS_v2) Authorize(signer common.Address, signFn clique.SignerFn) {
	x.signLock.Lock()
	defer x.signLock.Unlock()

	x.signer = signer
	x.signFn = signFn
}

func (x *XDPoS_v2) Author(header *types.Header) (common.Address, error) {
	return x.ecrecoverWith(header)
}

// Seal implements consensus.Engine, attempting to create a sealed block using
// the local signing credentials.
func (x *XDPoS_v2) Seal(chain consensus.ChainReader, block *types.Block, stop <-chan struct{}) (*types.Block, error) {
	header := block.Header()

	// Sealing the genesis block is not supported
	number := header.Number.Uint64()
	if number == 0 {
		return nil, utils.ErrUnknownBlock
	}

	// Don't hold the signer fields for the entire sealing procedure
	x.signLock.RLock()
	signer := x.signer
	x.signLock.RUnlock()

	select {
	case <-stop:
		return nil, nil
	default:
	}

	// A proposal for a round that has moved on is never sealed: peers are past it.
	if x.StaleProposal(header) {
		return nil, ErrStaleProposal
	}

	// WP v0.6: the seal signs the V2 form with the QC signatures in slot order.
	var (
		v06Extra *types.ExtraFields_v2
		v06Slots []int
		err      error
	)
	v06 := x.chainConfig.IsPQV06Sidecar(header.Number)
	if v06 {
		if v06Extra, v06Slots, err = x.v06PrepareSeal(chain, header); err != nil {
			return nil, err
		}
	}

	// Sign all the things — hybrid seal when in a PQ epoch, classical otherwise.
	signature, err := x.signHybridSeal(chain, header)
	if err != nil {
		return nil, err
	}
	header.Validator = signature
	if v06 {
		// The v0.6 form (Extra v3, the seal hash in Validator) and its sidecar, in the
		// local store before the block is written.
		p, err := v06Assemble(header, v06Extra, v06Slots, signature)
		if err != nil {
			return nil, err
		}
		if err := x.storeOwnSidecar(number, p); err != nil {
			return nil, err
		}
	}

	// Mark the highestSelfMinedRound to make sure we only mine once per round
	var decodedExtraField types.ExtraFields_v2
	err = utils.DecodeBytesExtraFields(header.Extra, &decodedExtraField)
	if err != nil {
		log.Error("[Seal] Error when decode extra field to get the round number from v2 block during sealing", "Hash", header.Hash().Hex(), "Number", header.Number.Uint64(), "Error", err)
		return nil, err
	}

	isEpochSwitch, _, err := x.IsEpochSwitch(header)
	if err != nil {
		log.Error("[Seal] IsEpochSwitch bug!", "err", err)
		return nil, err
	}
	if isEpochSwitch {
		parentHeader := chain.GetHeaderByHash(header.ParentHash)
		isMyTurn, err := x.yourturn(chain, decodedExtraField.Round, parentHeader, signer)

		if err != nil {
			log.Error("[Seal] Error checking myturn", "err", err, "round", decodedExtraField.Round, "signer", signer, "parentHeader", parentHeader)
			return nil, err
		}
		if isMyTurn { // if not myturn use Finalize to save file
			x.saveRewardToFile(header.Hash(), header.Number.Uint64())
		}
	}
	x.highestSelfMinedRound = decodedExtraField.Round

	return block.WithSeal(header), nil
}

// CalcDifficulty is the difficulty adjustment algorithm. It returns the difficulty
// that a new block should have based on the previous blocks in the chain and the
// current signer.
func (x *XDPoS_v2) CalcDifficulty(chain consensus.ChainReader, time uint64, parent *types.Header) *big.Int {
	return x.calcDifficulty(chain, parent, x.signer)
}

func (x *XDPoS_v2) IsAuthorisedAddress(chain consensus.ChainReader, header *types.Header, address common.Address) bool {
	snap, err := x.GetSnapshot(chain, header)
	if err != nil {
		log.Error("[IsAuthorisedAddress] Can't get snapshot with at ", "number", header.Number, "hash", header.Hash().Hex(), "err", err)
		return false
	}
	for _, mn := range snap.NextEpochCandidates {
		if mn == address {
			return true
		}
	}
	return false
}

func (x *XDPoS_v2) GetSnapshot(chain consensus.ChainReader, header *types.Header) (*SnapshotV2, error) {
	number := header.Number.Uint64()
	log.Trace("get snapshot", "number", number)
	snap, err := x.getSnapshot(chain, number, false)
	if err != nil {
		return nil, err
	}
	return snap, nil
}

// UpdateMasternodes stores a gap block snapshot and caches it. The write path no
// longer goes through here: core.BlockChain derives the set with
// BuildSnapshotFromState, stores it in the same batch as the chain markers of the
// gap block and publishes it with CacheSnapshot. The method stays as part of the
// engine contract that the XDPoS adaptor exposes.
func (x *XDPoS_v2) UpdateMasternodes(chain consensus.ChainReader, header *types.Header, ms []utils.Masternode) error {
	number := header.Number.Uint64()
	log.Trace("[UpdateMasternodes]", "number", number, "hash", header.Hash())
	if number%x.config.Epoch != x.config.Epoch-x.config.Gap {
		return fmt.Errorf("[UpdateMasternodes] not gap block, number: %d, epoch: %d,gap: %d", number, x.config.Epoch, x.config.Gap)
	}

	masterNodes := []common.Address{}
	for _, m := range ms {
		masterNodes = append(masterNodes, m.Address)
	}

	x.lock.RLock()
	snap := NewSnapshot(number, header.Hash(), masterNodes)
	log.Info("[UpdateMasternodes] take snapshot", "number", number, "hash", header.Hash())
	x.lock.RUnlock()

	err := StoreSnapshot(snap, x.db)
	if err != nil {
		log.Error("[UpdateMasternodes] Error while store snapshot", "hash", header.Hash(), "currentRound", x.currentRound, "error", err)
		return err
	}
	x.snapshots.Add(snap.Hash, snap)

	log.Info("[UpdateMasternodes] New set of masternodes has been updated to snapshot", "number", snap.Number, "hash", snap.Hash)
	for i, n := range ms {
		log.Info("node", "i", i, "addr", n.Address, "stake", n.Stake)
	}

	return nil
}

// CacheSnapshot publishes a snapshot that the caller has already persisted, so
// that readers do not have to load it back. It must only be called once the
// write is durable: caching a snapshot whose write failed would serve a set the
// database does not have and hide the hole it was meant to close.
func (x *XDPoS_v2) CacheSnapshot(snap *SnapshotV2) {
	x.snapshots.Add(snap.Hash, snap)
}

// VerifyUncles implements consensus.Engine, always returning an error for any
// uncles as this consensus mechanism doesn't permit uncles.
func (x *XDPoS_v2) VerifyUncles(chain consensus.ChainReader, block *types.Block) error {
	if len(block.Uncles()) > 0 {
		return errors.New("uncles not allowed in XDPoS_v2")
	}
	return nil
}

func (x *XDPoS_v2) VerifyHeader(chain consensus.ChainReader, header *types.Header, fullVerify bool) error {
	err := x.verifyHeader(chain, header, nil, fullVerify)
	if err != nil {
		log.Debug("[VerifyHeader] Fail to verify header", "fullVerify", fullVerify, "blockNum", header.Number, "blockHash", header.Hash(), "error", err)
	}
	return err
}

// Verify a list of headers
func (x *XDPoS_v2) VerifyHeaders(chain consensus.ChainReader, headers []*types.Header, fullVerifies []bool, abort <-chan struct{}, results chan<- error) {
	go func() {
		for i, header := range headers {
			err := x.verifyHeader(chain, header, headers[:i], fullVerifies[i])
			if err != nil {
				log.Warn("[VerifyHeaders] Fail to verify header", "fullVerify", fullVerifies[i], "blockNum", header.Number, "blockHash", header.Hash(), "error", err)
			}
			select {
			case <-abort:
				return
			case results <- err:
			}
		}
	}()
}

/*
	SyncInfo workflow
*/
// Verify syncInfo and trigger process QC or TC if successful
func (x *XDPoS_v2) VerifySyncInfoMessage(chain consensus.ChainReader, syncInfo *types.SyncInfo) (bool, error) {
	/*
		1. Check QC and TC against highest QC TC. Skip if none of them need to be updated
		2. Verify items including:
				- verifyQC
				- verifyTC
		3. Broadcast(Not part of consensus)
	*/

	if (x.highestQuorumCert.ProposedBlockInfo.Round >= syncInfo.HighestQuorumCert.ProposedBlockInfo.Round) && (x.highestTimeoutCert.Round >= syncInfo.HighestTimeoutCert.Round) {
		log.Debug("[VerifySyncInfoMessage] Round from incoming syncInfo message is no longer qualified", "Highest QC Round", x.highestQuorumCert.ProposedBlockInfo.Round, "Incoming SyncInfo QC Round", syncInfo.HighestQuorumCert.ProposedBlockInfo.Round, "highestTimeoutCert Round", x.highestTimeoutCert.Round, "Incoming syncInfo TC Round", syncInfo.HighestTimeoutCert.Round)
		return false, nil
	}

	err := x.verifyQC(chain, syncInfo.HighestQuorumCert, nil, true)
	if err != nil {
		log.Warn("[VerifySyncInfoMessage] SyncInfo message verification failed due to QC", "blockNum", syncInfo.HighestQuorumCert.ProposedBlockInfo.Number, "round", syncInfo.HighestQuorumCert.ProposedBlockInfo.Round, "error", err)
		return false, err
	}

	if !isBlankTC(syncInfo.HighestTimeoutCert) {
		err = x.verifyTC(chain, syncInfo.HighestTimeoutCert)
		if err != nil {
			log.Warn("[VerifySyncInfoMessage] SyncInfo message verification failed due to TC", "gapNum", syncInfo.HighestTimeoutCert.GapNumber, "round", syncInfo.HighestTimeoutCert.Round, "error", err)
			if syncInfo.HighestQuorumCert.ProposedBlockInfo.Round <= x.highestQuorumCert.ProposedBlockInfo.Round {
				return false, err
			}
			// The verified newer QC still counts: the TC is replaced by this node's own.
			syncInfo.HighestTimeoutCert = x.highestTimeoutCert
		}
	} else {
		log.Debug("[VerifySyncInfoMessage] Detected blank TC, sender has no TC yet (fresh restart or new chain), skipping TC verification", "qcRound", syncInfo.HighestQuorumCert.ProposedBlockInfo.Round, "qcNumber", syncInfo.HighestQuorumCert.ProposedBlockInfo.Number, "qcHash", syncInfo.HighestQuorumCert.ProposedBlockInfo.Hash)
	}

	return true, nil
}

func (x *XDPoS_v2) SyncInfoHandler(chain consensus.ChainReader, syncInfo *types.SyncInfo) error {
	x.lock.Lock()
	defer x.lock.Unlock()
	/*
		1. processQC
		2. processTC
	*/
	err := x.processQC(chain, syncInfo.HighestQuorumCert)
	if err != nil {
		return err
	}
	return x.processTC(chain, syncInfo.HighestTimeoutCert)
}

/*
Vote workflow
*/
func (x *XDPoS_v2) VerifyVoteMessage(chain consensus.ChainReader, vote *types.Vote) (bool, error) {
	/*
		  1. Check vote round with current round for fast fail(disqualified)
		  2. Get masterNode list from snapshot by using vote.GapNumber
		  3. Check signature:
					- Use ecRecover to get the public key
					- Use the above public key to find out the xdc address
					- Use the above xdc address to check against the master node list from step 1(For the running epoch)
			4. Broadcast(Not part of consensus)
	*/
	if vote.ProposedBlockInfo.Round < x.currentRound {
		log.Debug("[VerifyVoteMessage] Disqualified vote message as the proposed round does not match currentRound", "voteHash", vote.Hash(), "voteProposedBlockInfoRound", vote.ProposedBlockInfo.Round, "currentRound", x.currentRound)
		return false, nil
	}

	snapshot, err := x.getSnapshot(chain, vote.GapNumber, true)
	if err != nil {
		log.Error("[VerifyVoteMessage] fail to get snapshot for a vote message", "blockNum", vote.ProposedBlockInfo.Number, "blockHash", vote.ProposedBlockInfo.Hash, "voteHash", vote.Hash(), "error", err.Error())
		return false, err
	}
	voteDigest := types.VoteSigHash(&types.VoteForSign{
		ProposedBlockInfo: vote.ProposedBlockInfo,
		GapNumber:         vote.GapNumber,
	})
	verified, signer, err := x.verifyRoleSignature(chain, pqRoleVote, vote.GapNumber, voteDigest,
		func() []byte { return x.voteMessage(vote.ProposedBlockInfo, vote.GapNumber) },
		vote.Signature, snapshot.NextEpochCandidates, x.profileVote(vote.ProposedBlockInfo, vote.GapNumber))
	if err != nil {
		for i, mn := range snapshot.NextEpochCandidates {
			log.Warn("[VerifyVoteMessage] Master node list item", "index", i, "Master node", mn.Hex())
		}
		log.Warn("[VerifyVoteMessage] Error while verifying vote message", "votedBlockNum", vote.ProposedBlockInfo.Number.Uint64(), "votedBlockHash", vote.ProposedBlockInfo.Hash.Hex(), "voteHash", vote.Hash(), "error", err.Error())
		return false, err
	}
	vote.SetSigner(signer)

	return verified, nil
}

// Consensus entry point for processing vote message to produce QC
func (x *XDPoS_v2) VoteHandler(chain consensus.ChainReader, voteMsg *types.Vote) error {
	x.lock.Lock()
	defer x.lock.Unlock()
	return x.voteHandler(chain, voteMsg)
}

/*
	Timeout workflow
*/
// Verify timeout message type from peers in bft.go
/*
		1. Get master node list by timeout msg round
	  2. Check signature:
				- Use ecRecover to get the public key
				- Use the above public key to find out the xdc address
				- Use the above xdc address to check against the master node list from step 1(For the running epoch)
		3. Broadcast(Not part of consensus)
*/
func (x *XDPoS_v2) VerifyTimeoutMessage(chain consensus.ChainReader, timeoutMsg *types.Timeout) (bool, error) {
	if timeoutMsg.Round < x.currentRound {
		log.Debug("[VerifyTimeoutMessage] Disqualified timeout message as the proposed round does not match currentRound", "timeoutHash", timeoutMsg.Hash(), "timeoutRound", timeoutMsg.Round, "currentRound", x.currentRound)
		return false, nil
	}
	snap, err := x.getSnapshot(chain, timeoutMsg.GapNumber, true)
	if err != nil || snap == nil {
		log.Error("[VerifyTimeoutMessage] Fail to get snapshot when verifying timeout message!", "messageGapNumber", timeoutMsg.GapNumber, "err", err)
		return false, err
	}
	if len(snap.NextEpochCandidates) == 0 {
		log.Error("[VerifyTimeoutMessage] cannot find NextEpochCandidates from snapshot", "messageGapNumber", timeoutMsg.GapNumber)
		return false, errors.New("empty master node lists from snapshot")
	}

	timeoutDigest := types.TimeoutSigHash(&types.TimeoutForSign{
		Round:     timeoutMsg.Round,
		GapNumber: timeoutMsg.GapNumber,
	})
	verified, signer, err := x.verifyRoleSignature(chain, pqRoleTimeout, timeoutMsg.GapNumber, timeoutDigest,
		func() []byte { return x.timeoutMessage(timeoutMsg.Round, timeoutMsg.GapNumber) },
		timeoutMsg.Signature, snap.NextEpochCandidates, x.profileTimeout(timeoutMsg.Round, timeoutMsg.GapNumber))

	if err != nil {
		log.Warn("[VerifyTimeoutMessage] cannot verify timeout signature", "err", err)
		return false, err
	}

	timeoutMsg.SetSigner(signer)
	return verified, nil
}

/*
Entry point for handling timeout message to process below:
*/
func (x *XDPoS_v2) TimeoutHandler(blockChainReader consensus.ChainReader, timeout *types.Timeout) error {
	x.lock.Lock()
	defer x.lock.Unlock()
	return x.timeoutHandler(blockChainReader, timeout)
}

/*
Proposed Block workflow
*/
func (x *XDPoS_v2) ProposedBlockHandler(chain consensus.ChainReader, blockHeader *types.Header) error {
	x.lock.Lock()
	defer x.lock.Unlock()

	// Get QC and Round from Extra
	quorumCert, round, _, err := x.getExtraFields(blockHeader)
	if err != nil {
		return err
	}
	// A v0.6 header: the QC with its signatures, from the sidecar.
	if x3, err := x.checkV06Layout(blockHeader); err == nil && x3 != nil {
		if _, qc, err := x.v06Expand(blockHeader, x3); err == nil && qc != nil {
			quorumCert = qc
		}
	}

	// Generate blockInfo
	blockInfo := &types.BlockInfo{
		Hash:   blockHeader.Hash(),
		Round:  round,
		Number: blockHeader.Number,
	}
	err = x.processQC(chain, quorumCert)
	if err != nil {
		log.Error("[ProposedBlockHandler] Fail to processQC", "QC proposed blockInfo round number", quorumCert.ProposedBlockInfo.Round, "QC proposed blockInfo hash", quorumCert.ProposedBlockInfo.Hash)
		return err
	}

	allow := x.allowedToSend(chain, blockHeader, "vote")
	if !allow || x.lagging(chain, chain.CurrentHeader()) {
		return nil
	}

	verified, err := x.verifyVotingRule(chain, blockInfo, quorumCert)
	if err != nil {
		return err
	}
	if verified {
		return x.sendVote(chain, blockInfo)
	}

	return nil
}

/*
	QC & TC Utils
*/

// To be used by different message verification. Verify local DB block info against the received block information(i.e hash, blockNum, round)
func (x *XDPoS_v2) VerifyBlockInfo(blockChainReader consensus.ChainReader, blockInfo *types.BlockInfo, blockHeader *types.Header) error {
	/*
		1. Check if is able to get header by hash from the chain
		2. Check the header from step 1 matches what's in the blockInfo. This includes the block number and the round
	*/
	if blockHeader == nil {
		blockHeader = blockChainReader.GetHeaderByHash(blockInfo.Hash)
		if blockHeader == nil {
			log.Warn("[VerifyBlockInfo] No such header in the chain", "BlockInfoHash", blockInfo.Hash.Hex(), "BlockInfoNum", blockInfo.Number, "BlockInfoRound", blockInfo.Round, "currentHeaderNum", blockChainReader.CurrentHeader().Number)
			return fmt.Errorf("[VerifyBlockInfo] header doesn't exist for the received blockInfo at hash: %v", blockInfo.Hash.Hex())
		}
	} else {
		// If blockHeader present, then its value shall consistent with what's provided in the blockInfo
		if blockHeader.Hash() != blockInfo.Hash {
			log.Warn("[VerifyBlockInfo] BlockHeader and blockInfo mismatch", "BlockInfoHash", blockInfo.Hash.Hex(), "BlockHeaderHash", blockHeader.Hash())
			return errors.New("[VerifyBlockInfo] Provided blockheader does not match what's in the blockInfo")
		}
	}

	if blockHeader.Number.Cmp(blockInfo.Number) != 0 {
		log.Warn("[VerifyBlockInfo] Block Number mismatch", "BlockInfoHash", blockInfo.Hash.Hex(), "BlockInfoNum", blockInfo.Number, "BlockInfoRound", blockInfo.Round, "blockHeaderNum", blockHeader.Number)
		return fmt.Errorf("[VerifyBlockInfo] chain header number does not match for the received blockInfo at hash: %v", blockInfo.Hash.Hex())
	}

	// Switch block is a v1 block, there is no valid extra to decode, nor its round
	if blockInfo.Number.Cmp(x.config.V2.SwitchBlock) == 0 {
		if blockInfo.Round != 0 {
			log.Error("[VerifyBlockInfo] Switch block round is not 0", "BlockInfoHash", blockInfo.Hash.Hex(), "BlockInfoNum", blockInfo.Number, "BlockInfoRound", blockInfo.Round, "blockHeaderNum", blockHeader.Number)
			return errors.New("[VerifyBlockInfo] switch block round have to be 0")
		}
		return nil
	}
	// Check round

	_, round, _, err := x.getExtraFields(blockHeader)
	if err != nil {
		log.Error("[VerifyBlockInfo] Fail to decode extra field", "BlockInfoHash", blockInfo.Hash.Hex(), "BlockInfoNum", blockInfo.Number, "BlockInfoRound", blockInfo.Round, "blockHeaderNum", blockHeader.Number)
		return err
	}
	if round != blockInfo.Round {
		log.Warn("[VerifyBlockInfo] Block extra round mismatch with blockInfo", "BlockInfoHash", blockInfo.Hash.Hex(), "BlockInfoNum", blockInfo.Number, "BlockInfoRound", blockInfo.Round, "blockHeaderNum", blockHeader.Number, "blockRound", round)
		return fmt.Errorf("[VerifyBlockInfo] chain block's round does not match from blockInfo at hash: %v and block round: %v, blockInfo Round: %v", blockInfo.Hash.Hex(), round, blockInfo.Round)
	}

	return nil
}

// verifyQC checks the signatures and the block info of a quorum certificate.
//
// fromPeer is set for a QC that did not arrive in a header (SyncInfo): in a hybrid
// epoch it is then checked in full, with the ML-DSA halves under the Vote keys of
// the epoch. For a QC in a header being imported the ML-DSA halves are checked in
// import order by VerifyPQSeal, so only the ECDSA halves are checked here.
func (x *XDPoS_v2) verifyQC(blockChainReader consensus.ChainReader, quorumCert *types.QuorumCert, parents []*types.Header, fromPeer bool) error {
	if quorumCert == nil {
		log.Warn("[verifyQC] QC is Nil")
		return utils.ErrInvalidQC
	}

	// Find the parent header from the parents slice if available
	var parentHeader *types.Header
	if len(parents) != 0 {
		parentHeader = parents[len(parents)-1]
	}
	epochInfo, err := x.getEpochSwitchInfo(blockChainReader, parents, quorumCert.ProposedBlockInfo.Hash)
	// A peer's QC may certify a block whose header has not arrived yet (the QC travels ahead of
	// the block): it is checked with the epoch of the head, as xOneRS does, and the gap check
	// below refuses it when that block opened another epoch.
	unknown := false
	if err != nil && len(parents) == 0 && fromPeer {
		if epochInfo, err = x.unknownQCEpoch(blockChainReader, quorumCert); err == nil {
			unknown = true
		}
	}
	if err != nil {
		if fromPeer && quorumCert.ProposedBlockInfo.Number.Cmp(blockChainReader.CurrentHeader().Number) > 0 {
			// catching up: a QC far above the head waits for the sync, which brings its block
			log.Debug("[verifyQC] QC block above the head is not imported yet", "number", quorumCert.ProposedBlockInfo.Number, "err", err)
		} else {
			log.Error("[verifyQC] Error when getting epoch switch Info to verify QC", "Error", err)
		}
		return errors.New("fail to verify QC due to failure in getting epoch switch info")
	}

	signedVoteObj := types.VoteSigHash(&types.VoteForSign{
		ProposedBlockInfo: quorumCert.ProposedBlockInfo,
		GapNumber:         quorumCert.GapNumber,
	})

	qcRound := quorumCert.ProposedBlockInfo.Round
	certThreshold := x.config.V2.Config(uint64(qcRound)).CertThreshold

	// In a hybrid PQ epoch the signatures are 3,374-byte hybrid seals; use
	// hybridQCSigners (ECDSA halves only on import — ML-DSA checked by VerifyPQSeal).
	var signatures []types.Signature
	gap, epochIdx, hybrid := x.pqCertEpoch(epochInfo)
	if x.profileActive(quorumCert.ProposedBlockInfo.Number.Uint64()) {
		// Profile chain: keys come from the config, so every QC (import or
		// peer) is checked whole. One refused item refuses the QC.
		prof := x.profileVote(quorumCert.ProposedBlockInfo, quorumCert.GapNumber)
		sigs, signers, perr := prof.certSigners(quorumCert.Signatures, epochInfo.MasternodesLen)
		if perr != nil {
			log.Error("[verifyQC] profile signature refused", "qcBlockNum", quorumCert.ProposedBlockInfo.Number, "error", perr)
			return fmt.Errorf("%w: %v", utils.ErrInvalidQCSignatures, perr)
		}
		for _, s := range signers {
			if !slices.Contains(epochInfo.Masternodes, s) {
				return fmt.Errorf("%w: signer %v not in masternodes", utils.ErrInvalidQCSignatures, s)
			}
		}
		signatures = sigs
		hybrid = true
	} else if hybrid {
		signatures, err = x.hybridQCSigners(blockChainReader, quorumCert, gap, epochIdx, epochInfo.Masternodes, fromPeer)
		if err != nil {
			log.Error("[verifyQC] hybridQCSigners error", "qcBlockNum", quorumCert.ProposedBlockInfo.Number, "error", err)
			return fmt.Errorf("%w: %v", utils.ErrInvalidQCSignatures, err)
		}
	} else {
		var duplicates []types.Signature
		signatures, duplicates, err = RecoverUniqueSigners(signedVoteObj, quorumCert.Signatures)
		if err != nil {
			log.Error("[verifyQC] Error while getting unique signatures from QC", "qcBlockNum", quorumCert.ProposedBlockInfo.Number, "qcRound", quorumCert.ProposedBlockInfo.Round, "qcBlockHash", quorumCert.ProposedBlockInfo.Hash, "qcSignLen", len(quorumCert.Signatures), "error", err)
			return err
		}
		if len(duplicates) != 0 {
			for _, d := range duplicates {
				log.Warn("[verifyQC] duplicated signature in QC", "duplicate", common.Bytes2Hex(d))
			}
		}
	}

	if (qcRound > 0) && (signatures == nil || float64(len(signatures)) < float64(epochInfo.MasternodesLen)*certThreshold) {
		//First V2 Block QC, QC Signatures is initial nil
		log.Warn("[verifyHeader] Invalid QC Signature is nil or less then config", "QCNumber", quorumCert.ProposedBlockInfo.Number, "LenSignatures", len(signatures), "CertThreshold", float64(epochInfo.MasternodesLen)*certThreshold)
		return utils.ErrInvalidQCSignatures
	}
	start := time.Now()

	// Classical-epoch per-signature masternode membership check; hybrid epochs are
	// already checked inside hybridQCSigners.
	var eg *errgroup.Group
	var ctx context.Context
	eg, ctx = errgroup.WithContext(context.Background())
	eg.SetLimit(runtime.NumCPU())
	if !hybrid {
		for _, sig := range signatures {
			eg.Go(func() error {
				select {
				case <-ctx.Done():
					return ctx.Err()
				default:
					verified, _, err := x.verifyMsgSignature(types.VoteSigHash(&types.VoteForSign{
						ProposedBlockInfo: quorumCert.ProposedBlockInfo,
						GapNumber:         quorumCert.GapNumber,
					}), sig, epochInfo.Masternodes)
					if err != nil {
						log.Error("[verifyQC] Error while verfying QC message signatures", "Error", err)
						return errors.New("error while verfying QC message signatures")
					}
					if !verified {
						log.Warn("[verifyQC] Signature not verified doing QC verification", "QC", quorumCert)
						return errors.New("fail to verify QC due to signature mis-match")
					}
					return nil
				}
			})
		}
	}
	err = eg.Wait()

	elapsed := time.Since(start)
	log.Debug("[verifyQC] time verify message signatures of qc", "elapsed", elapsed)
	if err != nil {
		return err
	}
	epochSwitchNumber := epochInfo.EpochSwitchBlockInfo.Number.Uint64()
	gapNumber := epochSwitchNumber - epochSwitchNumber%x.config.Epoch
	if gapNumber > x.config.Gap {
		gapNumber -= x.config.Gap
	} else {
		gapNumber = 0
	}
	if gapNumber != quorumCert.GapNumber {
		log.Error("[verifyQC] QC gap number mismatch", "epochSwitchNumber", epochSwitchNumber, "BlockNum", quorumCert.ProposedBlockInfo.Number, "BlockInfoHash", quorumCert.ProposedBlockInfo.Hash, "Gap", quorumCert.GapNumber, "GapShouldBe", gapNumber)
		return fmt.Errorf("gap number mismatch QC Gap %d, shouldBe %d", quorumCert.GapNumber, gapNumber)
	}

	if unknown {
		return nil // the block's number and round are checked when its header is imported
	}
	return x.VerifyBlockInfo(blockChainReader, quorumCert.ProposedBlockInfo, parentHeader)
}

// maxUnknownQCAhead bounds how far above the head the block of a QC with no local header may be.
const maxUnknownQCAhead = 2

// unknownQCEpoch is the epoch of the head, for a QC of a block that is not held and lies at most
// maxUnknownQCAhead above the head.
func (x *XDPoS_v2) unknownQCEpoch(chain consensus.ChainReader, qc *types.QuorumCert) (*types.EpochSwitchInfo, error) {
	head := chain.CurrentHeader()
	n := qc.ProposedBlockInfo.Number
	if head == nil || n == nil || chain.GetHeaderByHash(qc.ProposedBlockInfo.Hash) != nil ||
		n.Uint64() <= head.Number.Uint64() || n.Uint64() > head.Number.Uint64()+maxUnknownQCAhead {
		return nil, fmt.Errorf("QC block %v is not held and not just above the head", n)
	}
	return x.getEpochSwitchInfo(chain, nil, head.Hash())
}

// Update local QC variables including highestQC & lockQuorumCert, as well as commit the blocks that satisfy the algorithm requirements
func (x *XDPoS_v2) processQC(blockChainReader consensus.ChainReader, incomingQuorumCert *types.QuorumCert) error {
	log.Trace("[processQC][Before]", "HighQC", x.highestQuorumCert)
	// 1. Update HighestQC; a signed QC replaces an unsigned one of its round (the QC of a v0.6
	// header carries no signatures when its sidecar is not read)
	if in, cur := incomingQuorumCert, x.highestQuorumCert; in.ProposedBlockInfo.Round > cur.ProposedBlockInfo.Round ||
		(in.ProposedBlockInfo.Round == cur.ProposedBlockInfo.Round && in.ProposedBlockInfo.Hash == cur.ProposedBlockInfo.Hash && len(cur.Signatures) == 0 && len(in.Signatures) > 0) {
		log.Debug("[processQC] update x.highestQuorumCert", "blockNum", incomingQuorumCert.ProposedBlockInfo.Number, "round", incomingQuorumCert.ProposedBlockInfo.Round, "hash", incomingQuorumCert.ProposedBlockInfo.Hash)
		x.highestQuorumCert = incomingQuorumCert
	}
	// 2. Get QC from header and update lockQuorumCert(lockQuorumCert is the parent of highestQC)
	proposedBlockHeader := blockChainReader.GetHeaderByHash(incomingQuorumCert.ProposedBlockInfo.Hash)
	if proposedBlockHeader == nil && incomingQuorumCert == x.highestQuorumCert {
		// A verified QC of a block not imported yet (SyncInfo ahead of the block): the round
		// moves on at once; the lock and commits follow when the block is imported.
		if incomingQuorumCert.ProposedBlockInfo.Round >= x.currentRound {
			x.setNewRound(blockChainReader, incomingQuorumCert.ProposedBlockInfo.Round+1)
		}
		return nil
	}
	if proposedBlockHeader == nil {
		log.Error("[processQC] Block not found using the QC", "quorumCert.ProposedBlockInfo.Hash", incomingQuorumCert.ProposedBlockInfo.Hash, "incomingQuorumCert.ProposedBlockInfo.Number", incomingQuorumCert.ProposedBlockInfo.Number)
		return fmt.Errorf("block not found, number: %v, hash: %v", incomingQuorumCert.ProposedBlockInfo.Number, incomingQuorumCert.ProposedBlockInfo.Hash)
	}
	if proposedBlockHeader.Number.Cmp(x.config.V2.SwitchBlock) > 0 {
		// Extra field contain parent information
		proposedBlockQuorumCert, round, _, err := x.getExtraFields(proposedBlockHeader)
		if err != nil {
			return err
		}
		if x.lockQuorumCert == nil || proposedBlockQuorumCert.ProposedBlockInfo.Round > x.lockQuorumCert.ProposedBlockInfo.Round {
			x.lockQuorumCert = proposedBlockQuorumCert
		}

		proposedBlockRound := &round
		// 3. Update commit block info
		_, err = x.commitBlocks(blockChainReader, proposedBlockHeader, proposedBlockRound, incomingQuorumCert)
		if err != nil {
			log.Error("[processQC] Error while to commitBlocks", "proposedBlockRound", proposedBlockRound)
			return err
		}
	}
	// 4. Set new round
	if incomingQuorumCert.ProposedBlockInfo.Round >= x.currentRound {
		x.setNewRound(blockChainReader, incomingQuorumCert.ProposedBlockInfo.Round+1)
	}
	log.Trace("[processQC][After]", "HighQC", x.highestQuorumCert)
	return nil
}

/*
1. Set currentRound = QC round + 1 (or TC round +1)
2. Reset timer
3. Reset vote and timeout Pools
4. Send signal to miner
*/
func (x *XDPoS_v2) setNewRound(blockChainReader consensus.ChainReader, round types.Round) {
	log.Info("[setNewRound] new round and reset pools and workers", "round", round)
	x.currentRound = round
	x.timeoutCount = 0
	x.timeoutWorker.Reset(blockChainReader, x.currentRound, x.highestQuorumCert.ProposedBlockInfo.Round)
	// timeouts of the rounds left behind go; those of this round, which may have arrived
	// a moment before the node entered it, are kept
	for _, k := range x.timeoutPool.PoolObjKeysList() {
		if r, err := strconv.ParseUint(strings.Split(k, ":")[0], 10, 64); err != nil || types.Round(r) < round {
			x.timeoutPool.ClearByPoolKey(k)
		}
	}
	// don't need to clean vote pool, we have other process to clean and it's not good to clean here, some edge case may break
	// for example round gets bump during collecting vote, so we have to keep vote.

	// send signal to newRoundCh, but if full don't send
	select {
	case x.newRoundCh <- round:
	default:
	}
}

func (x *XDPoS_v2) broadcastToBftChannel(msg interface{}) {
	go func() {
		x.BroadcastCh <- msg
	}()
}

func (x *XDPoS_v2) getSyncInfo() *types.SyncInfo {
	return &types.SyncInfo{
		HighestQuorumCert:  x.highestQuorumCert,
		HighestTimeoutCert: x.highestTimeoutCert,
	}
}

// Find parent and grandparent, check round number, if so, commit grandparent(grandGrandParent of currentBlock)
func (x *XDPoS_v2) commitBlocks(blockChainReader consensus.ChainReader, proposedBlockHeader *types.Header, proposedBlockRound *types.Round, incomingQc *types.QuorumCert) (bool, error) {
	// XDPoS v1.0 switch to v2.0, skip commit
	if big.NewInt(0).Sub(proposedBlockHeader.Number, big.NewInt(2)).Cmp(x.config.V2.SwitchBlock) <= 0 {
		return false, nil
	}
	// Find the last two parent block and check their rounds are the continuous
	parentBlock := blockChainReader.GetHeaderByHash(proposedBlockHeader.ParentHash)
	if parentBlock == nil {
		log.Error("[commitBlocks] Fail to get header by parent hash", "hash", proposedBlockHeader.ParentHash)
		return false, fmt.Errorf("commitBlocks fail to get header by parent hash: %v", proposedBlockHeader.ParentHash)
	}

	_, round, _, err := x.getExtraFields(parentBlock)
	if err != nil {
		log.Error("Fail to execute first DecodeBytesExtraFields for committing block", "ProposedBlockHash", proposedBlockHeader.Hash())
		return false, err
	}
	if *proposedBlockRound-1 != round {
		log.Info("[commitBlocks] Rounds not continuous(parent) found when committing block", "proposedBlockRound", *proposedBlockRound, "decodedExtraField.Round", round, "proposedBlockHeaderHash", proposedBlockHeader.Hash())
		return false, nil
	}

	// If parent round is continuous, we check grandparent
	grandParentBlock := blockChainReader.GetHeaderByHash(parentBlock.ParentHash)
	if grandParentBlock == nil {
		log.Error("[commitBlocks] Fail to get header by grandparent hash", "hash", parentBlock.ParentHash)
		return false, fmt.Errorf("commitBlocks fail to get header by grandparent hash: %v", parentBlock.ParentHash)
	}
	_, round, _, err = x.getExtraFields(grandParentBlock)
	if err != nil {
		log.Error("Fail to execute second DecodeBytesExtraFields for committing block", "parentBlockHash", parentBlock.Hash())
		return false, err
	}
	if *proposedBlockRound-2 != round {
		log.Info("[commitBlocks] Rounds not continuous(grand parent) found when committing block", "proposedBlockRound", *proposedBlockRound, "decodedExtraField.Round", round, "proposedBlockHeaderHash", proposedBlockHeader.Hash())
		return false, nil
	}

	if x.highestCommitBlock != nil && (x.highestCommitBlock.Round >= round || x.highestCommitBlock.Number.Cmp(grandParentBlock.Number) == 1) {
		return false, nil
	}

	// Process Commit
	x.highestCommitBlock = &types.BlockInfo{
		Number: grandParentBlock.Number,
		Hash:   grandParentBlock.Hash(),
		Round:  round,
	}
	log.Info("Successfully commit and confirm block from continuous 3 blocks", "num", x.highestCommitBlock.Number, "round", x.highestCommitBlock.Round, "hash", x.highestCommitBlock.Hash)
	// Perform forensics related operation
	headerQcToBeCommitted := []types.Header{*parentBlock, *proposedBlockHeader}
	go x.ForensicsProcessor.ForensicsMonitoring(blockChainReader, x, headerQcToBeCommitted, *incomingQc)
	return true, nil
}

// Get master nodes over extra data of epoch switch block.
func (x *XDPoS_v2) GetMasternodesFromEpochSwitchHeader(epochSwitchHeader *types.Header) []common.Address {
	if epochSwitchHeader == nil {
		log.Error("[GetMasternodesFromEpochSwitchHeader] use nil epoch switch block to get master nodes")
		return []common.Address{}
	}
	masternodes := make([]common.Address, len(epochSwitchHeader.Validators)/common.AddressLength)
	for i := 0; i < len(masternodes); i++ {
		copy(masternodes[i][:], epochSwitchHeader.Validators[i*common.AddressLength:])
	}

	return masternodes
}

// Given header, get master node from the epoch switch block of that epoch
func (x *XDPoS_v2) GetMasternodes(chain consensus.ChainReader, header *types.Header) []common.Address {
	epochSwitchInfo, err := x.getEpochSwitchInfo(chain, []*types.Header{header}, header.Hash())
	if err != nil {
		log.Error("[GetMasternodes] Adaptor v2 getEpochSwitchInfo has error", "err", err)
		return []common.Address{}
	}
	return epochSwitchInfo.Masternodes
}

// Given header, get master node from the epoch switch block of that epoch
func (x *XDPoS_v2) GetPenalties(chain consensus.ChainReader, header *types.Header) []common.Address {
	epochSwitchInfo, err := x.getEpochSwitchInfo(chain, []*types.Header{header}, header.Hash())
	if err != nil {
		log.Error("[GetPenalties] Adaptor v2 getEpochSwitchInfo has error", "err", err)
		return []common.Address{}
	}
	return epochSwitchInfo.Penalties
}

func (x *XDPoS_v2) GetStandbynodes(chain consensus.ChainReader, header *types.Header) []common.Address {
	epochSwitchInfo, err := x.getEpochSwitchInfo(chain, []*types.Header{header}, header.Hash())
	if err != nil {
		log.Error("[GetStandbynodes] Adaptor v2 getEpochSwitchInfo has error", "err", err)
		return []common.Address{}
	}
	return epochSwitchInfo.Standbynodes
}

// Calculate masternodes for a block number and parent hash. In V2, truncating candidates[:MaxMasternodes] is done in this function.
func (x *XDPoS_v2) calcMasternodes(chain consensus.ChainReader, blockNum *big.Int, parentHash common.Hash, round types.Round) ([]common.Address, []common.Address, error) {
	// using new max masterndoes
	maxMasternodes := x.config.V2.Config(uint64(round)).MaxMasternodes
	snap, err := x.getSnapshot(chain, blockNum.Uint64(), false)
	if err != nil {
		log.Error("[calcMasternodes] Adaptor v2 getSnapshot has error", "err", err)
		return nil, nil, err
	}
	candidates := snap.NextEpochCandidates

	if blockNum.Cmp(new(big.Int).Add(x.config.V2.SwitchBlock, big.NewInt(1))) == 0 {
		log.Info("[calcMasternodes] examing first v2 block")
		if len(candidates) > maxMasternodes {
			candidates = candidates[:maxMasternodes]
		}
		return candidates, []common.Address{}, nil
	}

	if x.HookPenalty == nil {
		log.Info("[calcMasternodes] no hook penalty defined")
		if len(candidates) > maxMasternodes {
			candidates = candidates[:maxMasternodes]
		}
		return candidates, []common.Address{}, nil
	}

	penalties, err := x.HookPenalty(chain, blockNum, parentHash, candidates)
	if err != nil {
		log.Error("[calcMasternodes] Adaptor v2 HookPenalty has error", "err", err)
		return nil, nil, err
	}
	masternodes := common.RemoveItemFromArray(candidates, penalties)
	if len(masternodes) > maxMasternodes {
		masternodes = masternodes[:maxMasternodes]
	}

	return masternodes, penalties, nil
}

// Given hash, get master node from the epoch switch block of the epoch
func (x *XDPoS_v2) GetMasternodesByHash(chain consensus.ChainReader, hash common.Hash) []common.Address {
	epochSwitchInfo, err := x.getEpochSwitchInfo(chain, nil, hash)
	if err != nil {
		log.Error("[GetMasternodes] Adaptor v2 getEpochSwitchInfo has error, potentially bug", "err", err)
		return []common.Address{}
	}
	return epochSwitchInfo.Masternodes
}

// Given hash, get master node from the epoch switch block of the previous `limit` epoch
func (x *XDPoS_v2) GetPreviousPenaltyByHash(chain consensus.ChainReader, hash common.Hash, limit int) []common.Address {
	currentEpochSwitchInfo, err := x.getEpochSwitchInfo(chain, nil, hash)
	if err != nil {
		log.Error("[GetPreviousPenaltyByHash] Adaptor v2 getPreviousEpochSwitchInfoByHash has error, potentially bug", "err", err)
		return []common.Address{}
	}
	if limit == 0 {
		return currentEpochSwitchInfo.Penalties
	}
	epochNum := x.config.V2.SwitchEpoch + uint64(currentEpochSwitchInfo.EpochSwitchBlockInfo.Round)/x.config.Epoch
	if epochNum < uint64(limit) {
		// avoid negative number
		log.Error("[GetPreviousPenaltyByHash] Adaptor v2 getPreviousEpochSwitchInfoByHash has error, too large limit", "limit", limit)
		return []common.Address{}
	}
	_, header, err := x.binarySearchBlockByEpochNumber(chain, epochNum-uint64(limit), currentEpochSwitchInfo.EpochSwitchBlockInfo.Number.Uint64()-x.config.Epoch*uint64(limit), currentEpochSwitchInfo.EpochSwitchParentBlockInfo.Number.Uint64())
	if err != nil {
		log.Error("[GetPreviousPenaltyByHash] Adaptor v2 getPreviousEpochSwitchInfoByHash has error, potentially bug", "err", err)
		return []common.Address{}
	}
	return common.ExtractAddressFromBytes(header.Penalties)
}

func (x *XDPoS_v2) FindParentBlockToAssign(chain consensus.ChainReader) *types.Block {
	parent := chain.GetBlock(x.highestQuorumCert.ProposedBlockInfo.Hash, x.highestQuorumCert.ProposedBlockInfo.Number.Uint64())
	if parent == nil && x.highestQuorumCert.ProposedBlockInfo.Number.Cmp(chain.CurrentHeader().Number) > 0 {
		// catching up: the QC block is above the head and is imported shortly
		log.Debug("[FindParentBlockToAssign] the highest QC block is not imported yet", "number", x.highestQuorumCert.ProposedBlockInfo.Number)
	} else if parent == nil {
		log.Warn("[FindParentBlockToAssign] Can not find parent block from highestQC proposedBlockInfo", "x.highestQuorumCert.ProposedBlockInfo.Hash", x.highestQuorumCert.ProposedBlockInfo.Hash, "x.highestQuorumCert.ProposedBlockInfo.Number", x.highestQuorumCert.ProposedBlockInfo.Number.Uint64())
	}
	return parent
}

func (x *XDPoS_v2) allowedToSend(chain consensus.ChainReader, blockHeader *types.Header, sendType string) bool {
	// Don't hold the signFn for the whole signing operation
	x.signLock.RLock()
	signer, pqs := x.signer, x.pqSigner
	x.signLock.RUnlock()
	// Check if the node can send this sendType
	masterNodes := x.GetMasternodes(chain, blockHeader)
	for i, mn := range masterNodes {
		if signer == mn {
			log.Debug("[allowedToSend] Yes, I'm allowed to send", "sendType", sendType, "MyAddress", signer.Hex(), "Index in master node list", i)
			if pqs == nil && x.chainConfig.IsPQConsensus(blockHeader.Number) {
				x.warnNotSending(sendType, signer, "masternode has no PQ signer loaded (--pq.keyfile): "+
					"its classical 65 B signatures are refused by peers whose epoch has a registered key for it", time.Now())
			}
			return true
		}
	}
	for _, mn := range masterNodes {
		log.Debug("[allowedToSend] Master node list", "masterNodeAddress", mn.Hash())
	}
	log.Debug("[allowedToSend] Not in the Masternode list, not suppose to send message", "sendType", sendType, "MyAddress", signer.Hex())
	return false
}

// warnNotSending logs at warn level why a masternode with a signer sends an unusable
// consensus message, at most once a minute per reason. It reports whether it logged.
func (x *XDPoS_v2) warnNotSending(sendType string, signer common.Address, reason string, now time.Time) bool {
	if !x.pqWarn.allow("send-"+reason, now) {
		return false
	}
	log.Warn("[allowedToSend] "+reason, "sendType", sendType, "signer", signer)
	return true
}

// Periodlly execution(Attached to engine initialisation during "new"). Used for pool cleaning etc
func (x *XDPoS_v2) periodicJob() {
	go func() {
		ticker := time.NewTicker(utils.PeriodicJobPeriod * time.Second)
		defer ticker.Stop()
		for {
			<-ticker.C
			x.hygieneVotePool()
			x.hygieneTimeoutPool()
		}
	}()
}

func (x *XDPoS_v2) GetLatestCommittedBlockInfo() *types.BlockInfo {
	return x.highestCommitBlock
}

func (x *XDPoS_v2) saveRewardToFile(blockHash common.Hash, blockNumber uint64) {
	if len(common.StoreRewardFolder) == 0 {
		log.Info("[saveRewardToFile] Skip saving reward to file", "len(common.StoreRewardFolder)", len(common.StoreRewardFolder))
		return
	}

	x.lock.RLock()
	rewardsBlocknum := x.latestRewardBlocknum
	rewards, err := deepCloneJSON(x.latestReward)
	x.lock.RUnlock()
	if err != nil {
		log.Error("[saveRewardToFile] Error deep cloning latest reward", "err", err)
		return
	}

	if rewardsBlocknum != blockNumber {
		log.Error("[saveRewardToFile] Error blocknumber mismatch with latest reward state, this should not happen!!", "rewardsBlocknum", rewardsBlocknum, "blockNumber", blockNumber)
		return
	}

	data, err := json.MarshalIndent(rewards, "", "  ")
	if err != nil {
		log.Error("[saveRewardToFile] Error Marshalling rewards", "err", err, "rewards", rewards)
		return
	}

	filename := strconv.FormatUint(blockNumber, 10) + "." + blockHash.Hex()
	err = os.WriteFile(filepath.Join(common.StoreRewardFolder, filename), data, 0644)
	if err != nil {
		log.Error("[saveRewardToFile] Error when writing reward info", "filename", filename, "rewards", string(data), "err", err)
		return
	}

	log.Debug("[saveRewardToFile] Saved rewards", "filename", filename)
	log.Debug("[saveRewardToFile] Saved rewards", "rewards", string(data))
}

func deepCloneJSON(original map[string]interface{}) (map[string]interface{}, error) {
	data, err := json.Marshal(original)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal: %w", err)
	}

	var cloned map[string]interface{}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err = dec.Decode(&cloned); err != nil {
		return nil, fmt.Errorf("failed to unmarshal: %w", err)
	}

	return cloned, nil
}

func (x *XDPoS_v2) Config(r uint64) *params.V2Config {
	return x.config.V2.Config(r)
}

// maxHeadLag is how many blocks the head may be behind the best peer head (an announced block
// not yet imported) before the node stops proposing and voting.
const maxHeadLag = 2

// lagging reports a node that is not synced to the network: downloading, its head more than
// maxHeadLag behind the best peer head, or its highest QC naming a block above its head. Such a
// node neither proposes nor votes (xOneGo #170, xOneRS producer synced()): it would build on a
// stale parent and vote for blocks the network has left.
func (x *XDPoS_v2) lagging(chain consensus.ChainReader, head *types.Header) bool {
	if head == nil {
		return true
	}
	n := head.Number.Uint64()
	reason := ""
	switch {
	case x.HookSyncing != nil && x.HookSyncing():
		reason = "downloading"
	case x.HookPeerHead != nil && x.HookPeerHead() > n+maxHeadLag:
		reason = fmt.Sprintf("peer head %d", x.HookPeerHead())
	// the block the latest QC certifies may be one block ahead, on its way (the QC travels
	// ahead of it): that is no lag
	case x.highestQuorumCert != nil && x.highestQuorumCert.ProposedBlockInfo.Number.Uint64() > n+1:
		reason = fmt.Sprintf("highest QC block %d", x.highestQuorumCert.ProposedBlockInfo.Number)
	default:
		return false
	}
	if x.pqWarn.allow("lagging", time.Now()) {
		log.Warn("[lagging] head behind the network: not proposing or voting", "head", n, "behind", reason)
	}
	return true
}

// ErrStaleProposal is a proposal whose round is below the current round.
var ErrStaleProposal = errors.New("proposal for a round that has moved on")

// StaleProposal reports whether the V2 block header proposes for a round below the current
// round. Checked right before sealing and again before the sealed block is written and sent.
func (x *XDPoS_v2) StaleProposal(header *types.Header) bool {
	round, err := x.GetRoundNumber(header)
	if err != nil {
		return true
	}
	x.lock.RLock()
	defer x.lock.RUnlock()
	return round < x.currentRound
}

// HighestCerts returns the highest QC and TC this node holds.
func (x *XDPoS_v2) HighestCerts() (*types.QuorumCert, *types.TimeoutCert) {
	x.lock.RLock()
	defer x.lock.RUnlock()
	return x.highestQuorumCert, x.highestTimeoutCert
}
