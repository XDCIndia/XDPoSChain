package engine_v2

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"slices"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/XDPoS/utils"
)

// rosterGateSHA256 is the SHA-256 of testdata/roster/roster-gate.json.
const rosterGateSHA256 = "dd4910c5a66010d44143d34ee3ed10d06e2cd04bdcd9f0be860651de12867883"

// Quorum rows the shared file is required to carry, and the gate rows at
// those sizes plus the floor of 90.
var (
	rosterGateQuorumSizes = []int{108, 89, 73, 72, 60, 41}
	rosterGateFloorSizes  = []int{108, 89, 73, 72, 60, 41, 90}
)

const (
	rosterGateFloor  = 90
	rosterGateMargin = 17
	rosterGateLimit  = 24
)

// TestRosterGateVectors reads the shared roster-gate file and checks every
// row. Quorum uses the certificate comparison in verifyQC. Seat order uses
// utils.SortMasternodesByStakeDesc. Block import, voting and block production
// keep those two functions.
func TestRosterGateVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/roster/roster-gate.json")
	if err != nil {
		t.Fatalf("read roster-gate.json: %v", err)
	}
	wantSum, err := hex.DecodeString(rosterGateSHA256)
	if err != nil {
		t.Fatalf("decode pinned sha256: %v", err)
	}
	sum := sha256.Sum256(raw)
	if !slices.Equal(sum[:], wantSum) {
		t.Fatalf("roster-gate.json sha256 = %x, pinned %s", sum, rosterGateSHA256)
	}

	var doc rosterGateFile
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("decode roster-gate.json: %v", err)
	}
	if doc.Format != "xone-pq-roster-vectors/1" || doc.Suite != "roster-gate" {
		t.Fatalf("file format %q suite %q", doc.Format, doc.Suite)
	}
	if len(doc.Quorum) == 0 || len(doc.Gate) == 0 {
		t.Fatal("roster-gate.json has no rows")
	}

	seenID := map[string]struct{}{}
	var quorumSizes []int
	for _, row := range doc.Quorum {
		if _, ok := seenID[row.ID]; ok {
			t.Fatalf("duplicate id %s", row.ID)
		}
		seenID[row.ID] = struct{}{}
		quorumSizes = append(quorumSizes, row.Roster)
		t.Run(row.ID, func(t *testing.T) {
			got := quorumFromCertCompare(row.Roster, row.Threshold)
			if got != row.Quorum {
				t.Fatalf("quorum = %d, file %d", got, row.Quorum)
			}
			if certBelowThreshold(got, row.Roster, row.Threshold) {
				t.Fatalf("quorum %d fails the certificate comparison", got)
			}
			if row.Roster > 0 && !certBelowThreshold(got-1, row.Roster, row.Threshold) {
				t.Fatalf("quorum-1 %d passes the certificate comparison", got-1)
			}
		})
	}
	for _, n := range rosterGateQuorumSizes {
		if !slices.Contains(quorumSizes, n) {
			t.Errorf("no quorum row at roster %d", n)
		}
	}

	floorSizes := map[int]struct{}{}
	for _, row := range doc.Gate {
		if _, ok := seenID[row.ID]; ok {
			t.Fatalf("duplicate id %s", row.ID)
		}
		seenID[row.ID] = struct{}{}
		t.Run(row.ID, func(t *testing.T) {
			checkGateRow(t, row)
		})
		if row.Policy.Floor != rosterGateFloor {
			continue
		}
		if row.Policy.Margin != rosterGateMargin || row.Policy.MaxSeatsPerControl != rosterGateLimit {
			t.Errorf("%s floor %d records margin %d limit %d, file inputs are margin %d limit %d",
				row.ID, row.Policy.Floor, row.Policy.Margin, row.Policy.MaxSeatsPerControl, rosterGateMargin, rosterGateLimit)
		}
		floorSizes[row.Expect.Roster] = struct{}{}
	}
	for _, n := range rosterGateFloorSizes {
		if _, ok := floorSizes[n]; !ok {
			t.Errorf("no gate row at roster %d with floor %d", n, rosterGateFloor)
		}
	}
}

func checkGateRow(t *testing.T, row gateRow) {
	t.Helper()
	if err := seatOrderPreservesCounts(row.ControlSeats); err != nil {
		t.Fatalf("seat order: %v", err)
	}
	got, err := evaluateGate(row.Policy, row.Phase, row.ControlSeats)
	if err != nil {
		t.Fatal(err)
	}
	want := row.Expect
	if got.roster != want.Roster {
		t.Errorf("roster = %d, file %d", got.roster, want.Roster)
	}
	if got.quorum != want.Quorum {
		t.Errorf("quorum = %d, file %d", got.quorum, want.Quorum)
	}
	if got.quorum != quorumFromCertCompare(got.roster, row.Policy.Threshold) {
		t.Errorf("quorum = %d, certificate comparison %d", got.quorum, quorumFromCertCompare(got.roster, row.Policy.Threshold))
	}
	if !sameIntPtr(got.marginLeft, want.MarginLeft) {
		t.Errorf("margin_left = %s, file %s", fmtIntPtr(got.marginLeft), fmtIntPtr(want.MarginLeft))
	}
	if got.state != want.State {
		t.Errorf("state = %s, file %s", got.state, want.State)
	}
	if got.identities != want.Identities {
		t.Errorf("identities = %d, file %d", got.identities, want.Identities)
	}
	if !sameIntPtr(got.largestControl, want.LargestControl) {
		t.Errorf("largest_control = %s, file %s", fmtIntPtr(got.largestControl), fmtIntPtr(want.LargestControl))
	}
	if got.largestSeats != want.LargestSeats {
		t.Errorf("largest_seats = %d, file %d", got.largestSeats, want.LargestSeats)
	}
	if got.concentrationOK != want.ConcentrationOK {
		t.Errorf("concentration = %v, file %v", got.concentrationOK, want.ConcentrationOK)
	}
	if !sameIntPtr(got.minIdentitiesToFinalize, want.MinIdentitiesToFinalize) {
		t.Errorf("min_identities_to_finalize = %s, file %s", fmtIntPtr(got.minIdentitiesToFinalize), fmtIntPtr(want.MinIdentitiesToFinalize))
	}
	if got.minIdentitiesToHalt != want.MinIdentitiesToHalt {
		t.Errorf("min_identities_to_halt = %d, file %d", got.minIdentitiesToHalt, want.MinIdentitiesToHalt)
	}
	if got.verdict != want.Verdict {
		t.Errorf("verdict = %s, file %s", got.verdict, want.Verdict)
	}
}

// certBelowThreshold is the quorum-certificate comparison in verifyQC
// (engine.go): float64(signers) < float64(roster)*threshold.
func certBelowThreshold(signers, roster int, threshold float64) bool {
	return float64(signers) < float64(roster)*threshold
}

// quorumFromCertCompare is the smallest signer count that does not fail
// certBelowThreshold. An empty roster yields 0.
func quorumFromCertCompare(roster int, threshold float64) int {
	k := 0
	for k <= roster && certBelowThreshold(k, roster, threshold) {
		k++
	}
	return k
}

type gateResult struct {
	roster                  int
	quorum                  int
	marginLeft              *int
	state                   string
	identities              int
	largestControl          *int
	largestSeats            int
	concentrationOK         bool
	minIdentitiesToFinalize *int
	minIdentitiesToHalt     int
	verdict                 string
}

// evaluateGate reports one roster. It does not accept or reject a block.
// Identities are ordered by seat count through utils.SortMasternodesByStakeDesc.
// Equal seat counts name the lowest identity address: the live sort's
// permutation of equal stakes stays whatever that function produces, and is
// not the reported identity.
func evaluateGate(p gatePolicy, phase string, controlSeats []int) (gateResult, error) {
	var zero gateResult
	roster := 0
	nodes := make([]utils.Masternode, 0, len(controlSeats))
	for k, n := range controlSeats {
		if n < 0 {
			return zero, fmt.Errorf("identity %d has %d seats", k, n)
		}
		roster += n
		if n == 0 {
			continue
		}
		addr, ok := controlAddress(k)
		if !ok {
			return zero, fmt.Errorf("identity %d has no address", k)
		}
		nodes = append(nodes, utils.Masternode{Address: addr, Stake: big.NewInt(int64(n))})
	}
	utils.SortMasternodesByStakeDesc(nodes)
	if err := stakesDescend(nodes); err != nil {
		return zero, err
	}

	counts := make([]int, len(nodes))
	var largestControl *int
	largestSeats := 0
	if len(nodes) > 0 {
		largestSeats = int(nodes[0].Stake.Int64())
		best := nodes[0].Address
		for _, node := range nodes {
			seats := int(node.Stake.Int64())
			if seats != largestSeats {
				break
			}
			if node.Address.Cmp(best) < 0 {
				best = node.Address
			}
		}
		idx, ok := controlIndex(best)
		if !ok {
			return zero, fmt.Errorf("largest identity %s is not a control address", best.Hex())
		}
		largestControl = &idx
	}
	for i, node := range nodes {
		counts[i] = int(node.Stake.Int64())
	}

	state, err := rosterState(p, roster)
	if err != nil {
		return zero, err
	}
	quorum := quorumFromCertCompare(roster, p.Threshold)
	var marginLeft *int
	if roster >= p.Floor {
		left := roster - p.Floor
		marginLeft = &left
	}
	var minFinalize *int
	if roster > 0 {
		need := 0
		if quorum > 0 {
			need = quorum - 1
		}
		n := fewestAbove(counts, need)
		minFinalize = &n
	}
	minHalt := 0
	if roster > 0 {
		minHalt = fewestAbove(counts, roster-quorum)
	}
	verdict, ok := rosterVerdict(phase, state, largestSeats <= p.MaxSeatsPerControl)
	if !ok {
		return zero, fmt.Errorf("phase %q", phase)
	}
	return gateResult{
		roster:                  roster,
		quorum:                  quorum,
		marginLeft:              marginLeft,
		state:                   state,
		identities:              len(counts),
		largestControl:          largestControl,
		largestSeats:            largestSeats,
		concentrationOK:         largestSeats <= p.MaxSeatsPerControl,
		minIdentitiesToFinalize: minFinalize,
		minIdentitiesToHalt:     minHalt,
		verdict:                 verdict,
	}, nil
}

func rosterState(p gatePolicy, roster int) (string, error) {
	if p.Floor < 0 || p.Margin < 0 {
		return "", fmt.Errorf("floor %d margin %d", p.Floor, p.Margin)
	}
	eligibleAt := p.Floor + p.Margin
	if p.Margin > 0 && eligibleAt < p.Floor {
		return "", fmt.Errorf("floor %d plus margin %d overflows", p.Floor, p.Margin)
	}
	if roster < p.Floor {
		return "BelowFloor", nil
	}
	if roster < eligibleAt {
		return "BelowMargin", nil
	}
	return "Eligible", nil
}

func rosterVerdict(phase, state string, concentrationOK bool) (string, bool) {
	switch phase {
	case "before":
		if state == "Eligible" && concentrationOK {
			return "Activate", true
		}
		return "Hold", true
	case "after":
		if state == "BelowFloor" {
			return "ForwardRecovery", true
		}
		if state == "Eligible" && concentrationOK {
			return "Proceed", true
		}
		return "ProceedFlagged", true
	default:
		return "", false
	}
}

// fewestAbove is the fewest leading counts whose sum is greater than needMoreThan.
func fewestAbove(counts []int, needMoreThan int) int {
	sum := 0
	for i, c := range counts {
		sum += c
		if sum > needMoreThan {
			return i + 1
		}
	}
	return len(counts)
}

// seatOrderPreservesCounts sorts one masternode per seated validator with
// utils.SortMasternodesByStakeDesc and checks that the per-identity counts
// survive that order. Stake is the identity's seat count, so a larger
// identity ranks ahead of a smaller one.
func seatOrderPreservesCounts(controlSeats []int) error {
	var nodes []utils.Masternode
	controlOf := make(map[common.Address]int)
	j := 0
	roster := 0
	maxSeats := 0
	for k, n := range controlSeats {
		if n < 0 {
			return fmt.Errorf("identity %d has %d seats", k, n)
		}
		roster += n
		maxSeats = max(maxSeats, n)
		for range n {
			addr, ok := validatorAddress(j)
			if !ok {
				return fmt.Errorf("validator %d has no address", j)
			}
			j++
			controlOf[addr] = k
			nodes = append(nodes, utils.Masternode{Address: addr, Stake: big.NewInt(int64(n))})
		}
	}
	utils.SortMasternodesByStakeDesc(nodes)
	if err := stakesDescend(nodes); err != nil {
		return err
	}
	if len(nodes) > 0 {
		first, ok := controlOf[nodes[0].Address]
		if !ok || controlSeats[first] != maxSeats {
			return fmt.Errorf("first seat is not a largest identity")
		}
	}
	got := make([]int, len(controlSeats))
	for _, node := range nodes {
		k, ok := controlOf[node.Address]
		if !ok {
			return fmt.Errorf("sorted seat %s is not in the roster", node.Address.Hex())
		}
		got[k]++
	}
	if roster != len(nodes) || !slices.Equal(got, controlSeats) {
		return fmt.Errorf("seat order changed counts from %v to %v", controlSeats, got)
	}
	return nil
}

func stakesDescend(nodes []utils.Masternode) error {
	for i := 1; i < len(nodes); i++ {
		if nodes[i-1].Stake.Cmp(nodes[i].Stake) < 0 {
			return fmt.Errorf("SortMasternodesByStakeDesc did not rank stake descending")
		}
	}
	return nil
}

// controlAddress is identity k from the file's address rule: 0x0a, then 17
// zero bytes, then k+1 as 2 bytes big-endian.
func controlAddress(k int) (common.Address, bool) {
	if k < 0 || k >= 1<<16-1 {
		return common.Address{}, false
	}
	var a common.Address
	a[0] = 0x0a
	binary.BigEndian.PutUint16(a[18:], uint16(k+1))
	return a, true
}

// validatorAddress is validator j from the file's address rule: 0x0b, then 15
// zero bytes, then j+1 as 4 bytes big-endian.
func validatorAddress(j int) (common.Address, bool) {
	if j < 0 || j >= 1<<32-1 {
		return common.Address{}, false
	}
	var a common.Address
	a[0] = 0x0b
	binary.BigEndian.PutUint32(a[16:], uint32(j+1))
	return a, true
}

func controlIndex(a common.Address) (int, bool) {
	if a[0] != 0x0a {
		return 0, false
	}
	for i := 1; i < 18; i++ {
		if a[i] != 0 {
			return 0, false
		}
	}
	n := int(binary.BigEndian.Uint16(a[18:]))
	if n == 0 {
		return 0, false
	}
	return n - 1, true
}

func sameIntPtr(a, b *int) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func fmtIntPtr(n *int) string {
	if n == nil {
		return "null"
	}
	return fmt.Sprintf("%d", *n)
}

type rosterGateFile struct {
	Format string      `json:"format"`
	Suite  string      `json:"suite"`
	Quorum []quorumRow `json:"quorum"`
	Gate   []gateRow   `json:"gate"`
}

type quorumRow struct {
	ID        string  `json:"id"`
	Roster    int     `json:"roster"`
	Threshold float64 `json:"threshold"`
	Quorum    int     `json:"quorum"`
}

type gateRow struct {
	ID           string     `json:"id"`
	Phase        string     `json:"phase"`
	Policy       gatePolicy `json:"policy"`
	ControlSeats []int      `json:"control_seats"`
	Expect       gateExpect `json:"expect"`
}

type gatePolicy struct {
	Threshold          float64 `json:"threshold"`
	Floor              int     `json:"floor"`
	Margin             int     `json:"margin"`
	MaxSeatsPerControl int     `json:"max_seats_per_control"`
}

type gateExpect struct {
	Roster                  int    `json:"roster"`
	Quorum                  int    `json:"quorum"`
	MarginLeft              *int   `json:"margin_left"`
	State                   string `json:"state"`
	Identities              int    `json:"identities"`
	LargestControl          *int   `json:"largest_control"`
	LargestSeats            int    `json:"largest_seats"`
	ConcentrationOK         bool   `json:"concentration_ok"`
	MinIdentitiesToFinalize *int   `json:"min_identities_to_finalize"`
	MinIdentitiesToHalt     int    `json:"min_identities_to_halt"`
	Verdict                 string `json:"verdict"`
}
