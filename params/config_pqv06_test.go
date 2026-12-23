package params

import (
	"encoding/json"
	"math/big"
	"os"
	"testing"
)

// pqV06Networks are the two post-quantum WP v0.6 networks whose genesis files are copied,
// unchanged, into testdata/pqv06 from each network's own nodes.
var pqV06Networks = []struct {
	file                string
	chainID             uint64
	sidecar, epoch, gap uint64
}{
	{file: "testdata/pqv06/genesis-5150.json", chainID: 5150, sidecar: 1620, epoch: 90, gap: 45},
	{file: "testdata/pqv06/genesis-5051.json", chainID: 5051, sidecar: 16200, epoch: 900, gap: 450},
}

func loadPQV06Config(t *testing.T, file string) *ChainConfig {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var g struct {
		Config *ChainConfig `json:"config"`
	}
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatal(err)
	}
	return g.Config
}

// TestPQV06SidecarBlockGenesis reads pqV06SidecarBlock from both genesis files and checks the
// row at N-1, N and N+1.
func TestPQV06SidecarBlockGenesis(t *testing.T) {
	for _, n := range pqV06Networks {
		c := loadPQV06Config(t, n.file)
		if c.ChainID.Uint64() != n.chainID {
			t.Fatalf("%s: chain id %v", n.file, c.ChainID)
		}
		if c.PQV06SidecarBlock == nil || c.PQV06SidecarBlock.Uint64() != n.sidecar {
			t.Fatalf("%d: pqV06SidecarBlock %v, want %d", n.chainID, c.PQV06SidecarBlock, n.sidecar)
		}
		if c.XDPoS == nil || c.XDPoS.Epoch != n.epoch || c.XDPoS.Gap != n.gap {
			t.Fatalf("%d: XDPoS epoch/gap %+v", n.chainID, c.XDPoS)
		}
		if n.sidecar%n.epoch != 0 {
			t.Fatalf("%d: pqV06SidecarBlock %d is not an epoch switch", n.chainID, n.sidecar)
		}
		for _, tc := range []struct {
			num  uint64
			want bool
		}{{0, false}, {n.sidecar - 1, false}, {n.sidecar, true}, {n.sidecar + 1, true}} {
			num := new(big.Int).SetUint64(tc.num)
			if got := c.IsPQV06Sidecar(num); got != tc.want {
				t.Errorf("%d: IsPQV06Sidecar(%d) = %v, want %v", n.chainID, tc.num, got, tc.want)
			}
			if got := c.Rules(num).IsPQV06Sidecar; got != tc.want {
				t.Errorf("%d: Rules(%d).IsPQV06Sidecar = %v, want %v", n.chainID, tc.num, got, tc.want)
			}
		}
		// The row survives a marshal round trip, so a node reads it back from its database.
		enc, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		var back ChainConfig
		if err := json.Unmarshal(enc, &back); err != nil {
			t.Fatal(err)
		}
		if back.PQV06SidecarBlock == nil || back.PQV06SidecarBlock.Uint64() != n.sidecar {
			t.Fatalf("%d: pqV06SidecarBlock lost in round trip: %v", n.chainID, back.PQV06SidecarBlock)
		}
		if cl := c.Clone(); cl.PQV06SidecarBlock == nil || cl.PQV06SidecarBlock == c.PQV06SidecarBlock || cl.PQV06SidecarBlock.Cmp(c.PQV06SidecarBlock) != 0 {
			t.Fatalf("%d: Clone does not deep copy pqV06SidecarBlock", n.chainID)
		}
	}
}

// TestPQV06SidecarBlockUnsetElsewhere keeps every built-in network off the v0.6 row.
func TestPQV06SidecarBlockUnsetElsewhere(t *testing.T) {
	for name, c := range map[string]*ChainConfig{
		"mainnet": XDCMainnetChainConfig, "testnet": TestnetChainConfig, "devnet": DevnetChainConfig,
	} {
		if c.PQV06SidecarBlock != nil {
			t.Errorf("%s: pqV06SidecarBlock %v, want unset", name, c.PQV06SidecarBlock)
		}
		if c.IsPQV06Sidecar(new(big.Int).SetUint64(1 << 62)) {
			t.Errorf("%s: v0.6 row active", name)
		}
	}
}
