package ethstats

import (
	"encoding/json"
	"math/big"
	"strconv"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
)

func TestParseEthstatsURL(t *testing.T) {
	cases := []struct {
		url              string
		node, pass, host string
	}{
		{
			url:  `"debug meowsbits":mypass@ws://mordor.dash.fault.dev:3000`,
			node: "debug meowsbits", pass: "mypass", host: "ws://mordor.dash.fault.dev:3000",
		},
		{
			url:  `"debug @meowsbits":mypass@ws://mordor.dash.fault.dev:3000`,
			node: "debug @meowsbits", pass: "mypass", host: "ws://mordor.dash.fault.dev:3000",
		},
		{
			url:  `"debug: @meowsbits":mypass@ws://mordor.dash.fault.dev:3000`,
			node: "debug: @meowsbits", pass: "mypass", host: "ws://mordor.dash.fault.dev:3000",
		},
		{
			url:  `name:@ws://mordor.dash.fault.dev:3000`,
			node: "name", pass: "", host: "ws://mordor.dash.fault.dev:3000",
		},
		{
			url:  `name@ws://mordor.dash.fault.dev:3000`,
			node: "name", pass: "", host: "ws://mordor.dash.fault.dev:3000",
		},
		{
			url:  `:mypass@ws://mordor.dash.fault.dev:3000`,
			node: "", pass: "mypass", host: "ws://mordor.dash.fault.dev:3000",
		},
		{
			url:  `:@ws://mordor.dash.fault.dev:3000`,
			node: "", pass: "", host: "ws://mordor.dash.fault.dev:3000",
		},
	}

	for i, c := range cases {
		parts, err := parseEthstatsURL(c.url)
		if err != nil {
			t.Fatal(err)
		}
		node, pass, host := parts[0], parts[1], parts[2]

		// unquote because the value provided will be used as a CLI flag value, so unescaped quotes will be removed
		nodeUnquote, err := strconv.Unquote(node)
		if err == nil {
			node = nodeUnquote
		}

		if node != c.node {
			t.Errorf("case=%d mismatch node value, got: %v ,want: %v", i, node, c.node)
		}
		if pass != c.pass {
			t.Errorf("case=%d mismatch pass value, got: %v ,want: %v", i, pass, c.pass)
		}
		if host != c.host {
			t.Errorf("case=%d mismatch host value, got: %v ,want: %v", i, host, c.host)
		}
	}
}

// TestHelloPayloadShape pins the hello fields XDC SkyNet reads
// (dashboard/lib/ethstats-ingest.ts mapHello in XDCIndia/SkyNet): id, secret
// and info.{name,node,net,coinbase,syncMode,gcMode,stateScheme}.
func TestHelloPayloadShape(t *testing.T) {
	s := &Service{
		node:     "xdposchain-5051-full-xdc04",
		pass:     "public",
		coinbase: "0x0000000000000000000000000000000000000001",
		cfg:      Config{SyncMode: "full", GCMode: "archive", StateScheme: "hash"},
	}
	msg := s.helloMsg("XDC/v2.6.8-stable/linux-amd64/go1.25", 30303, "5051", "eth/100")
	blob, err := json.Marshal(map[string][]interface{}{"emit": {"hello", msg}})
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Emit []json.RawMessage `json:"emit"`
	}
	if err := json.Unmarshal(blob, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Emit) != 2 || string(got.Emit[0]) != `"hello"` {
		t.Fatalf("emit = %s, want [\"hello\", {...}]", blob)
	}
	var hello map[string]interface{}
	if err := json.Unmarshal(got.Emit[1], &hello); err != nil {
		t.Fatal(err)
	}
	if hello["id"] != "xdposchain-5051-full-xdc04" || hello["secret"] != "public" {
		t.Fatalf("id/secret = %v/%v", hello["id"], hello["secret"])
	}
	info, ok := hello["info"].(map[string]interface{})
	if !ok {
		t.Fatalf("info missing: %s", got.Emit[1])
	}
	want := map[string]interface{}{
		"name":             "xdposchain-5051-full-xdc04",
		"node":             "XDC/v2.6.8-stable/linux-amd64/go1.25",
		"net":              "5051",
		"protocol":         "eth/100",
		"coinbase":         "0x0000000000000000000000000000000000000001",
		"port":             float64(30303),
		"canUpdateHistory": true,
		"syncMode":         "full",
		"gcMode":           "archive",
		"stateScheme":      "hash",
	}
	for k, v := range want {
		if info[k] != v {
			t.Errorf("info.%s = %v, want %v", k, info[k], v)
		}
	}
	for _, k := range []string{"api", "os", "os_v", "client"} {
		if _, ok := info[k]; !ok {
			t.Errorf("info.%s missing", k)
		}
	}
}

// TestHelloOmitsUnknownModes checks that a node without Config reports no
// syncMode, gcMode or stateScheme keys (SkyNet then stores NULL), as before.
func TestHelloOmitsUnknownModes(t *testing.T) {
	s := &Service{node: "n"}
	blob, err := json.Marshal(s.helloMsg("XDC/v2", 0, "50", "eth/100").Info)
	if err != nil {
		t.Fatal(err)
	}
	var info map[string]interface{}
	if err := json.Unmarshal(blob, &info); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"syncMode", "gcMode", "stateScheme"} {
		if _, ok := info[k]; ok {
			t.Errorf("info.%s present without Config: %s", k, blob)
		}
	}
}

// TestLatestCommittedBlockShape pins the XDPoS v2 block-report field SkyNet
// maps to last_committed_number/round/hash.
func TestLatestCommittedBlockShape(t *testing.T) {
	blob, err := json.Marshal(&latestCommittedBlockStats{Number: big.NewInt(6300), Round: 7001, Hash: common.HexToHash("0x01")})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"number":6300,"hash":"0x0000000000000000000000000000000000000000000000000000000000000001","round":7001}`
	if string(blob) != want {
		t.Fatalf("got %s, want %s", blob, want)
	}
}
