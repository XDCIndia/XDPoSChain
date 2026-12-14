// Copyright (c) 2026 XDC Network

package main

import (
	"testing"

	"github.com/XinFinOrg/XDPoSChain/eth/downloader"
	"github.com/XinFinOrg/XDPoSChain/eth/ethconfig"
	"github.com/XinFinOrg/XDPoSChain/ethstats"
)

func TestEthstatsHello(t *testing.T) {
	cases := []struct {
		sync    downloader.SyncMode
		archive bool
		want    ethstats.Config
	}{
		{downloader.FullSync, false, ethstats.Config{SyncMode: "full", GCMode: "full", StateScheme: "hash"}},
		{downloader.FastSync, false, ethstats.Config{SyncMode: "fast", GCMode: "full", StateScheme: "hash"}},
		{downloader.FullSync, true, ethstats.Config{SyncMode: "full", GCMode: "archive", StateScheme: "hash"}},
		{downloader.LightSync, false, ethstats.Config{GCMode: "full", StateScheme: "hash"}},
	}
	for i, c := range cases {
		got := ethstatsHello(&ethconfig.Config{SyncMode: c.sync, NoPruning: c.archive})
		if got != c.want {
			t.Errorf("case %d: got %+v, want %+v", i, got, c.want)
		}
	}
}
