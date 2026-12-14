// Copyright (c) 2026 XDC Network

package main

import (
	"github.com/XinFinOrg/XDPoSChain/eth/downloader"
	"github.com/XinFinOrg/XDPoSChain/eth/ethconfig"
	"github.com/XinFinOrg/XDPoSChain/ethstats"
)

// ethstatsHello returns the node settings the ethstats hello reports to
// XDC SkyNet (syncMode, gcMode, stateScheme). Modes SkyNet does not know
// (light) are left empty so the field is omitted.
func ethstatsHello(cfg *ethconfig.Config) ethstats.Config {
	out := ethstats.Config{GCMode: "full", StateScheme: "hash"}
	if cfg.NoPruning {
		out.GCMode = "archive"
	}
	switch cfg.SyncMode {
	case downloader.FullSync, downloader.FastSync:
		out.SyncMode = cfg.SyncMode.String()
	}
	return out
}
