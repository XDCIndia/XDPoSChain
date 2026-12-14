# Reporting to XDC SkyNet and live.xone.sh

This is the monitoring standard the other xOne clients (xOneRS, xOneTS, xOneC, xOnePy) already follow on the
QNet / signature networks 5051-5059. The legacy XDPoSChain client (this client) meets it with the flags below; no new
transport is needed. Sources: `labs/pq/signet/signet.py` and `labs/pq/signet/README.md` ("Monitoring") in
xOneSH/xOneRS, `dashboard/docs/ETHSTATS.md`, `dashboard/lib/ethstats-ingest.ts` and `dashboard/lib/clients.ts` in
XDCIndia/SkyNet, and `prometheus/prometheus.yml` / `deploy/apothem/add-network.sh` in xOneSH/client-comparison.

## 1. SkyNet (ethstats)

SkyNet ingests the standard ethstats WebSocket protocol at `stats.xdcindia.com:443` (wss, ws fallback).

```
--ethstats "<name>:public@stats.xdcindia.com:443"     # or XDC_ETHSTATS=<same value>
--networkid <chain id>                                 # SkyNet reads hello "net" as the chain id
```

- `public` is SkyNet's public login (`ETHSTATS_PUBLIC_LOGIN`), the same one `signet.py` and the xone.sh installer
  use. It is not a credential. A per-node key from `/api/v1/nodes/identify` also works in its place; never commit one.
- **Set `--networkid` to the chain id.** Unset (0) means networkID = chainID; any other value files the node under the wrong network.
- Name: the existing XDPoSChain nodes are `xdposchain-<chain id>-<role>-<host>` (e.g. `xdposchain-5051-full-ubuntu`).
  Use the same, e.g. `xdposchain-5054-full-xdc04`. Names must be unique per chain.
- SkyNet groups clients by the version string, not the name: `XDC/v3.x/...` is counted as **XDC** (legacy).
- Fields read from the hello: `id`, `info.net`, `info.node`, `info.coinbase`, `info.syncMode`, `info.gcMode`,
  `info.stateScheme`; from block reports `block.*` and, on XDPoS v2, `latestCommittedBlockInfo.{number,round,hash}`;
  from stats `peers`, `syncing`, `active`, `mining`, `uptime`. Tests in `ethstats/` pin these shapes.
- Check: `curl -s 'https://skynet.xdcindia.com/api/v1/nodes?chainId=<id>' | grep <name>`, and the network on
  https://live.xone.sh (client diversity, built from SkyNet).

## 2. live.xone.sh (Prometheus)

The per-network dashboards (`https://live.xone.sh/<id>`) read the Prometheus on the monitor host (xdc02).
`add-network.sh --all` publishes `/<id>` by itself once a target with `network="<id>"` is up.

On the node host, metrics and HTTP RPC on loopback only:

```
--metrics --metrics.addr 127.0.0.1 --metrics.port <M> --http --http.addr 127.0.0.1 --http.port <H>
```

The page is `/debug/metrics/prometheus`. Prometheus fetches geth-family pages through `rpc-state /relay`, which it
selects by the label `client="xdc"` - use exactly that value.

Reach: like `signet.py --metrics fleet`, one SSH tunnel to the node host (`-L`) and a reverse tunnel to xdc02 (`-R`)
publish both ports on xdc02 at `127.0.0.1:46000 + (id % 1000) * 20 + 2k` (metrics) and `+1` (HTTP). `k` 1-6 are
taken by the signet xone-rs nodes; use a free `k` (7-10).

Targets: a separate file per network on xdc02 under `/root/xone-monitor/deploy/apothem/run/targets/`, e.g.
`<id>-xdc-clients.json` (`signet.py up` rewrites `<id>.json`, so do not edit that one). Prometheus picks it up
without a restart:

```json
[
  {"targets": ["127.0.0.1:<46000+(id%1000)*20+2k>"],
   "labels": {"client": "xdc", "node": "xdposchain-<id>-full-<host>", "network": "<id>", "net_name": "<signet name>",
              "node_type": "follower", "host": "<host>", "role": "el-native"}},
  {"targets": ["http://127.0.0.1:<46000+(id%1000)*20+2k+1>"],
   "labels": {"client": "xdc", "node": "xdposchain-<id>-full-<host>", "network": "<id>", "net_name": "<signet name>",
              "node_type": "follower", "host": "<host>", "role": "rpc"}}
]
```

## 3. Example: follower on 5054

```
XDC --datadir /data/xdposchain-5054 --networkid 5054 --syncmode full --gcmode full \
  --port <P> --bootnodes <signet enodes> \
  --http --http.addr 127.0.0.1 --http.port <H> --http.api eth,net,web3,XDPoS \
  --metrics --metrics.addr 127.0.0.1 --metrics.port <M> \
  --ethstats "xdposchain-5054-full-xdc04:public@stats.xdcindia.com:443"
```

Initialise the datadir from the network's genesis first (`XDC init`); never guess a genesis.
