# Test vectors of consensus/XDPoS/pqsidecar

| File | Source | Used by |
|---|---|---|
| `vectors.json` | Copied unchanged from xOneSH/xOneGo `pkg/consensus/pq/sidecar/testdata/vectors.json` at merge d655c3f9 (PR #150): generated from the reference xOneSH/xOneRS at `c4b39fafd` (`crates/xone-net/src/pq_sidecar.rs`, `crates/xone-primitives/src/v2.rs`). The five commitments, payload encode and decode in both stages, payload refusals, TC sidecars, certificate requests and answers. Inputs are `fill(seed, n)` (byte `j` = `seed*37 + j*13 + j>>8`). The one `archive` case is the reference file archive, which this store does not use (it keeps settled sidecars in the node database) | `TestReferenceVectors` |
| `wire_vectors.json.gz` | The `codecs.sidecar`, `codecs.request` and `codecs.chunks` arrays of xOneSH/xOneGo `pkg/p2p/gossip/testdata/v06-vectors.json.gz` at d655c3f9, unchanged, generated from the reference at `c4b39fafd`: 0xe5 frame and 0xec request bodies (valid ones and their mutations) with the reference verdict, and the chunking of payloads of 1 byte to 8 chunks | `TestWireReferenceVectors` |
