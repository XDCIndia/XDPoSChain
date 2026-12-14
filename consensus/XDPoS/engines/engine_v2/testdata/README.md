# profile-engine-vectors.json

PQ halves signed by xOneSH/xOneRS `crates/xone-pq-profile` (commit 69e80a13)
over the 36-byte messages this engine builds in `pq_profile_test.go`
(chain 5053 Falcon-512 / 5052 leanXMSS, genesis 0x5a..5a, profile 1,
fork 0xb0b00001, origin round 5, stride 3, roundOnly timeouts).

- Falcon-512 (fn-dsa) key from seed 0x61 x 32; leanXMSS key from seed 0x50 x 32, leaves 0..=15.
- `leanxmss/vote5@4` and `leanxmss/vote6@7` are valid signatures at the wrong leaf.
- To regenerate: `PROFILE_DUMP=1 go test -run TestProfileDumpMessages -v`, sign each
  line with the xOneRS keys above, and write the JSON in this shape.
