# WP v0.6 block format vectors

Copied unchanged from xOneSH/xOneGo at merge d655c3f9 (PR #150), which generated them from the
reference client xOneSH/xOneRS at c4b39fafd:

| File | xOneGo path | Content |
|---|---|---|
| `extrav3_ref.json` | `pkg/consensus/xdpos/v2/testdata/v06/extrav3_ref.json` | Extra v3 encode and decode of the reference, every refusal, signer bitmaps |
| `v06_ref.json` | `pkg/core/types/testdata/v06_ref.json` | XDC headers with and without slot 9 (`epochProofHash`), block bodies with and without the epoch proof item, epoch proof items. Inputs over 4 KiB are kept as keccak256 and length and rebuilt as `rlp([7, 0x5a * n])` |
| `v06_5051.json` | `pkg/core/types/testdata/v06_5051.json` | Live QNet 5051 (earlier genesis `0x71de9583...`): header 70,199 (last Extra v2), header 70,200 (first Extra v3), blocks 70,201 and 72,001 (body proof of epoch 79) |
