package utils

import (
	"math"
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/rlp"
)

// v2Extra returns a V2 extra field whose QC holds sigs signatures of sigLen bytes.
func v2Extra(t *testing.T, sigs, sigLen int) []byte {
	t.Helper()
	list := make([]types.Signature, sigs)
	for i := range list {
		list[i] = make([]byte, sigLen)
	}
	qc := &types.QuorumCert{
		ProposedBlockInfo: &types.BlockInfo{Hash: [32]byte{7}, Round: types.Round(math.MaxUint64), Number: new(big.Int).SetUint64(math.MaxUint64)},
		Signatures:        list,
		GapNumber:         math.MaxUint64,
	}
	b, err := rlp.EncodeToBytes(&types.ExtraFields_v2{Round: types.Round(math.MaxUint64), QuorumCert: qc})
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte{2}, b...)
}

// extraOfLen returns a valid V2 extra field of exactly n bytes.
func extraOfLen(t *testing.T, n int) []byte {
	t.Helper()
	for pad := n - 200; pad <= n; pad++ {
		if b := v2Extra(t, 1, pad); len(b) == n {
			return b
		}
	}
	t.Fatalf("no padding gives %d bytes", n)
	return nil
}

// TestDecodeBytesExtraFieldsSizeLimit: a 200 KiB (204,800-byte) V2 extra field
// decodes, one byte more is refused, and the header sanity cap lets a header at
// the V2 cap through.
func TestDecodeBytesExtraFieldsSizeLimit(t *testing.T) {
	if MaxV2ExtraSize != 204800 {
		t.Fatalf("MaxV2ExtraSize = %d, want 204800 (200 KiB)", MaxV2ExtraSize)
	}
	if types.MaxHeaderExtraSize < MaxV2ExtraSize {
		t.Fatalf("header extra cap %d is below the V2 extra cap %d", types.MaxHeaderExtraSize, MaxV2ExtraSize)
	}
	for _, tc := range []struct {
		size    int
		wantErr bool
	}{
		{20*1024 + 1, false},
		{MaxV2ExtraSize, false},
		{MaxV2ExtraSize + 1, true},
	} {
		extra := extraOfLen(t, tc.size)
		var decoded types.ExtraFields_v2
		if err := DecodeBytesExtraFields(extra, &decoded); (err != nil) != tc.wantErr {
			t.Errorf("DecodeBytesExtraFields(%d bytes): err = %v, want error %v", tc.size, err, tc.wantErr)
		}
		header := &types.Header{Number: big.NewInt(1), Difficulty: big.NewInt(1), Extra: extra}
		if err := header.SanityCheck(); (err != nil) != tc.wantErr {
			t.Errorf("SanityCheck(%d-byte extra): err = %v, want error %v", tc.size, err, tc.wantErr)
		}
	}
}

// TestDecodeBytesExtraFieldsHybridQC: a QC of 7 hybrid ML-DSA-65 signatures
// (65 + 3,309 bytes each) is over 20 KiB and decodes; 60 fit, 61 do not.
func TestDecodeBytesExtraFieldsHybridQC(t *testing.T) {
	const hybridSig = 65 + 3309
	for _, tc := range []struct {
		sigs    int
		wantErr bool
	}{{7, false}, {60, false}, {61, true}} {
		extra := v2Extra(t, tc.sigs, hybridSig)
		if tc.sigs == 7 && len(extra) <= 20*1024 {
			t.Fatalf("7 hybrid signatures: %d bytes, want over 20 KiB", len(extra))
		}
		var decoded types.ExtraFields_v2
		if err := DecodeBytesExtraFields(extra, &decoded); (err != nil) != tc.wantErr {
			t.Errorf("%d hybrid signatures (%d bytes): err = %v, want error %v", tc.sigs, len(extra), err, tc.wantErr)
		}
	}
}
