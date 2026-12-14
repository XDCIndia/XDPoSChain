// Copyright (c) 2026 XDC Network

package pqkeystore

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestDeriveMaterialVectors(t *testing.T) {
	root := bytes.Repeat([]byte{0x42}, 32)
	vectors := []struct {
		id    uint16
		index uint32
		want  string
	}{
		{0x0002, 0, "0c6c6206f2d980ac7d3a7c742975096336c70ee1d9986d7776e098c2d6c5772b4044440eb906bbd018dd4d19db475a11bf9ad67e1140139fa1f7003974b172ec"},
		{0x0003, 0, "a26313782e6875b30ba60ec1aa5dde6b8426a09d4bd7c0038fad869bac22c53d359da306994bfcb1aa51c535bfca85f31db82ff53e565791ec7a14375872b381"},
		{0x0002, 1, "142637dd7662d4a95afc26d6026bf782d4e306262f03eaea9303a03d07383cdbf1d64fa4483322cb006b2fee77b4213d9cd1342c245bf26118119173a031f52f"},
		{0x0004, 0, "bec8bd4d2187cdc90605a09820ea466507670395b277fb7980858680a2815d688dc6be4fd6f6345955dfee352288a43c93cdb81e932dcb0dc573641ea339796b"},
	}
	for _, v := range vectors {
		got := DeriveMaterial(root, v.id, v.index, 64)
		want, err := hex.DecodeString(v.want)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("id %04x index %d\n got %x\nwant %x", v.id, v.index, got, want)
		}
	}
}
