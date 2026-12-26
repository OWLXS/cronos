package payload

import (
	"bytes"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// minimal protobuf encoder for tests

func encVarint(v uint64) []byte {
	var out []byte
	for {
		c := byte(v & 0x7f)
		v >>= 7
		if v == 0 {
			return append(out, c)
		}
		out = append(out, c|0x80)
	}
}

func encTag(num, wt int) []byte { return encVarint(uint64(num<<3 | wt)) }

func encVarintField(num int, v uint64) []byte {
	return append(encTag(num, 0), encVarint(v)...)
}

func encBytesField(num int, b []byte) []byte {
	out := append(encTag(num, 2), encVarint(uint64(len(b)))...)
	return append(out, b...)
}

func buildTestPartition(blockSize uint32, partName string, opType uint32, partSize, dataOff, dataLen uint64) []byte {
	extent := append(encVarintField(1, 0), encVarintField(2, partSize/uint64(blockSize))...)
	op := encVarintField(1, uint64(opType))
	op = append(op, encVarintField(2, dataOff)...)
	op = append(op, encVarintField(3, dataLen)...)
	op = append(op, encBytesField(6, extent)...)
	info := encVarintField(1, partSize)
	part := encBytesField(1, []byte(partName))
	part = append(part, encBytesField(7, info)...)
	part = append(part, encBytesField(8, op)...)
	return part
}

func buildTestManifest(blockSize uint32, partName string, partSize uint64, dataLen uint64) []byte {
	part := buildTestPartition(blockSize, partName, OpReplace, partSize, 0, dataLen)
	m := encVarintField(3, uint64(blockSize))
	return append(m, encBytesField(13, part)...)
}

func writePayloadFile(t *testing.T, manifest, data []byte) string {
	t.Helper()
	var buf bytes.Buffer
	buf.WriteString("CrAU")
	binary.Write(&buf, binary.BigEndian, uint64(2))
	binary.Write(&buf, binary.BigEndian, uint64(len(manifest)))
	binary.Write(&buf, binary.BigEndian, uint32(0))
	buf.Write(manifest)
	buf.Write(data)
	p := filepath.Join(t.TempDir(), "payload.bin")
	if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParseManifest(t *testing.T) {
	m, err := ParseManifest(buildTestManifest(4096, "vendor", 8192, 14))
	if err != nil {
		t.Fatal(err)
	}
	if m.BlockSize != 4096 {
		t.Fatalf("block_size = %d", m.BlockSize)
	}
	if len(m.Partitions) != 1 {
		t.Fatalf("partitions = %d", len(m.Partitions))
	}
	p := m.Partitions[0]
	if p.Name != "vendor" || p.NewSize != 8192 {
		t.Fatalf("partition = %+v", p)
	}
	if len(p.Ops) != 1 || p.Ops[0].Type != OpReplace || p.Ops[0].DataLength != 14 {
		t.Fatalf("ops = %+v", p.Ops)
	}
	if len(p.Ops[0].DstExtents) != 1 || p.Ops[0].DstExtents[0].NumBlocks != 2 {
		t.Fatalf("extents = %+v", p.Ops[0].DstExtents)
	}
}

func TestParseManifestTruncated(t *testing.T) {
	good := buildTestManifest(4096, "vendor", 8192, 14)
	if _, err := ParseManifest(good[:len(good)-3]); err == nil {
		t.Fatal("expected error on truncated manifest")
	}
}

func TestExtractReplaceEndToEnd(t *testing.T) {
	data := []byte("hello payload!") // 14 bytes, rest zero-filled
	manifest := buildTestManifest(4096, "vendor", 8192, uint64(len(data)))
	payloadPath := writePayloadFile(t, manifest, data)

	img, err := Open(payloadPath)
	if err != nil {
		t.Fatal(err)
	}
	defer img.Close()
	results, err := img.Extract(filepath.Join(t.TempDir(), "partitions"), nil, func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Size != 8192 {
		t.Fatalf("results = %+v", results)
	}
	got, err := os.ReadFile(results[0].Path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 8192 {
		t.Fatalf("final size = %d", len(got))
	}
	if !bytes.Equal(got[:len(data)], data) {
		t.Fatalf("content mismatch: %q", got[:len(data)])
	}
	if !bytes.Equal(got[len(data):], make([]byte, 8192-len(data))) {
		t.Fatal("region past data is not zero-filled")
	}
}

func TestExtractPartitionFilter(t *testing.T) {
	d1 := []byte("vendor-data")
	d2 := []byte("system-data")
	m := encVarintField(3, 4096)
	m = append(m, encBytesField(13, buildTestPartition(4096, "vendor", OpReplace, 4096, 0, uint64(len(d1))))...)
	m = append(m, encBytesField(13, buildTestPartition(4096, "system", OpReplace, 4096, uint64(len(d1)), uint64(len(d2))))...)

	payloadPath := writePayloadFile(t, m, append(d1, d2...))
	img, err := Open(payloadPath)
	if err != nil {
		t.Fatal(err)
	}
	defer img.Close()

	results, err := img.Extract(filepath.Join(t.TempDir(), "partitions"), map[string]bool{"vendor": true}, func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Name != "vendor" {
		t.Fatalf("expected only vendor, got %+v", results)
	}
}

func TestExtractReplaceZstd(t *testing.T) {
	zstdBin, err := exec.LookPath("zstd")
	if err != nil {
		t.Skip("zstd not installed in PATH")
	}
	plain := []byte("hello zstd payload!")
	cmd := exec.Command(zstdBin, "-q", "-c")
	cmd.Stdin = bytes.NewReader(plain)
	compressed, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	m := encVarintField(3, 4096)
	m = append(m, encBytesField(13, buildTestPartition(4096, "odm", OpReplaceZstd, 4096, 0, uint64(len(compressed))))...)
	payloadPath := writePayloadFile(t, m, compressed)

	img, err := Open(payloadPath)
	if err != nil {
		t.Fatal(err)
	}
	defer img.Close()

	results, err := img.Extract(filepath.Join(t.TempDir(), "partitions"), nil, func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 {
		t.Fatalf("results = %+v", results)
	}
	got, err := os.ReadFile(results[0].Path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got[:len(plain)], plain) {
		t.Fatalf("zstd content mismatch: %q", got[:len(plain)])
	}
}
