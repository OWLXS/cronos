package source

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestParsePartitions(t *testing.T) {
	if got := ParsePartitions(""); got != nil {
		t.Fatalf("expected nil, got %v", got)
	}
	got := ParsePartitions("vendor, odm , system_ext,")
	if len(got) != 3 || !got["vendor"] || !got["odm"] || !got["system_ext"] {
		t.Fatalf("unexpected partitions map: %v", got)
	}
}

func TestFindSparseChunksNumericOrder(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{
		"super.img_sparsechunk.10",
		"super.img_sparsechunk.2",
		"super.img_sparsechunk.0",
		"super.img_sparsechunk.1",
		"boot.img",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	chunks, err := findSparseChunks(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"super.img_sparsechunk.0",
		"super.img_sparsechunk.1",
		"super.img_sparsechunk.2",
		"super.img_sparsechunk.10",
	}
	if len(chunks) != len(want) {
		t.Fatalf("got %d chunks, want %d", len(chunks), len(want))
	}
	for i, w := range want {
		if filepath.Base(chunks[i]) != w {
			t.Errorf("chunk[%d] = %s, want %s", i, filepath.Base(chunks[i]), w)
		}
	}
}

func TestNormalizeSlotsFallbackAndEmptySkip(t *testing.T) {
	dir := t.TempDir()
	mk := func(name string, size int) string {
		p := filepath.Join(dir, name+".img")
		if err := os.WriteFile(p, make([]byte, size), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	parts := map[string]string{
		"vendor_a":  mk("vendor_a", 128),
		"vendor_b":  mk("vendor_b", 0), // empty inactive slot
		"product_a": mk("product_a", 0),
		"product_b": mk("product_b", 256), // only _b populated
		"odm":       mk("odm", 64),
	}
	got := normalizeSlots(parts, func(string, ...any) {})
	if len(got) != 3 {
		t.Fatalf("got %v, want 3 partitions", got)
	}
	if got["vendor"] == "" || got["product"] == "" || got["odm"] == "" {
		t.Fatalf("unexpected normalized map: %v", got)
	}
}

func TestParseProcMountsOEMAndSAR(t *testing.T) {
	sample := `
/dev/block/dm-0 / erofs ro,relatime 0 0
/dev/block/dm-1 /vendor erofs ro,relatime 0 0
/dev/block/dm-2 /mi_ext ext4 ro,relatime 0 0
/dev/block/dm-3 /my_product erofs ro,relatime 0 0
/dev/block/sda1 /data f2fs rw,nosuid 0 0
tmpfs /dev tmpfs rw 0 0
proc /proc proc rw 0 0
/dev/block/dm-4 /vendor/overlay ext4 ro 0 0
/dev/block/dm-5 /my\040custom ext4 ro 0 0
`
	mounts := parseProcMounts(sample)
	got := map[string]adbMount{}
	for _, m := range mounts {
		got[m.Name] = m
	}
	if got["system"].TarDir != "/system" || got["system"].FS != "erofs" {
		t.Fatalf("SAR system mount mismatch: %+v", got["system"])
	}
	if got["vendor"].FS != "erofs" || got["mi_ext"].FS != "ext4" || got["my_product"].FS != "erofs" {
		t.Fatalf("OEM mounts mismatch: %+v", got)
	}
	if got["my custom"].TarDir != "/my custom" {
		t.Fatalf("octal unescape failed: %+v", got["my custom"])
	}
	if _, bad := got["data"]; bad {
		t.Fatal("/data must be excluded")
	}
	if _, bad := got["proc"]; bad {
		t.Fatal("/proc must be excluded")
	}
}

func TestExtractTarStreamBlocksSymlinkEscape(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	// Malicious tar: creates symlink "escape -> /tmp", then writes "escape/pwned"
	if err := tw.WriteHeader(&tar.Header{
		Name:     "escape",
		Typeflag: tar.TypeSymlink,
		Linkname: "/tmp",
	}); err != nil {
		t.Fatal(err)
	}
	body := []byte("evil")
	if err := tw.WriteHeader(&tar.Header{
		Name:     "escape/pwned",
		Typeflag: tar.TypeReg,
		Mode:     0o644,
		Size:     int64(len(body)),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	tw.Close()

	_, err := extractTarStream(&buf, t.TempDir(), nil)
	if err == nil {
		t.Fatal("expected symlink escape error, got nil")
	}
}

func TestDumpTarRawImage(t *testing.T) {
	tarPath := filepath.Join(t.TempDir(), "AP_TEST.tar.md5")
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	payload := []byte("RAWBOOTDATA")
	if err := tw.WriteHeader(&tar.Header{
		Name:     "boot.img",
		Typeflag: tar.TypeReg,
		Mode:     0o644,
		Size:     int64(len(payload)),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(payload); err != nil {
		t.Fatal(err)
	}
	tw.Close()
	// Append Samsung-style trailing MD5 line
	buf.WriteString("d41d8cd98f00b204e9800998ecf8427e  AP_TEST.tar\n")
	if err := os.WriteFile(tarPath, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	outDir := filepath.Join(t.TempDir(), "out")
	if err := DumpTar(tarPath, outDir, DumpOptions{}, func(string, ...any) {}); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(outDir, "partitions", "boot.img"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("boot.img content = %q, want %q", got, payload)
	}
}
