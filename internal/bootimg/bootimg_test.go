package bootimg

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func alignPad(b *bytes.Buffer) {
	for b.Len()%4 != 0 {
		b.WriteByte(0)
	}
}

func cpioEntry(b *bytes.Buffer, name string, mode uint32, data []byte) {
	fmt.Fprintf(b, "070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x",
		1, mode, 0, 0, 1, 0, len(data), 3, 1, 0, 0, len(name)+1, 0)
	b.WriteString(name)
	b.WriteByte(0)
	alignPad(b)
	b.Write(data)
	alignPad(b)
}

func buildCpio() []byte {
	var b bytes.Buffer
	cpioEntry(&b, "init", 0o100755, []byte("#!/system/bin/sh\n"))
	cpioEntry(&b, "first_stage_ramdisk", 0o040755, nil)
	cpioEntry(&b, "sbin", 0o120777, []byte("/system/bin"))
	cpioEntry(&b, "TRAILER!!!", 0, nil)
	return b.Bytes()
}

func gzipBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func writeBootV012(t *testing.T, version uint32, pageSize int, kernel, ramdisk []byte) string {
	t.Helper()
	hdr := make([]byte, pageSize)
	copy(hdr[0:8], "ANDROID!")
	binary.LittleEndian.PutUint32(hdr[8:], uint32(len(kernel)))
	binary.LittleEndian.PutUint32(hdr[16:], uint32(len(ramdisk)))
	binary.LittleEndian.PutUint32(hdr[36:], uint32(pageSize))
	binary.LittleEndian.PutUint32(hdr[40:], version)

	var buf bytes.Buffer
	buf.Write(hdr)
	buf.Write(kernel)
	for buf.Len()%pageSize != 0 {
		buf.WriteByte(0)
	}
	buf.Write(ramdisk)
	p := filepath.Join(t.TempDir(), fmt.Sprintf("boot_v%d.img", version))
	if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func writeBootV34(t *testing.T, version uint32, kernel, ramdisk []byte) string {
	t.Helper()
	pageSize := 4096
	hdr := make([]byte, pageSize)
	copy(hdr[0:8], "ANDROID!")
	binary.LittleEndian.PutUint32(hdr[8:], uint32(len(kernel)))
	binary.LittleEndian.PutUint32(hdr[12:], uint32(len(ramdisk)))
	binary.LittleEndian.PutUint32(hdr[20:], 1580)
	binary.LittleEndian.PutUint32(hdr[40:], version)

	var buf bytes.Buffer
	buf.Write(hdr)
	buf.Write(kernel)
	for buf.Len()%pageSize != 0 {
		buf.WriteByte(0)
	}
	buf.Write(ramdisk)
	p := filepath.Join(t.TempDir(), fmt.Sprintf("boot_v%d.img", version))
	if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func writeVendorBoot(t *testing.T, version uint32, pageSize int, fragments [][]byte) string {
	t.Helper()
	hdrSize := 2112
	if version == 4 {
		hdrSize = 2128
	}
	hdr := make([]byte, pageSize)
	copy(hdr[0:8], "VNDRBOOT")
	binary.LittleEndian.PutUint32(hdr[8:], version)
	binary.LittleEndian.PutUint32(hdr[12:], uint32(pageSize))

	var ramdiskBlob bytes.Buffer
	type fragMeta struct{ off, size uint32 }
	var metas []fragMeta
	for _, f := range fragments {
		metas = append(metas, fragMeta{off: uint32(ramdiskBlob.Len()), size: uint32(len(f))})
		ramdiskBlob.Write(f)
	}
	binary.LittleEndian.PutUint32(hdr[24:], uint32(ramdiskBlob.Len()))
	binary.LittleEndian.PutUint32(hdr[2096:], uint32(hdrSize))
	binary.LittleEndian.PutUint32(hdr[2100:], 0) // dtb_size = 0

	var table bytes.Buffer
	if version == 4 && len(fragments) > 1 {
		const entrySize = 108
		binary.LittleEndian.PutUint32(hdr[2112:], uint32(len(metas)*entrySize))
		binary.LittleEndian.PutUint32(hdr[2116:], uint32(len(metas)))
		binary.LittleEndian.PutUint32(hdr[2120:], entrySize)
		for _, m := range metas {
			ent := make([]byte, entrySize)
			binary.LittleEndian.PutUint32(ent[0:], m.size)
			binary.LittleEndian.PutUint32(ent[4:], m.off)
			table.Write(ent)
		}
	}

	var buf bytes.Buffer
	buf.Write(hdr)
	buf.Write(ramdiskBlob.Bytes())
	for buf.Len()%pageSize != 0 {
		buf.WriteByte(0)
	}
	if table.Len() > 0 {
		buf.Write(table.Bytes())
	}
	p := filepath.Join(t.TempDir(), fmt.Sprintf("vendor_boot_v%d.img", version))
	if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParseCpio(t *testing.T) {
	entries, err := ParseCpio(buildCpio())
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		t.Fatalf("entries = %d", len(entries))
	}
	init := entries["init"]
	if init == nil || init.Mode != 0o100755 {
		t.Fatalf("init = %+v", init)
	}
	if init.Hash == "" {
		t.Fatal("regular file hash is empty")
	}
	sbin := entries["sbin"]
	if sbin == nil || sbin.Link != "/system/bin" {
		t.Fatalf("sbin = %+v", sbin)
	}
	if _, ok := entries["TRAILER!!!"]; ok {
		t.Fatal("TRAILER!!! should not be in map")
	}
}

func TestParseCpioBadMagic(t *testing.T) {
	data := buildCpio()
	data[0] = 'X'
	if _, err := ParseCpio(data); err == nil {
		t.Fatal("expected error with invalid magic")
	}
}

func TestDiffTrees(t *testing.T) {
	stock := map[string]*Entry{
		"init":   {Mode: 0o100755, Hash: "aaa"},
		"old.rc": {Mode: 0o100644, Hash: "bbb"},
	}
	patched := map[string]*Entry{
		"init":     {Mode: 0o100755, Hash: "ccc"}, // modified
		"ksu":      {Mode: 0o100755, Hash: "ddd"}, // added
		"lib/ksud": {Mode: 0o100755, Hash: "eee"}, // added
	}
	added, removed, modified := DiffTrees(stock, patched)
	if len(added) != 2 || added[0] != "ksu" || added[1] != "lib/ksud" {
		t.Fatalf("added = %v", added)
	}
	if len(removed) != 1 || removed[0] != "old.rc" {
		t.Fatalf("removed = %v", removed)
	}
	if len(modified) != 1 || modified[0] != "init" {
		t.Fatalf("modified = %v", modified)
	}
}

func TestLoadBootImageV0V1V2(t *testing.T) {
	ramdisk := gzipBytes(t, buildCpio())
	for _, tc := range []struct {
		ver      uint32
		pageSize int
	}{
		{0, 2048},
		{1, 4096},
		{2, 4096},
	} {
		p := writeBootV012(t, tc.ver, tc.pageSize, []byte("fake-kernel-image"), ramdisk)
		bi, err := LoadBootImage(p)
		if err != nil {
			t.Fatalf("v%d: %v", tc.ver, err)
		}
		if bi.Kind != "boot" || bi.HeaderVersion != tc.ver {
			t.Fatalf("v%d: got %+v", tc.ver, bi)
		}
		if bi.KernelSHA256 == "" {
			t.Fatalf("v%d: expected kernel sha256", tc.ver)
		}
		if bi.Compression != "gzip" || len(bi.Ramdisk) != 3 {
			t.Fatalf("v%d: ramdisk=%d comp=%s", tc.ver, len(bi.Ramdisk), bi.Compression)
		}
	}
}

func TestLoadBootImageV4EmptyRamdisk(t *testing.T) {
	// GKI boot.img: kernel present, ramdisk empty (lives in init_boot.img)
	p := writeBootV34(t, 4, []byte("gki-kernel-bytes"), nil)
	bi, err := LoadBootImage(p)
	if err != nil {
		t.Fatal(err)
	}
	if bi.KernelSHA256 == "" {
		t.Fatal("expected kernel sha256")
	}
	if len(bi.Ramdisk) != 0 || bi.Compression != "none" {
		t.Fatalf("expected empty ramdisk, got %+v", bi)
	}
}

func TestLoadVendorBootV3AndV4MultiRamdisk(t *testing.T) {
	// v3 single ramdisk
	p3 := writeVendorBoot(t, 3, 4096, [][]byte{gzipBytes(t, buildCpio())})
	bi3, err := LoadBootImage(p3)
	if err != nil {
		t.Fatal(err)
	}
	if bi3.Kind != "vendor_boot" || bi3.HeaderVersion != 3 || bi3.KernelSHA256 != "" || len(bi3.Ramdisk) != 3 {
		t.Fatalf("v3: got %+v", bi3)
	}

	// v4 multi-ramdisk table (2 fragments)
	var f1, f2 bytes.Buffer
	cpioEntry(&f1, "lib/modules/foo.ko", 0o100644, []byte("ko1"))
	cpioEntry(&f1, "TRAILER!!!", 0, nil)
	cpioEntry(&f2, "first_stage_ramdisk/fstab.qcom", 0o100644, []byte("fstab"))
	cpioEntry(&f2, "TRAILER!!!", 0, nil)

	p4 := writeVendorBoot(t, 4, 4096, [][]byte{gzipBytes(t, f1.Bytes()), f2.Bytes()})
	bi4, err := LoadBootImage(p4)
	if err != nil {
		t.Fatal(err)
	}
	if bi4.Kind != "vendor_boot" || bi4.HeaderVersion != 4 {
		t.Fatalf("v4: got %+v", bi4)
	}
	if len(bi4.Ramdisk) != 2 || bi4.Ramdisk["lib/modules/foo.ko"] == nil || bi4.Ramdisk["first_stage_ramdisk/fstab.qcom"] == nil {
		t.Fatalf("v4 merged ramdisk = %+v", bi4.Ramdisk)
	}
}
