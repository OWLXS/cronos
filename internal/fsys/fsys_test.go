package fsys

import (
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func writeFixture(t *testing.T, name string, fill func([]byte)) string {
	t.Helper()
	buf := make([]byte, 4096)
	fill(buf)
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, buf, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDetect(t *testing.T) {
	cases := []struct {
		name string
		fill func([]byte)
		want string
	}{
		{"sparse", func(b []byte) { binary.LittleEndian.PutUint32(b[0:], magicSparse) }, "sparse"},
		{"squashfs", func(b []byte) { binary.LittleEndian.PutUint32(b[0:], magicSquashFS) }, "squashfs"},
		{"ext4", func(b []byte) { binary.LittleEndian.PutUint16(b[1080:], magicExt4) }, "ext4"},
		{"erofs", func(b []byte) { binary.LittleEndian.PutUint32(b[1024:], magicEROFS) }, "erofs"},
		{"f2fs", func(b []byte) { binary.LittleEndian.PutUint32(b[1024:], magicF2FS) }, "f2fs"},
		{"unknown", func(b []byte) {}, "unknown"},
	}
	for _, c := range cases {
		got, err := Detect(writeFixture(t, c.name+".img", c.fill))
		if err != nil {
			t.Fatal(err)
		}
		if got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestIsExtractable(t *testing.T) {
	for _, k := range []string{"ext4", "erofs", "f2fs", "squashfs", "sparse"} {
		if !IsExtractable(k) {
			t.Errorf("expected %q to be extractable", k)
		}
	}
	for _, k := range []string{"unknown", "raw", ""} {
		if IsExtractable(k) {
			t.Errorf("expected %q not to be extractable", k)
		}
	}
}

func TestExtractExt4WithSpacesInPath(t *testing.T) {
	if _, err := exec.LookPath("debugfs"); err != nil {
		t.Skip("debugfs not in PATH")
	}
	mkfs, err := exec.LookPath("mke2fs")
	if err != nil {
		mkfs, err = exec.LookPath("mkfs.ext4")
		if err != nil {
			t.Skip("mke2fs/mkfs.ext4 not in PATH")
		}
	}
	base := filepath.Join(t.TempDir(), "Projeto Lamu", "dir with spaces")
	srcDir := filepath.Join(base, "src")
	dstDir := filepath.Join(base, "dst")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "hello.txt"), []byte("ext4-ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	imgPath := filepath.Join(base, "test.img")
	cmd := exec.Command(mkfs, "-t", "ext4", "-d", srcDir, "-F", imgPath, "1M")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("mke2fs failed: %v\n%s", err, out)
	}
	if err := extractExt4(imgPath, dstDir); err != nil {
		t.Fatalf("extractExt4 failed with spaces in path: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dstDir, "hello.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "ext4-ok" {
		t.Fatalf("got %q, want %q", got, "ext4-ok")
	}
}
