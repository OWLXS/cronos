package fsys

import (
	"encoding/binary"
	"os"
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
