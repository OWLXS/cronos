// Package fsys detects partition image filesystems and extracts their
// contents into a directory tree using system tools.
package fsys

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// LogFunc receives one-line progress messages.
type LogFunc = func(format string, args ...any)

const (
	magicSparse   = 0xED26FF3A // Android sparse image, offset 0
	magicSquashFS = 0x73717368 // SquashFS ("hsqs"), offset 0
	magicExt4     = 0xEF53     // ext2/3/4 superblock magic, offset 1080
	magicEROFS    = 0xE0F5E1E2 // EROFS superblock magic, offset 1024
	magicF2FS     = 0xF2F52010 // F2FS superblock magic, offset 1024
)

// Detect returns "sparse", "ext4", "erofs", "f2fs", "squashfs" or "unknown" for an image.
func Detect(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	buf := make([]byte, 2048)
	n, err := f.Read(buf)
	if err != nil && err != io.EOF {
		return "", err
	}
	buf = buf[:n]
	if len(buf) >= 4 {
		m0 := binary.LittleEndian.Uint32(buf[0:4])
		if m0 == magicSparse {
			return "sparse", nil
		}
		if m0 == magicSquashFS {
			return "squashfs", nil
		}
	}
	if len(buf) >= 1082 && binary.LittleEndian.Uint16(buf[1080:1082]) == magicExt4 {
		return "ext4", nil
	}
	if len(buf) >= 1028 {
		m1024 := binary.LittleEndian.Uint32(buf[1024:1028])
		if m1024 == magicEROFS {
			return "erofs", nil
		}
		if m1024 == magicF2FS {
			return "f2fs", nil
		}
	}
	return "unknown", nil
}

// IsExtractable reports whether Detect returned a filesystem/sparse kind supported by Extract.
func IsExtractable(kind string) bool {
	switch kind {
	case "ext4", "erofs", "f2fs", "squashfs", "sparse":
		return true
	default:
		return false
	}
}

// Stats summarizes an extraction.
type Stats struct {
	FS       string
	Files    int
	Symlinks int
	Skipped  bool
}

// Extract expands imgPath into dstDir. Non-filesystem partitions
// (boot, dtbo, vbmeta, ...) are skipped with a log line.
func Extract(imgPath, dstDir string, logf LogFunc) (*Stats, error) {
	fs, err := Detect(imgPath)
	if err != nil {
		return nil, err
	}
	raw := imgPath
	if fs == "sparse" {
		simg, err := exec.LookPath("simg2img")
		if err != nil {
			return nil, fmt.Errorf("sparse image (%s) requires 'simg2img' in PATH", imgPath)
		}
		tmp := imgPath + ".raw"
		defer os.Remove(tmp)
		cmd := exec.Command(simg, imgPath, tmp)
		if out, err := cmd.CombinedOutput(); err != nil {
			return nil, fmt.Errorf("simg2img failed on %s: %w\n%s", imgPath, err, out)
		}
		raw = tmp
		if fs, err = Detect(raw); err != nil {
			return nil, err
		}
	}
	st := &Stats{FS: fs}
	switch fs {
	case "ext4":
		if err := extractExt4(raw, dstDir); err != nil {
			return nil, err
		}
	case "erofs":
		if err := extractEROFS(raw, dstDir); err != nil {
			return nil, err
		}
	case "f2fs":
		if err := extractF2FS(raw, dstDir); err != nil {
			return nil, err
		}
	case "squashfs":
		if err := extractSquashFS(raw, dstDir); err != nil {
			return nil, err
		}
	default:
		st.Skipped = true
		logf("  %-14s unknown/raw filesystem — skipped (not extracted to files/)", filepath.Base(imgPath))
		return st, nil
	}
	err = filepath.WalkDir(dstDir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			st.Symlinks++
		} else if d.Type().IsRegular() {
			st.Files++
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return st, nil
}

func extractExt4(img, dstDir string) error {
	dbg, err := exec.LookPath("debugfs")
	if err != nil {
		return fmt.Errorf("ext4 extraction requires 'debugfs' (e2fsprogs) in PATH")
	}
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return err
	}
	abs, err := filepath.Abs(dstDir)
	if err != nil {
		return err
	}
	imgAbs, err := filepath.Abs(img)
	if err != nil {
		return err
	}
	// Run debugfs with cwd set to abs and target "." so spaces or special
	// characters in abs never break debugfs's internal -R argument parser.
	args := []string{"-R", "rdump / .", imgAbs}
	// rdump chowns every file to the image's original uids; as non-root
	// that fails and silently aborts mid-tree (debugfs exits 0 anyway).
	// fakeroot makes those chowns harmless no-ops.
	if fr, err := exec.LookPath("fakeroot"); err == nil {
		args = append([]string{dbg}, args...)
		dbg = fr
	}
	cmd := exec.Command(dbg, args...)
	cmd.Dir = abs
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("debugfs rdump failed on %s: %w\n%s", img, err, out)
	}
	// debugfs reports errors on stdout but still exits 0
	for _, line := range strings.Split(string(out), "\n") {
		for _, pre := range []string{"debugfs:", "rdump:", "dump_file:"} {
			if strings.HasPrefix(line, pre) {
				return fmt.Errorf("debugfs rdump failed on %s: %s", img, strings.TrimSpace(line))
			}
		}
	}
	return nil
}

func extractEROFS(img, dstDir string) error {
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return err
	}
	abs, err := filepath.Abs(dstDir)
	if err != nil {
		return err
	}
	if tool, err := exec.LookPath("extract.erofs"); err == nil {
		cmd := exec.Command(tool, "-i", img, "-x", "-T", "1", "-o", abs)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("extract.erofs failed on %s: %w\n%s", img, err, out)
		}
		return nil
	}
	// erofs-utils >= 1.6 can extract via fsck.erofs --extract=<dir>
	tool, err := exec.LookPath("fsck.erofs")
	if err != nil {
		return fmt.Errorf("erofs extraction requires 'extract.erofs' or 'fsck.erofs' (erofs-utils) in PATH")
	}
	cmd := exec.Command(tool, "--extract="+abs, "--overwrite", img)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("fsck.erofs --extract failed on %s: %w\n%s", img, err, out)
	}
	return nil
}

func extractF2FS(img, dstDir string) error {
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return err
	}
	abs, err := filepath.Abs(dstDir)
	if err != nil {
		return err
	}
	imgAbs, err := filepath.Abs(img)
	if err != nil {
		return err
	}
	if tool, err := exec.LookPath("dump.f2fs"); err == nil {
		// dump.f2fs -r extracts recursively into cwd/dump/ or -d depending on version;
		// check if 7z is available as a reliable fallback if dump.f2fs lacks -r.
		cmd := exec.Command(tool, "-r", "-o", abs, imgAbs)
		if out, err := cmd.CombinedOutput(); err == nil {
			return nil
		} else if sz, szErr := exec.LookPath("7z"); szErr == nil {
			cmd2 := exec.Command(sz, "x", "-y", "-o"+abs, imgAbs)
			if out2, err2 := cmd2.CombinedOutput(); err2 != nil {
				return fmt.Errorf("f2fs extraction failed (dump.f2fs: %v; 7z: %w)\n%s", err, err2, out2)
			}
			return nil
		} else {
			return fmt.Errorf("dump.f2fs failed on %s: %w\n%s", img, err, out)
		}
	}
	if sz, err := exec.LookPath("7z"); err == nil {
		cmd := exec.Command(sz, "x", "-y", "-o"+abs, imgAbs)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("7z failed extracting f2fs %s: %w\n%s", img, err, out)
		}
		return nil
	}
	return fmt.Errorf("f2fs extraction requires 'dump.f2fs' (f2fs-tools) or '7z' in PATH")
}

func extractSquashFS(img, dstDir string) error {
	tool, err := exec.LookPath("unsquashfs")
	if err != nil {
		return fmt.Errorf("squashfs extraction requires 'unsquashfs' (squashfs-tools) in PATH")
	}
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return err
	}
	abs, err := filepath.Abs(dstDir)
	if err != nil {
		return err
	}
	cmd := exec.Command(tool, "-f", "-d", abs, img)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("unsquashfs failed on %s: %w\n%s", img, err, out)
	}
	return nil
}
