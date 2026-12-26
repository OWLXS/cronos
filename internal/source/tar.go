package source

import (
	"archive/tar"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// DumpTar extracts firmware images from a .tar or Samsung .tar.md5 archive
// (decompressing *.img.lz4 entries automatically) and runs the image/super
// extraction pipeline. Note: trailing .tar.md5 checksum lines are skipped
// cleanly by archive/tar without verifying the MD5 hash.
func DumpTar(tarPath, outDir string, opts DumpOptions, logf LogFunc) error {
	f, err := os.Open(tarPath)
	if err != nil {
		return fmt.Errorf("failed opening tar archive: %w", err)
	}
	defer f.Close()

	workDir := filepath.Join(outDir, ".work", "tar")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		return err
	}
	defer os.RemoveAll(filepath.Join(outDir, ".work"))

	tr := tar.NewReader(f)
	extracted := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("reading tar %s: %w", tarPath, err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		base := filepath.Base(hdr.Name)
		switch {
		case strings.HasSuffix(base, ".img.lz4"):
			imgName := strings.TrimSuffix(base, ".lz4")
			dst := filepath.Join(workDir, imgName)
			logf("tar: decompressing %s -> %s...", base, imgName)
			if err := decompressLZ4Stream(tr, dst); err != nil {
				return fmt.Errorf("decompressing %s: %w", base, err)
			}
			extracted++
		case strings.HasSuffix(base, ".img") || strings.HasPrefix(base, "super.img_sparsechunk."):
			dst := filepath.Join(workDir, base)
			logf("tar: extracting %s...", base)
			if err := writeStreamToFile(tr, dst); err != nil {
				return fmt.Errorf("extracting %s: %w", base, err)
			}
			extracted++
		}
	}
	if extracted == 0 {
		return fmt.Errorf("no .img or .img.lz4 entries found in %s", tarPath)
	}
	return dumpImageDir(workDir, outDir, "tar-firmware", opts, logf)
}

func writeStreamToFile(r io.Reader, dst string) error {
	w, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(w, r); err != nil {
		w.Close()
		return err
	}
	return w.Close()
}

func decompressLZ4Stream(r io.Reader, dst string) error {
	lz4Bin, err := exec.LookPath("lz4")
	if err != nil {
		return fmt.Errorf("'.img.lz4' extraction requires 'lz4' in PATH")
	}
	w, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer w.Close()
	cmd := exec.Command(lz4Bin, "-d", "-c")
	cmd.Stdin = r
	cmd.Stdout = w
	var errBuf strings.Builder
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		os.Remove(dst)
		return fmt.Errorf("lz4 failed: %w (%s)", err, strings.TrimSpace(errBuf.String()))
	}
	return nil
}
