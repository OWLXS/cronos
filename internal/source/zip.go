package source

import (
	"archive/zip"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"cronos/internal/fsys"
	"cronos/internal/payload"
	"cronos/internal/report"
)

// DumpZip handles both full OTA zips (containing payload.bin) and fastboot
// firmware zips (containing *.img and/or super.img_sparsechunk.*).
func DumpZip(zipPath, outDir string, opts DumpOptions, logf LogFunc) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return fmt.Errorf("failed opening zip: %w", err)
	}
	defer zr.Close()

	var payloadEntry *zip.File
	var imageEntries []*zip.File
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		base := filepath.Base(f.Name)
		if base == "payload.bin" {
			payloadEntry = f
			break
		}
		if strings.HasSuffix(base, ".img") || strings.HasPrefix(base, "super.img_sparsechunk.") {
			imageEntries = append(imageEntries, f)
		}
	}

	if payloadEntry != nil {
		return dumpPayloadZip(payloadEntry, outDir, opts, logf)
	}
	if len(imageEntries) > 0 {
		return dumpFastbootZip(imageEntries, outDir, opts, logf)
	}
	return fmt.Errorf("neither payload.bin nor .img files found in %s", zipPath)
}

func dumpFastbootZip(entries []*zip.File, outDir string, opts DumpOptions, logf LogFunc) error {
	workDir := filepath.Join(outDir, ".work", "zip")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		return err
	}
	defer os.RemoveAll(filepath.Join(outDir, ".work"))

	logf("fastboot zip detected (%d image entries), extracting...", len(entries))
	for _, f := range entries {
		base := filepath.Base(f.Name)
		dst := filepath.Join(workDir, base)
		rc, err := f.Open()
		if err != nil {
			return err
		}
		if err := writeStreamToFile(rc, dst); err != nil {
			rc.Close()
			return fmt.Errorf("extracting %s from zip: %w", base, err)
		}
		rc.Close()
	}
	return dumpImageDir(workDir, outDir, "fastboot-zip", opts, logf)
}

func dumpPayloadZip(payloadEntry *zip.File, outDir string, opts DumpOptions, logf LogFunc) error {
	workDir := filepath.Join(outDir, ".work")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		return err
	}
	defer os.RemoveAll(workDir)

	payloadPath := filepath.Join(workDir, "payload.bin")
	logf("extracting payload.bin from zip (%d MB compressed)...", payloadEntry.CompressedSize64/(1<<20))
	rc, err := payloadEntry.Open()
	if err != nil {
		return err
	}
	if err := writeStreamToFile(rc, payloadPath); err != nil {
		rc.Close()
		return err
	}
	rc.Close()

	img, err := payload.Open(payloadPath)
	if err != nil {
		return err
	}
	defer img.Close()
	logf("manifest: %d partitions, block_size=%d", len(img.Manifest.Partitions), img.Manifest.BlockSize)

	partDir := filepath.Join(outDir, "partitions")
	results, err := img.Extract(partDir, opts.Partitions, logf)
	if err != nil {
		return err
	}

	m := &report.Manifest{
		Source:    "ota-zip",
		Generated: time.Now().Format("2006-01-02 15:04:05"),
	}
	for _, r := range results {
		pr := report.Partition{Name: r.Name, SizeMB: float64(r.Size) / (1 << 20), Source: "payload", SHA256: r.SHA256}
		st, err := fsys.Extract(r.Path, filepath.Join(outDir, "files", r.Name), logf)
		if err != nil {
			return fmt.Errorf("extracting filesystem for %s: %w", r.Name, err)
		}
		pr.FS = st.FS
		if !st.Skipped {
			logf("  %-14s %-7s %d files, %d symlinks", r.Name, st.FS, st.Files, st.Symlinks)
		}
		m.Partitions = append(m.Partitions, pr)
	}
	if err := report.SaveManifest(outDir, m); err != nil {
		return err
	}
	logf("dump completed in %s", outDir)
	return nil
}
