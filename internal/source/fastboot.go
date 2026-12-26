package source

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"cronos/internal/fsys"
	"cronos/internal/report"
)

// DumpDir processes a fastboot firmware directory: raw/filesystem *.img files
// plus a super.img or super.img_sparsechunk.* set unpacked via simg2img + lpunpack.
func DumpDir(imgDir, outDir string, opts DumpOptions, logf LogFunc) error {
	return dumpImageDir(imgDir, outDir, "fastboot-dir", opts, logf)
}

func dumpImageDir(imgDir, outDir, sourceLabel string, opts DumpOptions, logf LogFunc) error {
	entries, err := filepath.Glob(filepath.Join(imgDir, "*.img"))
	if err != nil {
		return err
	}
	chunks, err := findSparseChunks(imgDir)
	if err != nil {
		return err
	}
	if len(entries) == 0 && len(chunks) == 0 {
		return fmt.Errorf("no .img or super.img_sparsechunk.* files found in %s", imgDir)
	}
	sort.Strings(entries)

	workRoot := filepath.Join(outDir, ".work")
	defer os.RemoveAll(workRoot)

	partDir := filepath.Join(outDir, "partitions")
	if err := os.MkdirAll(partDir, 0o755); err != nil {
		return err
	}
	m := &report.Manifest{
		Source:    sourceLabel,
		Generated: time.Now().Format("2006-01-02 15:04:05"),
	}

	// 1) super.img or super.img_sparsechunk.*: convert sparse -> raw -> lpunpack
	superParts := map[string]string{}
	var standalone []string
	var superInputs []string
	for _, e := range entries {
		if filepath.Base(e) == "super.img" {
			superInputs = []string{e}
			continue
		}
		standalone = append(standalone, e)
	}
	if len(superInputs) == 0 && len(chunks) > 0 {
		superInputs = chunks
	}
	if len(superInputs) > 0 {
		superParts, err = unpackSuper(superInputs, outDir, logf)
		if err != nil {
			return err
		}
	} else {
		logf("super.img absent — logical partitions will only come from standalone images (if any)")
	}

	// Normalize A/B slots: prefer populated _a slot, fall back to populated _b, skip 0-byte slots.
	superParts = normalizeSlots(superParts, logf)

	// 2) super-unpacked partitions win over standalone duplicates
	var failures []string
	for _, name := range sortedKeys(superParts) {
		src := superParts[name]
		if !opts.WantPartition(name) {
			os.Remove(src)
			continue
		}
		dst := filepath.Join(partDir, name+".img")
		logf("partition %-14s (super) copying...", name)
		if err := copyFile(src, dst); err != nil {
			return fmt.Errorf("copying %s: %w", name, err)
		}
		os.Remove(src) // scratch cleanup as we go
		pr := report.Partition{Name: name, Source: "super/lpunpack"}
		if err := extractFS(dst, outDir, name, &pr, logf); err != nil {
			logf("error extracting %s: %v", name, err)
			failures = append(failures, name+": "+err.Error())
			pr.FS = "error"
		}
		if fi, err := os.Stat(dst); err == nil {
			pr.SizeMB = float64(fi.Size()) / (1 << 20)
		}
		m.Partitions = append(m.Partitions, pr)
	}

	// 3) standalone images
	for _, imgPath := range standalone {
		name := strings.TrimSuffix(filepath.Base(imgPath), ".img")
		if _, dup := superParts[name]; dup {
			logf("partition %-14s standalone skipped (super version takes precedence)", name)
			continue
		}
		if !opts.WantPartition(name) {
			continue
		}
		dst := filepath.Join(partDir, name+".img")
		logf("image %-16s copying...", name+".img")
		if err := copyFile(imgPath, dst); err != nil {
			return fmt.Errorf("copying %s: %w", name, err)
		}
		pr := report.Partition{Name: name, Source: sourceLabel}
		fi, _ := os.Stat(dst)
		if fi != nil {
			pr.SizeMB = float64(fi.Size()) / (1 << 20)
		}
		fskind, err := fsys.Detect(dst)
		if err != nil {
			return err
		}
		if fsys.IsExtractable(fskind) {
			if err := extractFS(dst, outDir, name, &pr, logf); err != nil {
				logf("error extracting %s: %v", name, err)
				failures = append(failures, name+": "+err.Error())
				pr.FS = "error"
			}
		} else {
			// raw image (boot, init_boot, vendor_boot, dtbo, modem, tee, ...): keep as-is
			pr.FS = "raw"
			sum, err := sha256File(dst)
			if err != nil {
				return err
			}
			pr.SHA256 = sum
			logf("  %-14s raw  %8.1f MB  sha256=%s", name, pr.SizeMB, sum)
		}
		m.Partitions = append(m.Partitions, pr)
	}

	if err := report.SaveManifest(outDir, m); err != nil {
		return err
	}
	if len(failures) > 0 {
		logf("WARNING: %d partition(s) failed extraction:", len(failures))
		for _, f := range failures {
			logf("  %s", f)
		}
	}
	logf("dump completed in %s (%d partitions)", outDir, len(m.Partitions))
	return nil
}

// findSparseChunks discovers super.img_sparsechunk.* files and sorts them
// numerically by their trailing chunk index.
func findSparseChunks(imgDir string) ([]string, error) {
	matches, err := filepath.Glob(filepath.Join(imgDir, "super.img_sparsechunk.*"))
	if err != nil {
		return nil, err
	}
	if len(matches) == 0 {
		return nil, nil
	}
	type chunk struct {
		path string
		idx  int
		hasN bool
	}
	items := make([]chunk, 0, len(matches))
	for _, p := range matches {
		base := filepath.Base(p)
		suffix := strings.TrimPrefix(base, "super.img_sparsechunk.")
		n, err := strconv.Atoi(suffix)
		items = append(items, chunk{path: p, idx: n, hasN: err == nil})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].hasN && items[j].hasN && items[i].idx != items[j].idx {
			return items[i].idx < items[j].idx
		}
		return items[i].path < items[j].path
	})
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.path
	}
	return out, nil
}

// unpackSuper converts one super.img (or multiple sparsechunks) and runs lpunpack,
// returning partition name -> unpacked image path inside the scratch dir.
func unpackSuper(superInputs []string, outDir string, logf LogFunc) (map[string]string, error) {
	simg, err := exec.LookPath("simg2img")
	if err != nil {
		return nil, fmt.Errorf("super.img requires 'simg2img' in PATH")
	}
	lpu, err := exec.LookPath("lpunpack")
	if err != nil {
		return nil, fmt.Errorf("super.img requires 'lpunpack' in PATH")
	}
	work := filepath.Join(outDir, ".work", "super")
	if err := os.MkdirAll(work, 0o755); err != nil {
		return nil, err
	}
	raw := filepath.Join(work, "super.raw")
	superRaw := superInputs[0]

	if len(superInputs) > 1 {
		logf("super sparsechunks (%d chunks): assembling -> raw (simg2img)...", len(superInputs))
		args := append(append([]string{}, superInputs...), raw)
		cmd := exec.Command(simg, args...)
		if out, err := cmd.CombinedOutput(); err != nil {
			return nil, fmt.Errorf("simg2img failed on sparsechunks: %w\n%s", err, out)
		}
		superRaw = raw
	} else {
		kind, err := fsys.Detect(superInputs[0])
		if err != nil {
			return nil, err
		}
		if kind == "sparse" {
			logf("super.img: sparse -> raw (simg2img, may take a while)...")
			cmd := exec.Command(simg, superInputs[0], raw)
			if out, err := cmd.CombinedOutput(); err != nil {
				return nil, fmt.Errorf("simg2img failed on super.img: %w\n%s", err, out)
			}
			superRaw = raw
		} else {
			logf("super.img is already raw (%s)", kind)
		}
	}

	logf("super.img: lpunpack...")
	upDir := filepath.Join(work, "unpacked")
	if err := os.MkdirAll(upDir, 0o755); err != nil {
		return nil, err
	}
	cmd := exec.Command(lpu, superRaw, upDir)
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("lpunpack failed: %w\n%s", err, out)
	}
	if superRaw == raw {
		os.Remove(raw) // huge intermediate goes away immediately
	}
	imgs, err := filepath.Glob(filepath.Join(upDir, "*.img"))
	if err != nil {
		return nil, err
	}
	if len(imgs) == 0 {
		return nil, fmt.Errorf("lpunpack produced no partitions from %s", superInputs[0])
	}
	out := map[string]string{}
	for _, p := range imgs {
		name := strings.TrimSuffix(filepath.Base(p), ".img")
		out[name] = p
	}
	logf("super.img: %d logical partitions (%s)", len(out), strings.Join(sortedKeys(out), ", "))
	return out, nil
}

// extractFS runs the fs pipeline for one partition image already placed
// in partitions/ and fills the manifest entry.
func extractFS(imgPath, outDir, name string, pr *report.Partition, logf LogFunc) error {
	st, err := fsys.Extract(imgPath, filepath.Join(outDir, "files", name), logf)
	if err != nil {
		return err
	}
	pr.FS = st.FS
	if !st.Skipped {
		logf("  %-14s %-7s %d files, %d symlinks", name, st.FS, st.Files, st.Symlinks)
	}
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func fileSize(path string) int64 {
	fi, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return fi.Size()
}

// normalizeSlots drops 0-byte inactive A/B slots and strips _a (or _b if _a
// is absent/empty) so the populated slot lands in files/<name>/.
func normalizeSlots(parts map[string]string, logf LogFunc) map[string]string {
	// First filter out 0-byte empty slots (common for inactive _b partitions in super.img).
	nonEmpty := map[string]string{}
	for _, name := range sortedKeys(parts) {
		p := parts[name]
		if fileSize(p) == 0 {
			logf("partition %-14s empty (0 bytes) — skipped", name)
			os.Remove(p)
			continue
		}
		nonEmpty[name] = p
	}

	out := map[string]string{}
	for _, name := range sortedKeys(nonEmpty) {
		norm := name
		if base, ok := strings.CutSuffix(name, "_a"); ok {
			if _, clash := nonEmpty[base]; !clash {
				norm = base
			}
		} else if base, ok := strings.CutSuffix(name, "_b"); ok {
			_, hasBase := nonEmpty[base]
			_, hasA := nonEmpty[base+"_a"]
			if !hasBase && !hasA {
				norm = base
			}
		}
		if norm != name {
			logf("partition %-14s normalized to %q", name, norm)
		}
		out[norm] = nonEmpty[name]
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
