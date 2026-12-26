// Package report generates the dump's README.txt: partition inventory,
// stock build info, vbmeta facts, blob stats, dependency graph summary,
// and boot image SHA-256 hashes.
package report

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"cronos/internal/depgraph"
	"cronos/internal/elfx"
)

// LogFunc receives one-line progress messages.
type LogFunc = func(format string, args ...any)

// Partition describes one dumped partition for the manifest.
type Partition struct {
	Name   string  `json:"name"`
	SizeMB float64 `json:"size_mb"`
	FS     string  `json:"fs"`
	Source string  `json:"source"`
	SHA256 string  `json:"sha256,omitempty"`
}

// Manifest is written to <dump>/dump-manifest.json by the dump flows and
// consumed by Generate.
type Manifest struct {
	Source     string      `json:"source"`
	Generated  string      `json:"generated"`
	Partitions []Partition `json:"partitions"`
}

// SaveManifest persists the dump manifest inside dir.
func SaveManifest(dir string, m *Manifest) error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "dump-manifest.json"), data, 0o644)
}

// LoadManifest reads a previously saved manifest, returning nil if absent.
func LoadManifest(dir string) *Manifest {
	data, err := os.ReadFile(filepath.Join(dir, "dump-manifest.json"))
	if err != nil {
		return nil
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil
	}
	return &m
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

// Generate writes <dir>/README.txt.
func Generate(dir string, logf LogFunc) error {
	filesRoot := filepath.Join(dir, "files")
	m := LoadManifest(dir)
	if m == nil {
		m = inferManifest(dir)
	}

	var b strings.Builder
	b.WriteString("CRONOS REPORT\n")
	b.WriteString("=============\n")
	fmt.Fprintf(&b, "Dump source   : %s\n", m.Source)
	gen := m.Generated
	if gen == "" {
		gen = time.Now().Format("2006-01-02 15:04:05")
	}
	fmt.Fprintf(&b, "Generated     : %s\n", gen)

	b.WriteString("--- PARTITIONS ---\n")
	fmt.Fprintf(&b, "%-16s %-10s %-8s %s\n", "name", "size(MB)", "fs", "source")
	for _, p := range m.Partitions {
		fmt.Fprintf(&b, "%-16s %-10.1f %-8s %s\n", p.Name, p.SizeMB, p.FS, p.Source)
	}

	b.WriteString("--- BUILD INFO (stock) ---\n")
	props := collectBuildProps(filesRoot)
	if len(props) == 0 {
		b.WriteString("(no build.prop found)\n")
	}
	keys := make([]string, 0, len(props))
	for k := range props {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&b, "%-38s: %s\n", k, props[k])
	}

	b.WriteString("--- VBMETA ---\n")
	b.WriteString(vbmetaInfo(filepath.Join(dir, "partitions", "vbmeta.img")))

	infos := map[string]*elfx.Info{}
	if st, serr := os.Stat(filesRoot); serr == nil && st.IsDir() {
		var err error
		infos, err = elfx.Scan(filesRoot)
		if err != nil {
			return err
		}
	}
	var arm64, arm32, other int
	for _, i := range infos {
		switch i.Machine {
		case "arm64":
			arm64++
		case "arm":
			arm32++
		default:
			other++
		}
	}
	total := countRegularFiles(filesRoot)
	b.WriteString("--- BLOBS ---\n")
	fmt.Fprintf(&b, "ELF files: %d (arm64: %d, arm: %d, other: %d)\n", len(infos), arm64, arm32, other)
	fmt.Fprintf(&b, "Non-ELF  : %d\n", total-len(infos))

	b.WriteString("--- DEPENDENCY GRAPH ---\n")
	var ldSections []string
	for _, ldc := range depgraph.FindLDConfig(filesRoot) {
		if s, err := depgraph.ParseLDConfig(ldc); err == nil {
			ldSections = append(ldSections, s...)
		}
	}
	graph := depgraph.Build(infos, nil, ldSections)
	fmt.Fprintf(&b, "Missing nodes : %d", len(graph.Missing))
	if len(graph.Missing) == 0 {
		b.WriteString(" (none)\n")
	} else {
		b.WriteString("\n")
		seen := map[string]bool{}
		for _, miss := range graph.Missing {
			if !seen[miss.Needed] {
				seen[miss.Needed] = true
				fmt.Fprintf(&b, "  %s (needed by %s)\n", miss.Needed, miss.File)
			}
		}
	}
	fmt.Fprintf(&b, "Orphan libs   : %d\n", len(graph.Orphans))

	b.WriteString("--- BOOT / INTEGRITY ---\n")
	bootImages := []string{"boot.img", "init_boot.img", "vendor_boot.img", "recovery.img", "dtbo.img"}
	foundBoot := 0
	for _, name := range bootImages {
		p := filepath.Join(dir, "partitions", name)
		sum, err := sha256File(p)
		if err != nil {
			continue
		}
		foundBoot++
		fmt.Fprintf(&b, "%-23s: %s\n", name+" sha256", sum)
	}
	if foundBoot == 0 {
		b.WriteString("(no boot images present in partitions/)\n")
	}

	out := filepath.Join(dir, "README.txt")
	if err := os.WriteFile(out, []byte(b.String()), 0o644); err != nil {
		return err
	}
	if logf != nil {
		logf("report written to %s", out)
	}
	return nil
}

// inferManifest builds a manifest from partitions/*.img when none was saved.
func inferManifest(dir string) *Manifest {
	m := &Manifest{Source: "unknown"}
	entries, err := os.ReadDir(filepath.Join(dir, "partitions"))
	if err != nil {
		return m
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".img") {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		m.Partitions = append(m.Partitions, Partition{
			Name:   strings.TrimSuffix(e.Name(), ".img"),
			SizeMB: float64(fi.Size()) / (1 << 20),
			FS:     "?",
			Source: "partitions/",
		})
	}
	sort.Slice(m.Partitions, func(i, j int) bool { return m.Partitions[i].Name < m.Partitions[j].Name })
	return m
}

var wantedPrefixes = []string{"ro.build.fingerprint", "ro.build.version.", "ro.product."}

func collectBuildProps(filesRoot string) map[string]string {
	out := map[string]string{}
	// Prioritized standard paths first, then dynamically discover any OEM partition build.prop.
	candidates := []string{
		filepath.Join(filesRoot, "system", "system", "build.prop"),
		filepath.Join(filesRoot, "system", "build.prop"),
		filepath.Join(filesRoot, "vendor", "build.prop"),
		filepath.Join(filesRoot, "vendor", "etc", "build.prop"),
	}
	for _, pat := range []string{
		filepath.Join(filesRoot, "*", "build.prop"),
		filepath.Join(filesRoot, "*", "etc", "build.prop"),
	} {
		if matches, err := filepath.Glob(pat); err == nil {
			sort.Strings(matches)
			candidates = append(candidates, matches...)
		}
	}
	seen := map[string]bool{}
	for _, p := range candidates {
		if seen[p] {
			continue
		}
		seen[p] = true
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			for _, pre := range wantedPrefixes {
				if strings.HasPrefix(k, pre) {
					if _, dup := out[k]; !dup {
						out[k] = v
					}
					break
				}
			}
		}
	}
	return out
}

// vbmetaInfo reports magic, flags and rollback index from an AVB vbmeta.
func vbmetaInfo(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return "(vbmeta.img absent)\n"
	}
	defer f.Close()
	hdr := make([]byte, 128)
	if _, err := io.ReadFull(f, hdr); err != nil || string(hdr[:4]) != "AVB0" {
		return "(vbmeta.img present, AVB0 magic missing — not an AVB vbmeta?)\n"
	}
	rollback := binary.BigEndian.Uint64(hdr[56:64])
	flags := binary.BigEndian.Uint32(hdr[64:68])
	sum, _ := sha256File(path)
	return fmt.Sprintf("magic AVB0 ok, flags=0x%08x, rollback_index=%d\nsha256: %s\n", flags, rollback, sum)
}

func countRegularFiles(root string) int {
	n := 0
	filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			n++
		}
		return nil
	})
	return n
}
