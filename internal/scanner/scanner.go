// Package scanner sweeps a dump's files/ tree for init .rc service
// references and vintf HAL declarations, checking them against the
// binaries actually present.
package scanner

import (
	"encoding/xml"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// LogFunc receives one-line progress messages.
type LogFunc = func(format string, args ...any)

// MissingBin is a binary referenced by an .rc file but absent from the dump.
type MissingBin struct {
	RCFile  string
	Service string
	Path    string
}

// Result summarizes the scan.
type Result struct {
	MissingBins []MissingBin
	HALDeclared []string
	HALMissing  []string
}

var serviceRe = regexp.MustCompile(`^\s*service\s+(\S+)\s+(\S+)`)

// Scan walks filesRoot checking .rc references and vintf manifests.
// elfPaths are dump-relative paths of ELF files used for HAL matching;
// if nil, all regular files are used.
func Scan(filesRoot string, elfPaths []string, logf LogFunc) (*Result, error) {
	res := &Result{}
	var rcFiles, vintfFiles []string
	var allPaths []string
	err := filepath.WalkDir(filesRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(filesRoot, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		base := filepath.Base(p)
		switch {
		case strings.HasSuffix(base, ".rc"):
			rcFiles = append(rcFiles, p)
		case strings.Contains(rel, "/etc/vintf/") &&
			(strings.HasPrefix(base, "manifest") || strings.HasPrefix(base, "compatibility_matrix")) &&
			strings.HasSuffix(base, ".xml"):
			vintfFiles = append(vintfFiles, p)
		}
		allPaths = append(allPaths, rel)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if elfPaths == nil {
		elfPaths = allPaths
	}

	for _, rc := range rcFiles {
		rel, _ := filepath.Rel(filesRoot, rc)
		res.MissingBins = append(res.MissingBins, scanRC(rc, filepath.ToSlash(rel), filesRoot)...)
	}

	declared := map[string]bool{}
	for _, vf := range vintfFiles {
		for _, id := range parseVintf(vf) {
			declared[id] = true
		}
	}
	for id := range declared {
		res.HALDeclared = append(res.HALDeclared, id)
		found := false
		for _, p := range elfPaths {
			if strings.Contains(p, id) {
				found = true
				break
			}
		}
		if !found {
			res.HALMissing = append(res.HALMissing, id)
		}
	}
	sort.Strings(res.HALDeclared)
	sort.Strings(res.HALMissing)
	if logf != nil {
		logf("scanner: %d .rc files, %d vintf xmls, %d declared HALs", len(rcFiles), len(vintfFiles), len(res.HALDeclared))
	}
	return res, nil
}

func scanRC(path, rel, filesRoot string) []MissingBin {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []MissingBin
	seen := map[string]bool{}
	check := func(service, binPath string) {
		binPath = strings.TrimPrefix(binPath, "-")
		if !strings.HasPrefix(binPath, "/") || seen[binPath] {
			return
		}
		seen[binPath] = true
		full := filepath.Join(filesRoot, filepath.FromSlash(binPath))
		if _, err := os.Lstat(full); err != nil {
			out = append(out, MissingBin{RCFile: rel, Service: service, Path: binPath})
		}
	}
	for _, line := range strings.Split(string(data), "\n") {
		if m := serviceRe.FindStringSubmatch(line); m != nil {
			check(m[1], m[2])
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 || !strings.HasPrefix(fields[0], "exec") {
			continue
		}
		// exec [seclabel [user [group...]]] -- /path/to/bin
		for _, tok := range fields[1:] {
			if strings.HasPrefix(tok, "/") {
				check("(exec)", tok)
				break
			}
		}
	}
	return out
}

type vintfHal struct {
	Name      string   `xml:"name"`
	Versions  []string `xml:"version"`
	Transport string   `xml:"transport"`
	FQNames   []string `xml:"fqname"`
}

type vintfDoc struct {
	Hals []vintfHal `xml:"hal"`
}

// parseVintf extracts "name@version" HAL identifiers from a vintf
// manifest or compatibility matrix.
func parseVintf(path string) []string {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var doc vintfDoc
	if err := xml.Unmarshal(data, &doc); err != nil {
		return nil
	}
	var out []string
	for _, h := range doc.Hals {
		for _, fq := range h.FQNames {
			// @ver::IFace/instance -> @ver
			if i := strings.Index(fq, "::"); i > 0 {
				out = append(out, fq[:i])
			}
		}
		if h.Transport != "hwbinder" && h.Transport != "passthrough" {
			continue
		}
		for _, v := range h.Versions {
			if h.Name != "" && v != "" {
				out = append(out, h.Name+"@"+v)
			}
		}
	}
	return out
}

// Format renders the scan result in plain text.
func (r *Result) Format() string {
	var b strings.Builder
	fmt.Fprintf(&b, "=== SCANNER (.rc / vintf) ===\n")
	fmt.Fprintf(&b, "--- MISSING .rc BINARIES (%d) ---\n", len(r.MissingBins))
	if len(r.MissingBins) == 0 {
		b.WriteString("  none\n")
	}
	for _, m := range r.MissingBins {
		fmt.Fprintf(&b, "  %s: service %s -> %s\n", m.RCFile, m.Service, m.Path)
	}
	fmt.Fprintf(&b, "--- DECLARED HALs WITHOUT BINARY (%d of %d, informational) ---\n", len(r.HALMissing), len(r.HALDeclared))
	for _, h := range r.HALMissing {
		fmt.Fprintf(&b, "  %s\n", h)
	}
	return b.String()
}
