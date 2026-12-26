package depgraph

import (
	"bufio"
	"os"
	"strings"
)

// ParseProprietaryList parses a LineageOS proprietary-files.txt: one path
// per line, '#' comments, optional leading '-' (optional/dependent blob),
// and suffixes cut at the first ';' or '|' (e.g. ";DISABLE_CHECKELF",
// "|sha1").
func ParseProprietaryList(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		if i := strings.IndexAny(line, ";|"); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		line = strings.TrimPrefix(line, "-")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		out = append(out, line)
	}
	return out, sc.Err()
}

// IsBannedProprietary returns true if the path should NOT be treated as a proprietary blob
// (e.g. SEPolicy CIL files, SELinux contexts, fs_config, build props, mkshrc).
func IsBannedProprietary(relPath string) bool {
	base := strings.ToLower(relPath)
	if i := strings.LastIndexByte(base, '/'); i >= 0 {
		base = base[i+1:]
	}
	if strings.HasSuffix(base, ".cil") ||
		strings.HasSuffix(base, "_contexts") ||
		strings.HasPrefix(base, "fs_config_") ||
		base == "mkshrc" ||
		base == "precompiled_sepolicy" ||
		base == "selinux_version" ||
		base == "plat_sepolicy_and_mapping.sha256" ||
		base == "build.prop" ||
		base == "default.prop" ||
		base == "prop.default" {
		return true
	}
	return false
}

// DiffProprietaryList compares a proprietary-files list against the files
// present in a dump (relPaths relative to files/). Returns list entries
// missing from the dump and dump paths not covered by the list.
func DiffProprietaryList(list []string, dumpPaths []string) (missingFromDump, notInList []string) {
	dump := make(map[string]bool, len(dumpPaths))
	for _, p := range dumpPaths {
		dump[p] = true
	}
	listed := make(map[string]bool, len(list))
	for _, e := range list {
		listed[e] = true
		if !dump[e] {
			missingFromDump = append(missingFromDump, e)
		}
	}
	for _, p := range dumpPaths {
		if !listed[p] && !IsBannedProprietary(p) {
			notInList = append(notInList, p)
		}
	}
	return missingFromDump, notInList
}
