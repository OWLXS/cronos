// Package depgraph resolves DT_NEEDED edges of every ELF in a dump and
// reports missing nodes, orphan libs, SONAME conflicts and arch mismatches.
package depgraph

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"cronos/internal/elfx"
)

// LogFunc receives one-line progress messages.
type LogFunc = func(format string, args ...any)

// Missing is an unresolved DT_NEEDED edge.
type Missing struct {
	File   string
	Needed string
}

// Conflict is a SONAME provided by multiple files with divergent versions.
type Conflict struct {
	SONAME string
	Paths  []string
	Detail string
}

// ArchIssue is a binary resolved to a library of a different word size.
type ArchIssue struct {
	File     string
	Needed   string
	Resolved string
	FileArch string
	LibArch  string
}

// Result is the full dependency graph report.
type Result struct {
	Missing    []Missing
	Orphans    []string
	Conflicts  []Conflict
	ArchIssues []ArchIssue
	Resolved   int
	Total      int
	LDSections []string
}

// DefaultAllowlist lists AOSP system libraries that are expected to be
// absent from a proprietary-blob dump. '*' entries use path.Match.
func DefaultAllowlist() []string {
	return []string{
		"libc.so", "libm.so", "libdl.so", "libstdc++.so", "liblog.so",
		"libc++.so", "libutils.so", "libcutils.so", "libbinder.so",
		"libbinder_ndk.so", "libhidlbase.so", "libhidltransport.so",
		"libbase.so", "libz.so", "libcrypto.so", "libssl.so",
		"libselinux.so", "libprocessgroup.so", "libvndksupport.so",
		"libbacktrace.so", "libunwindstack.so", "liblzma.so", "libpcre2.so",
		"libpackagelistparser.so", "libnetd_client.so", "libsync.so",
		"libui.so", "libgui.so", "libandroid.so", "libaaudio.so",
		"libmediandk.so", "libnativewindow.so", "libhardware.so",
		"libhardware_legacy.so", "libgralloctypes.so", "libion.so",
		"libwilhelm.so", "libOpenMAXAL.so", "libEGL.so", "libGLESv2.so",
		"libandroid_runtime.so", "libcamera_metadata.so", "libcgrouprc.so",
		"libdmabufheap.so", "libtinyxml2.so", "libxml2.so",
		"libstagefright_foundation.so", "libaudioutils.so", "libpowerstats.so",
		"libsqlite.so", "libsensorservicehidl.so", "libft2.so", "libpng.so",
		"libjpeg.so", "libminikin.so", "libexpat.so", "libneuralnetworks.so",
		"android.hardware.*@*.so", "android.hardware.*-impl.so",
		"android.hardware.*-V*-ndk.so", "android.hardware.*-V*.so",
		"android.media.*-V*-ndk.so", "android.se.*-V*-ndk.so",
		"android.hidl.*@*.so", "android.system.*@*.so",
		"android.frameworks.*@*.so",
	}
}

func allowlisted(name string, list []string) bool {
	for _, e := range list {
		if e == name {
			return true
		}
		if strings.ContainsAny(e, "*?[") {
			if ok, _ := path.Match(e, name); ok {
				return true
			}
		}
	}
	return false
}

// ParseLDConfig extracts namespace section names from an ld.config.txt.
func ParseLDConfig(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var sections []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "dir.") {
			name := strings.TrimPrefix(line, "dir.")
			if i := strings.IndexAny(name, " \t="); i > 0 {
				name = name[:i]
			}
			sections = append(sections, name)
		}
	}
	return sections, nil
}

// FindLDConfig locates ld.config.txt files inside a dump's files/ tree.
func FindLDConfig(filesRoot string) []string {
	var out []string
	for _, rel := range []string{
		"vendor/etc/ld.config.txt",
		"vendor_dlkm/etc/ld.config.txt",
		"odm/etc/ld.config.txt",
		"product/etc/ld.config.txt",
		"system_ext/etc/ld.config.txt",
		"system/etc/ld.config.txt",
		"system/system/etc/ld.config.txt",
		"linkerconfig/ld.config.txt",
	} {
		if _, err := os.Stat(filepath.Join(filesRoot, rel)); err == nil {
			out = append(out, filepath.Join(filesRoot, rel))
		}
	}
	return out
}

// Build resolves every DT_NEEDED edge in infos. ldSections are namespace
// names previously parsed from ld.config.txt (may be nil).
func Build(infos map[string]*elfx.Info, extraAllow, ldSections []string) *Result {
	allow := append(DefaultAllowlist(), extraAllow...)
	bySONAME := map[string][]string{}
	byBase := map[string][]string{}
	for rel, info := range infos {
		if info.SONAME != "" {
			bySONAME[info.SONAME] = append(bySONAME[info.SONAME], rel)
		}
		byBase[path.Base(rel)] = append(byBase[path.Base(rel)], rel)
	}

	res := &Result{}
	referenced := map[string]bool{}
	keys := make([]string, 0, len(infos))
	for k := range infos {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, rel := range keys {
		info := infos[rel]
		for _, need := range info.Needed {
			res.Total++
			cands := bySONAME[need]
			if len(cands) == 0 {
				cands = byBase[need]
			}
			if len(cands) == 0 {
				if allowlisted(need, allow) {
					res.Resolved++
					continue
				}
				res.Missing = append(res.Missing, Missing{File: rel, Needed: need})
				continue
			}
			res.Resolved++
			chosen := cands[0]
			for _, c := range cands {
				referenced[c] = true
				if infos[c].Class == info.Class {
					chosen = c
				}
			}
			if infos[chosen].Class != info.Class {
				res.ArchIssues = append(res.ArchIssues, ArchIssue{
					File: rel, Needed: need, Resolved: chosen,
					FileArch: info.Class, LibArch: infos[chosen].Class,
				})
			}
		}
	}

	for rel, info := range infos {
		if info.IsLib() && !referenced[rel] {
			res.Orphans = append(res.Orphans, rel)
		}
	}
	sort.Strings(res.Orphans)

	for soname, pathsList := range bySONAME {
		if len(pathsList) < 2 {
			continue
		}
		base := strings.Join(infos[pathsList[0]].VersDef, ",")
		diverge := false
		for _, p := range pathsList[1:] {
			if strings.Join(infos[p].VersDef, ",") != base {
				diverge = true
				break
			}
		}
		if diverge {
			sort.Strings(pathsList)
			res.Conflicts = append(res.Conflicts, Conflict{
				SONAME: soname,
				Paths:  pathsList,
				Detail: "divergent symbol version sets",
			})
		}
	}
	sort.Slice(res.Conflicts, func(i, j int) bool { return res.Conflicts[i].SONAME < res.Conflicts[j].SONAME })

	res.LDSections = ldSections
	return res
}

// Format renders the report in plain text.
func (r *Result) Format() string {
	var b strings.Builder
	fmt.Fprintf(&b, "=== DEPENDENCY GRAPH ===\n")
	fmt.Fprintf(&b, "Resolved edges: %d/%d\n", r.Resolved, r.Total)
	if len(r.LDSections) > 0 {
		fmt.Fprintf(&b, "ld.config.txt namespaces: %s\n", strings.Join(r.LDSections, ", "))
	}
	fmt.Fprintf(&b, "--- MISSING (%d) ---\n", len(r.Missing))
	if len(r.Missing) == 0 {
		b.WriteString("  none\n")
	}
	for _, m := range r.Missing {
		fmt.Fprintf(&b, "  %s: %s\n", m.File, m.Needed)
	}
	fmt.Fprintf(&b, "--- ORPHAN LIBS (%d, informational) ---\n", len(r.Orphans))
	for _, o := range r.Orphans {
		fmt.Fprintf(&b, "  %s\n", o)
	}
	fmt.Fprintf(&b, "--- SONAME CONFLICTS (%d) ---\n", len(r.Conflicts))
	for _, c := range r.Conflicts {
		fmt.Fprintf(&b, "  %s (%s):\n", c.SONAME, c.Detail)
		for _, p := range c.Paths {
			fmt.Fprintf(&b, "    %s\n", p)
		}
	}
	fmt.Fprintf(&b, "--- 32/64-BIT MISMATCHES (%d) ---\n", len(r.ArchIssues))
	for _, a := range r.ArchIssues {
		fmt.Fprintf(&b, "  %s (%s-bit) needs %s, resolved to %s (%s-bit)\n",
			a.File, a.FileArch, a.Needed, a.Resolved, a.LibArch)
	}
	return b.String()
}
