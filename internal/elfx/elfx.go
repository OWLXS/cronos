// Package elfx scans a directory tree for ELF binaries and extracts
// dynamic linking metadata (DT_NEEDED, DT_SONAME, symbol versions).
package elfx

import (
	"debug/elf"
	"encoding/binary"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
)

// Info describes one ELF file found in the dump.
type Info struct {
	RelPath string
	Machine string // "arm64", "arm", ...
	Class   string // "64" or "32"
	Type    string // ET_EXEC, ET_DYN, ...
	SONAME  string
	Needed  []string
	VersDef []string // defined version names (.gnu.version_d)
	VersReq []string // required version names (.gnu.version_r)
}

// IsLib reports whether the file is a shared object.
func (i *Info) IsLib() bool { return i.SONAME != "" || strings.HasSuffix(i.RelPath, ".so") }

// ParseFile returns ELF metadata, or (nil, nil) for non-ELF files.
func ParseFile(path string) (*Info, error) {
	f, err := elf.Open(path)
	if err != nil {
		return nil, nil // not an ELF, silently ignored
	}
	defer f.Close()
	info := &Info{Type: f.Type.String()}
	switch f.Machine {
	case elf.EM_AARCH64:
		info.Machine = "arm64"
	case elf.EM_ARM:
		info.Machine = "arm"
	default:
		info.Machine = f.Machine.String()
	}
	if f.Class == elf.ELFCLASS64 {
		info.Class = "64"
	} else {
		info.Class = "32"
	}
	if libs, err := f.ImportedLibraries(); err == nil {
		info.Needed = libs
	}
	if names, err := f.DynString(elf.DT_SONAME); err == nil && len(names) > 0 {
		info.SONAME = names[0]
	}
	info.VersDef = versionNames(f, ".gnu.version_d", true)
	info.VersReq = versionNames(f, ".gnu.version_r", false)
	return info, nil
}

// Scan walks root recursively and returns every ELF keyed by relative path.
func Scan(root string) (map[string]*Info, error) {
	out := make(map[string]*Info)
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := ParseFile(p)
		if err != nil || info == nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		info.RelPath = filepath.ToSlash(rel)
		out[info.RelPath] = info
		return nil
	})
	return out, err
}

// versionNames parses .gnu.version_d (Verdef) or .gnu.version_r (Verneed)
// sections, collecting version name strings. Android targets are LE.
func versionNames(f *elf.File, secName string, defined bool) []string {
	sec := f.Section(secName)
	if sec == nil || int(sec.Link) >= len(f.Sections) {
		return nil
	}
	data, err := sec.Data()
	if err != nil {
		return nil
	}
	str, err := f.Sections[sec.Link].Data()
	if err != nil {
		return nil
	}
	u16 := func(b []byte, off int) uint16 { return binary.LittleEndian.Uint16(b[off:]) }
	u32 := func(b []byte, off int) uint32 { return binary.LittleEndian.Uint32(b[off:]) }
	cstr := func(off uint32) string {
		if int(off) >= len(str) {
			return ""
		}
		s := str[off:]
		if i := strings.IndexByte(string(s), 0); i >= 0 {
			return string(s[:i])
		}
		return string(s)
	}
	seen := map[string]bool{}
	var names []string
	add := func(n string) {
		if n != "" && !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	if defined {
		for off := 0; off+20 <= len(data); {
			cnt := int(u16(data, off+6))
			aux := off + int(u32(data, off+12))
			next := int(u32(data, off+16))
			for i := 0; i < cnt && aux+8 <= len(data); i++ {
				add(cstr(u32(data, aux)))
				n := int(u32(data, aux+4))
				if n == 0 {
					break
				}
				aux += n
			}
			if next == 0 {
				break
			}
			off += next
		}
	} else {
		for off := 0; off+16 <= len(data); {
			cnt := int(u16(data, off+2))
			aux := off + int(u32(data, off+8))
			next := int(u32(data, off+12))
			for i := 0; i < cnt && aux+12 <= len(data); i++ {
				add(cstr(u32(data, aux+4)))
				n := int(u32(data, aux+8))
				if n == 0 {
					break
				}
				aux += n
			}
			if next == 0 {
				break
			}
			off += next
		}
	}
	sort.Strings(names)
	return names
}
