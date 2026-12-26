// Package bootimg unpacks Android boot/init_boot (header v0-v4) and
// vendor_boot (VNDRBOOT v3/v4) images, decompresses and parses ramdisk
// CPIO archives, and diffs a stock image against a root-patched one
// (KernelSU, Magisk, APatch, etc.).
package bootimg

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"
)

// LogFunc receives one-line progress messages.
type LogFunc = func(format string, args ...any)

const defaultBootPageSize = 4096

// Entry is one file in a ramdisk cpio tree.
type Entry struct {
	Mode uint32
	Hash string // sha256 of contents (regular files)
	Link string // symlink target
}

// BootInfo is an unpacked boot, init_boot, or vendor_boot image.
type BootInfo struct {
	Kind          string // "boot" or "vendor_boot"
	HeaderVersion uint32
	Compression   string
	KernelSHA256  string // empty when no kernel is present (e.g., init_boot, vendor_boot)
	Ramdisk       map[string]*Entry
}

func align4(n int) int { return (n + 3) &^ 3 }

func alignTo(n, pageSize int64) int64 {
	if pageSize <= 0 {
		return n
	}
	return ((n + pageSize - 1) / pageSize) * pageSize
}

// LoadBootImage parses an Android boot (v0-v4) or vendor_boot (v3/v4) image,
// hashes the kernel (if present), and decompresses/parses its ramdisk CPIO(s).
func LoadBootImage(path string) (*BootInfo, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(raw) < 8 {
		return nil, fmt.Errorf("%s: file too small to be a boot image", path)
	}
	switch string(raw[:8]) {
	case "ANDROID!":
		return parseAndroidBoot(path, raw)
	case "VNDRBOOT":
		return parseVendorBoot(path, raw)
	default:
		return nil, fmt.Errorf("%s: unrecognized boot magic %q (expected 'ANDROID!' or 'VNDRBOOT')", path, string(raw[:8]))
	}
}

func parseAndroidBoot(path string, raw []byte) (*BootInfo, error) {
	if len(raw) < 44 {
		return nil, fmt.Errorf("%s: truncated ANDROID! boot header", path)
	}
	u32 := func(off int) uint32 { return binary.LittleEndian.Uint32(raw[off:]) }
	version := u32(40)

	var kernelSize, ramdiskSize, pageSize, kernelOff, ramdiskOff int64
	switch version {
	case 0, 1, 2:
		kernelSize = int64(u32(8))
		ramdiskSize = int64(u32(16))
		pageSize = int64(u32(36))
		if pageSize == 0 || pageSize > 16*1024*1024 {
			return nil, fmt.Errorf("%s: invalid page_size %d in boot header v%d", path, pageSize, version)
		}
		kernelOff = pageSize
		ramdiskOff = kernelOff + alignTo(kernelSize, pageSize)
	case 3, 4:
		kernelSize = int64(u32(8))
		ramdiskSize = int64(u32(12))
		headerSize := int64(u32(20))
		if headerSize == 0 {
			headerSize = defaultBootPageSize
		}
		pageSize = defaultBootPageSize
		kernelOff = alignTo(headerSize, pageSize)
		ramdiskOff = kernelOff + alignTo(kernelSize, pageSize)
	default:
		return nil, fmt.Errorf("%s: unsupported boot header v%d (expected v0-v4)", path, version)
	}

	if kernelOff+kernelSize > int64(len(raw)) {
		return nil, fmt.Errorf("%s: kernel extends past end of file (truncated image?)", path)
	}
	if ramdiskOff+ramdiskSize > int64(len(raw)) {
		return nil, fmt.Errorf("%s: ramdisk extends past end of file (truncated image?)", path)
	}

	bi := &BootInfo{
		Kind:          "boot",
		HeaderVersion: version,
		Compression:   "none",
		Ramdisk:       map[string]*Entry{},
	}
	if kernelSize > 0 {
		kh := sha256.Sum256(raw[kernelOff : kernelOff+kernelSize])
		bi.KernelSHA256 = hex.EncodeToString(kh[:])
	}
	if ramdiskSize > 0 {
		comp, cpio, err := decompress(raw[ramdiskOff : ramdiskOff+ramdiskSize])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		bi.Compression = comp
		entries, err := ParseCpio(cpio)
		if err != nil {
			return nil, fmt.Errorf("%s: ramdisk cpio: %w", path, err)
		}
		bi.Ramdisk = entries
	}
	return bi, nil
}

func parseVendorBoot(path string, raw []byte) (*BootInfo, error) {
	if len(raw) < 2112 {
		return nil, fmt.Errorf("%s: truncated VNDRBOOT header", path)
	}
	u32 := func(off int) uint32 { return binary.LittleEndian.Uint32(raw[off:]) }
	version := u32(8)
	if version != 3 && version != 4 {
		return nil, fmt.Errorf("%s: unsupported vendor_boot header v%d (expected v3/v4)", path, version)
	}
	pageSize := int64(u32(12))
	if pageSize == 0 || pageSize > 16*1024*1024 {
		return nil, fmt.Errorf("%s: invalid page_size %d in vendor_boot header v%d", path, pageSize, version)
	}
	ramdiskSize := int64(u32(24))
	headerSize := int64(u32(2096))
	if headerSize == 0 {
		headerSize = pageSize
	}
	dtbSize := int64(u32(2100))

	ramdiskOff := alignTo(headerSize, pageSize)
	if ramdiskOff+ramdiskSize > int64(len(raw)) {
		return nil, fmt.Errorf("%s: vendor ramdisk extends past end of file (truncated image?)", path)
	}

	bi := &BootInfo{
		Kind:          "vendor_boot",
		HeaderVersion: version,
		Compression:   "none",
		Ramdisk:       map[string]*Entry{},
	}
	if ramdiskSize == 0 {
		return bi, nil
	}

	// vendor_boot v4 may store multiple ramdisk fragments described by a table.
	if version == 4 && len(raw) >= 2128 {
		tableSize := int64(u32(2112))
		entryNum := int64(u32(2116))
		entrySize := int64(u32(2120))
		if tableSize > 0 && entryNum > 0 && entrySize >= 8 {
			dtbOff := ramdiskOff + alignTo(ramdiskSize, pageSize)
			tableOff := dtbOff + alignTo(dtbSize, pageSize)
			if tableOff+entryNum*entrySize <= int64(len(raw)) {
				var comps []string
				seenComp := map[string]bool{}
				for i := int64(0); i < entryNum; i++ {
					eOff := tableOff + i*entrySize
					fragSize := int64(u32(int(eOff)))
					fragRel := int64(u32(int(eOff + 4)))
					if fragSize == 0 {
						continue
					}
					if fragRel+fragSize > ramdiskSize {
						return nil, fmt.Errorf("%s: vendor ramdisk fragment #%d out of bounds", path, i)
					}
					blob := raw[ramdiskOff+fragRel : ramdiskOff+fragRel+fragSize]
					comp, cpio, err := decompress(blob)
					if err != nil {
						return nil, fmt.Errorf("%s: vendor ramdisk fragment #%d: %w", path, i, err)
					}
					if !seenComp[comp] {
						seenComp[comp] = true
						comps = append(comps, comp)
					}
					entries, err := ParseCpio(cpio)
					if err != nil {
						return nil, fmt.Errorf("%s: vendor ramdisk fragment #%d cpio: %w", path, i, err)
					}
					for k, v := range entries {
						bi.Ramdisk[k] = v
					}
				}
				if len(comps) > 0 {
					bi.Compression = strings.Join(comps, "+")
				}
				return bi, nil
			}
		}
	}

	comp, cpio, err := decompress(raw[ramdiskOff : ramdiskOff+ramdiskSize])
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	bi.Compression = comp
	entries, err := ParseCpio(cpio)
	if err != nil {
		return nil, fmt.Errorf("%s: vendor ramdisk cpio: %w", path, err)
	}
	bi.Ramdisk = entries
	return bi, nil
}

// decompress sniffs the compression magic and expands the blob.
func decompress(data []byte) (string, []byte, error) {
	switch {
	case len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b:
		r, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return "", nil, err
		}
		out, err := io.ReadAll(r)
		return "gzip", out, err
	case len(data) >= 4 && data[0] == 0x02 && data[1] == 0x21 && data[2] == 0x4c && data[3] == 0x18,
		len(data) >= 4 && data[0] == 0x04 && data[1] == 0x22 && data[2] == 0x4d && data[3] == 0x18:
		out, err := execDecompress("lz4", []string{"-d", "-c"}, data)
		if err != nil {
			// legacy frames may need an explicit flag on some builds
			out, err = execDecompress("lz4", []string{"-d", "-c", "-l"}, data)
		}
		return "lz4", out, err
	case len(data) >= 4 && data[0] == 0x28 && data[1] == 0xb5 && data[2] == 0x2f && data[3] == 0xfd:
		out, err := execDecompress("zstd", []string{"-d", "-c"}, data)
		return "zstd", out, err
	case len(data) >= 6 && bytes.Equal(data[:6], []byte{0xfd, '7', 'z', 'X', 'Z', 0}):
		out, err := execDecompress("xz", []string{"-d", "-c"}, data)
		return "xz", out, err
	case len(data) >= 3 && data[0] == 0x5d && data[1] == 0 && data[2] == 0:
		out, err := execDecompress("xz", []string{"-d", "-c", "--format=lzma"}, data)
		return "lzma", out, err
	case len(data) >= 6 && (string(data[:6]) == "070701" || string(data[:6]) == "070702"):
		return "none", data, nil
	}
	return "", nil, fmt.Errorf("unrecognized ramdisk compression (magic % x)", data[:min(8, len(data))])
}

func execDecompress(tool string, args []string, data []byte) ([]byte, error) {
	bin, err := exec.LookPath(tool)
	if err != nil {
		return nil, fmt.Errorf("decompression requires '%s' in PATH", tool)
	}
	cmd := exec.Command(bin, args...)
	cmd.Stdin = bytes.NewReader(data)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s failed: %w (%s)", tool, err, strings.TrimSpace(errBuf.String()))
	}
	return out.Bytes(), nil
}

// ParseCpio parses a newc ("070701") cpio archive into a path->Entry map.
func ParseCpio(data []byte) (map[string]*Entry, error) {
	out := map[string]*Entry{}
	off := 0
	for {
		if off+110 > len(data) {
			return nil, fmt.Errorf("truncated header at offset %d", off)
		}
		hdr := data[off : off+110]
		if magic := string(hdr[:6]); magic != "070701" && magic != "070702" {
			return nil, fmt.Errorf("invalid cpio magic %q at offset %d", magic, off)
		}
		field := func(i int) (uint64, error) {
			var v uint64
			_, err := fmt.Sscanf(string(hdr[6+i*8:14+i*8]), "%x", &v)
			return v, err
		}
		mode, err := field(1)
		if err != nil {
			return nil, err
		}
		filesize, err := field(6)
		if err != nil {
			return nil, err
		}
		namesize, err := field(11)
		if err != nil {
			return nil, err
		}
		nameEnd := off + 110 + int(namesize)
		if namesize == 0 || nameEnd > len(data) {
			return nil, fmt.Errorf("truncated filename at offset %d", off)
		}
		name := strings.TrimRight(string(data[off+110:nameEnd]), "\x00")
		dataOff := align4(nameEnd)
		dataEnd := dataOff + int(filesize)
		if dataEnd > len(data) {
			return nil, fmt.Errorf("truncated payload for %q", name)
		}
		if name == "TRAILER!!!" {
			break
		}
		name = strings.TrimPrefix(name, "./")
		e := &Entry{Mode: uint32(mode)}
		body := data[dataOff:dataEnd]
		switch mode & 0o170000 {
		case 0o100000: // regular
			sum := sha256.Sum256(body)
			e.Hash = hex.EncodeToString(sum[:])
		case 0o120000: // symlink
			e.Link = string(body)
		}
		out[name] = e
		off = align4(dataEnd)
	}
	return out, nil
}

// DiffResult summarizes a stock vs patched comparison.
type DiffResult struct {
	Added, Removed, Modified []string
	KernelSame               bool
	StockKernelSHA           string
	PatchedKernelSHA         string
	StockCompression         string
	PatchedCompression       string
}

// DiffTrees classifies paths as added, removed or modified.
func DiffTrees(stock, patched map[string]*Entry) (added, removed, modified []string) {
	for p, pe := range patched {
		se, ok := stock[p]
		if !ok {
			added = append(added, p)
			continue
		}
		if se.Hash != pe.Hash || se.Link != pe.Link || se.Mode != pe.Mode {
			modified = append(modified, p)
		}
	}
	for p := range stock {
		if _, ok := patched[p]; !ok {
			removed = append(removed, p)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	sort.Strings(modified)
	return added, removed, modified
}

// RunDiff implements the boot-diff (alias: ksu-diff) subcommand.
func RunDiff(stockPath, patchedPath, outPath string, logf LogFunc) (*DiffResult, error) {
	stock, err := LoadBootImage(stockPath)
	if err != nil {
		return nil, err
	}
	patched, err := LoadBootImage(patchedPath)
	if err != nil {
		return nil, err
	}
	added, removed, modified := DiffTrees(stock.Ramdisk, patched.Ramdisk)
	res := &DiffResult{
		Added:              added,
		Removed:            removed,
		Modified:           modified,
		KernelSame:         stock.KernelSHA256 == patched.KernelSHA256,
		StockKernelSHA:     stock.KernelSHA256,
		PatchedKernelSHA:   patched.KernelSHA256,
		StockCompression:   stock.Compression,
		PatchedCompression: patched.Compression,
	}

	var b strings.Builder
	for _, p := range added {
		b.WriteString("/" + p + "\n")
	}
	for _, p := range modified {
		b.WriteString("/" + p + "\n")
	}
	if err := os.WriteFile(outPath, []byte(b.String()), 0o644); err != nil {
		return nil, err
	}

	logf("stock   (%s v%d): %d ramdisk entries (%s)", stock.Kind, stock.HeaderVersion, len(stock.Ramdisk), stock.Compression)
	logf("patched (%s v%d): %d ramdisk entries (%s)", patched.Kind, patched.HeaderVersion, len(patched.Ramdisk), patched.Compression)
	logf("ADDED (%d):", len(added))
	for _, p := range added {
		logf("  + /%s", p)
	}
	logf("MODIFIED (%d):", len(modified))
	for _, p := range modified {
		logf("  ~ /%s", p)
	}
	logf("REMOVED (%d):", len(removed))
	for _, p := range removed {
		logf("  - /%s", p)
	}
	switch {
	case stock.KernelSHA256 == "" && patched.KernelSHA256 == "":
		logf("kernel: none (ramdisk-only image)")
	case res.KernelSame:
		logf("kernel: identical (sha256 %s)", stock.KernelSHA256)
	default:
		logf("kernel: DIFFERS — stock %s vs patched %s", stock.KernelSHA256, patched.KernelSHA256)
	}
	logf("exclude filter written to %s (%d paths)", outPath, len(added)+len(modified))
	return res, nil
}
