// cronos extracts proprietary blobs from Android stock firmware
// (full OTA zip, fastboot zip/directory, Samsung tar/tar.md5, or rooted ADB
// device) and verifies dependency graph closure.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"cronos/internal/depgraph"
	"cronos/internal/elfx"
	"cronos/internal/bootimg"
	"cronos/internal/report"
	"cronos/internal/scanner"
	"cronos/internal/source"
)

// version is overridden at build time via -ldflags "-X main.version=vX.Y.Z".
var version = "dev"

const usage = `cronos — universal Android proprietary blob extractor & verifier

Usage:
  cronos dump --zip <ota-or-fastboot.zip> --out <dir> [--partitions p1,p2,...]
  cronos dump --dir <fastboot-dir> --out <dir> [--partitions p1,p2,...]
  cronos dump --tar <firmware.tar|tar.md5> --out <dir> [--partitions p1,p2,...]
  cronos dump --adb [--serial X] --out <dir> [--partitions p1,p2,...] [--exclude-file <file>]
  cronos verify --dir <dumpdir> [--proprietary-list <file>] [--system-allowlist <file>]
  cronos boot-diff --stock <boot.img> --patched <boot_patched.img> --out <exclude.txt>
  cronos ksu-diff --stock <boot.img> --patched <boot_patched.img> --out <exclude.txt>
  cronos report --dir <dumpdir>
  cronos version
  cronos help

Each subcommand accepts -h/--help for details.
`

const helpDump = `Usage:
  cronos dump --zip <ota-or-fastboot.zip> --out <dir> [--partitions p1,p2,...]
      Auto-detects full OTA zips (payload.bin) or fastboot zips (*.img /
      super.img / super.img_sparsechunk.*), writing raw images to
      <dir>/partitions/ and extracted filesystems to <dir>/files/<partition>/.
  cronos dump --dir <images-dir> --out <dir> [--partitions p1,p2,...]
      Fastboot firmware directory: processes *.img and super.img /
      super.img_sparsechunk.* (assembled via simg2img + lpunpack).
      Filesystem partitions (ext4, erofs, f2fs, squashfs) are extracted
      to files/<partition>/; raw images are copied to partitions/.
  cronos dump --tar <firmware.tar|tar.md5> --out <dir> [--partitions p1,p2,...]
      Samsung .tar/.tar.md5 or generic tar firmware bundle: extracts
      *.img and decompresses *.img.lz4, then runs the image/super pipeline.
  cronos dump --adb [--serial X] --out <dir> [--partitions p1,p2,...] [--exclude-file <file>]
      Rooted live device: auto-discovers mounted AOSP & OEM partitions from
      /proc/mounts and streams tar archives (fallback: raw block pull).
      --exclude-file (alias: --ksu-filter) excludes matching glob paths.
`

const helpVerify = `Usage:
  cronos verify --dir <dumpdir> [--proprietary-list <file>] [--system-allowlist <file>]
      Verifies the ELF dependency graph (DT_NEEDED) over <dumpdir>/files,
      init .rc binary references, and VINTF HAL declarations.
      --proprietary-list: LineageOS proprietary-files.txt; diffs both ways.
      --system-allowlist: additional AOSP libs (glob, one per line).
      Exits with code 1 if any node or listed file is missing, 0 otherwise.
`

const helpBootDiff = `Usage:
  cronos boot-diff --stock <img1> --patched <img2> --out <exclude.txt>
  cronos ksu-diff  --stock <img1> --patched <img2> --out <exclude.txt>   (alias)
      Unpacks two boot/init_boot (v0-v4) or vendor_boot (v3/v4) images,
      compares ramdisk CPIO entries by SHA-256 and kernel hashes, and
      writes added/modified paths (KernelSU, Magisk, APatch, etc.) to --out.
`

const helpReport = `Usage:
  cronos report --dir <dumpdir>
      Generates <dumpdir>/README.txt with partition inventory, stock build
      info, vbmeta metadata, blob statistics, dependency graph summary,
      and boot image SHA-256 hashes.
`

func logf(format string, args ...any) {
	fmt.Printf(format+"\n", args...)
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
	os.Exit(2)
}

// parseFlags handles --flag value, --flag=value and boolean flags.
func parseFlags(args []string, boolFlags map[string]bool) (map[string]string, error) {
	out := map[string]string{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-h" || a == "--help" {
			out["help"] = "true"
			continue
		}
		if !strings.HasPrefix(a, "--") {
			return nil, fmt.Errorf("unexpected argument %q (flags use --name)", a)
		}
		name := strings.TrimPrefix(a, "--")
		if k, v, ok := strings.Cut(name, "="); ok {
			out[k] = v
			continue
		}
		if boolFlags[name] {
			out[name] = "true"
			continue
		}
		if i+1 >= len(args) {
			return nil, fmt.Errorf("flag --%s requires a value", name)
		}
		i++
		out[name] = args[i]
	}
	return out, nil
}

func require(flags map[string]string, names ...string) error {
	for _, n := range names {
		if flags[n] == "" {
			return fmt.Errorf("missing required flag: --%s", n)
		}
	}
	return nil
}

func resolveExcludeFile(flags map[string]string) string {
	if flags["exclude-file"] != "" {
		return flags["exclude-file"]
	}
	return flags["ksu-filter"]
}

func cmdDump(args []string) {
	flags, err := parseFlags(args, map[string]bool{"adb": true})
	if err != nil {
		fatalf("%v", err)
	}
	if flags["help"] == "true" {
		fmt.Print(helpDump)
		return
	}
	if err := require(flags, "out"); err != nil {
		fatalf("%v", err)
	}
	opts := source.DumpOptions{
		Partitions:  source.ParsePartitions(flags["partitions"]),
		Serial:      flags["serial"],
		ExcludeFile: resolveExcludeFile(flags),
	}
	switch {
	case flags["zip"] != "":
		if err := source.DumpZip(flags["zip"], flags["out"], opts, logf); err != nil {
			fatalf("%v", err)
		}
	case flags["dir"] != "":
		if err := source.DumpDir(flags["dir"], flags["out"], opts, logf); err != nil {
			fatalf("%v", err)
		}
	case flags["tar"] != "":
		if err := source.DumpTar(flags["tar"], flags["out"], opts, logf); err != nil {
			fatalf("%v", err)
		}
	case flags["adb"] == "true":
		if err := source.DumpADB(flags["out"], opts, logf); err != nil {
			fatalf("%v", err)
		}
	default:
		fatalf("specify one of --zip <file>, --dir <images-dir>, --tar <file>, or --adb")
	}
}

func cmdVerify(args []string) int {
	flags, err := parseFlags(args, nil)
	if err != nil {
		fatalf("%v", err)
	}
	if flags["help"] == "true" {
		fmt.Print(helpVerify)
		return 0
	}
	if err := require(flags, "dir"); err != nil {
		fatalf("%v", err)
	}
	filesRoot := filepath.Join(flags["dir"], "files")
	if st, err := os.Stat(filesRoot); err != nil || !st.IsDir() {
		fatalf("%s does not exist or is not a directory — run 'dump' first", filesRoot)
	}

	infos, err := elfx.Scan(filesRoot)
	if err != nil {
		fatalf("scanning ELFs: %v", err)
	}
	logf("verify: %d ELF files found", len(infos))

	var extraAllow []string
	if flags["system-allowlist"] != "" {
		extraAllow, err = depgraph.ParseProprietaryList(flags["system-allowlist"])
		if err != nil {
			fatalf("reading system-allowlist: %v", err)
		}
	}
	var ldSections []string
	for _, ldc := range depgraph.FindLDConfig(filesRoot) {
		s, err := depgraph.ParseLDConfig(ldc)
		if err == nil {
			ldSections = append(ldSections, s...)
		}
	}
	graph := depgraph.Build(infos, extraAllow, ldSections)
	fmt.Print(graph.Format())

	elfPaths := make([]string, 0, len(infos))
	for p := range infos {
		elfPaths = append(elfPaths, p)
	}
	scan, err := scanner.Scan(filesRoot, elfPaths, logf)
	if err != nil {
		fatalf("scanner: %v", err)
	}
	fmt.Print(scan.Format())

	if flags["proprietary-list"] != "" {
		list, err := depgraph.ParseProprietaryList(flags["proprietary-list"])
		if err != nil {
			fatalf("reading proprietary-list: %v", err)
		}
		dumpPaths := listAllFiles(filesRoot)
		missingFromDump, notInList := depgraph.DiffProprietaryList(list, dumpPaths)
		fmt.Printf("=== PROPRIETARY-LIST ===\n")
		fmt.Printf("--- IN LIST, MISSING FROM DUMP (%d) ---\n", len(missingFromDump))
		for _, p := range missingFromDump {
			fmt.Printf("  %s\n", p)
		}
		fmt.Printf("--- IN DUMP, NOT IN LIST (%d, informational) ---\n", len(notInList))
		show := notInList
		if len(show) > 50 {
			show = show[:50]
		}
		for _, p := range show {
			fmt.Printf("  %s\n", p)
		}
		if len(notInList) > len(show) {
			fmt.Printf("  ... and %d more\n", len(notInList)-len(show))
		}
		if len(missingFromDump) > 0 {
			return 1
		}
	}
	if len(graph.Missing) > 0 {
		return 1
	}
	return 0
}

func listAllFiles(filesRoot string) []string {
	var out []string
	filepath.WalkDir(filesRoot, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(filesRoot, p)
		if err == nil {
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	sort.Strings(out)
	return out
}

func cmdBootDiff(args []string) {
	flags, err := parseFlags(args, nil)
	if err != nil {
		fatalf("%v", err)
	}
	if flags["help"] == "true" {
		fmt.Print(helpBootDiff)
		return
	}
	if err := require(flags, "stock", "patched", "out"); err != nil {
		fatalf("%v", err)
	}
	if _, err := bootimg.RunDiff(flags["stock"], flags["patched"], flags["out"], logf); err != nil {
		fatalf("%v", err)
	}
}

func cmdReport(args []string) {
	flags, err := parseFlags(args, nil)
	if err != nil {
		fatalf("%v", err)
	}
	if flags["help"] == "true" {
		fmt.Print(helpReport)
		return
	}
	if err := require(flags, "dir"); err != nil {
		fatalf("%v", err)
	}
	if err := report.Generate(flags["dir"], logf); err != nil {
		fatalf("%v", err)
	}
}

func main() {
	if len(os.Args) < 2 {
		fmt.Print(usage)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "dump":
		cmdDump(os.Args[2:])
	case "verify":
		os.Exit(cmdVerify(os.Args[2:]))
	case "boot-diff", "ksu-diff":
		cmdBootDiff(os.Args[2:])
	case "report":
		cmdReport(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Printf("cronos %s\n", version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand: %s\n\n", os.Args[1])
		fmt.Print(usage)
		os.Exit(2)
	}
}
