package source

import (
	"archive/tar"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"cronos/internal/fsys"
	"cronos/internal/report"
)

// defaultADBTargets are standard AOSP partitions checked as fallback when
// block-level inspection is needed alongside /proc/mounts discovery.
var defaultADBTargets = []string{
	"system", "system_ext", "product", "vendor", "odm",
	"vendor_dlkm", "system_dlkm", "odm_dlkm",
}

// pseudoFSTypes are kernel/virtual filesystems excluded from ADB auto-discovery.
var pseudoFSTypes = map[string]bool{
	"tmpfs": true, "proc": true, "sysfs": true, "devpts": true, "devtmpfs": true,
	"cgroup": true, "cgroup2": true, "selinuxfs": true, "tracefs": true,
	"debugfs": true, "pstore": true, "bpf": true, "binder": true, "fuse": true,
	"fusectl": true, "sdcardfs": true, "configfs": true, "functionfs": true,
	"autofs": true, "securityfs": true, "mqueue": true, "hugetlbfs": true,
	"pipefs": true, "sockfs": true, "ramfs": true, "rootfs": true, "nsfs": true,
	"vfat": true, "exfat": true, "ntfs": true,
}

// excludedMountRoots are non-ROM top-level mountpoints excluded from auto-discovery.
var excludedMountRoots = map[string]bool{
	"/data": true, "/cache": true, "/metadata": true, "/mnt": true,
	"/storage": true, "/apex": true, "/dev": true, "/proc": true,
	"/sys": true, "/acct": true, "/config": true, "/debug_ramdisk": true,
	"/linkerconfig": true, "/bootstrap-apex": true, "/postinstall": true,
	"/tmp": true, "/efs": true, "/persist": true, "/second_stage_resources": true,
}

type adbMount struct {
	Name   string // normalized partition name (e.g. "system", "vendor", "mi_ext")
	TarDir string // directory on device to stream with tar (e.g. "/system", "/vendor")
	FS     string // filesystem type from /proc/mounts
}

type adb struct {
	bin    string
	serial string
}

func (a *adb) args(extra ...string) []string {
	var out []string
	if a.serial != "" {
		out = append(out, "-s", a.serial)
	}
	return append(out, extra...)
}

func (a *adb) run(extra ...string) ([]byte, error) {
	cmd := exec.Command(a.bin, a.args(extra...)...)
	return cmd.Output()
}

// shellSu runs a command as root on the device and returns stdout.
func (a *adb) shellSu(script string) ([]byte, error) {
	return a.run("shell", "su", "-c", script)
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// ensureDevice fails gracefully when no authorized device is present.
func (a *adb) ensureDevice() error {
	out, err := a.run("devices")
	if err != nil {
		return fmt.Errorf("failed running adb devices: %w", err)
	}
	var found, unauthorized bool
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		id, state := fields[0], fields[1]
		if a.serial != "" && id != a.serial {
			continue
		}
		switch state {
		case "device":
			found = true
		case "unauthorized":
			unauthorized = true
		}
	}
	if found {
		return nil
	}
	if unauthorized {
		return fmt.Errorf("device connected but unauthorized — accept the USB debugging prompt on the device")
	}
	return fmt.Errorf("no authorized adb device found (connect device with USB debugging and root via su)")
}

// DumpADB pulls system, vendor, and OEM partitions from a rooted live device,
// auto-discovering active mounts from /proc/mounts and falling back to block
// devices under /dev/block/mapper or /dev/block/by-name.
func DumpADB(outDir string, opts DumpOptions, logf LogFunc) error {
	bin, err := exec.LookPath("adb")
	if err != nil {
		return fmt.Errorf("'adb' binary not found in PATH")
	}
	a := &adb{bin: bin, serial: opts.Serial}
	if err := a.ensureDevice(); err != nil {
		return err
	}
	if _, err := a.shellSu("id"); err != nil {
		return fmt.Errorf("root (su) unavailable on device: %w", err)
	}

	var patterns []string
	if opts.ExcludeFile != "" {
		data, err := os.ReadFile(opts.ExcludeFile)
		if err != nil {
			return fmt.Errorf("reading exclude file: %w", err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "#") {
				patterns = append(patterns, line)
			}
		}
		logf("exclude-file: %d patterns loaded", len(patterns))
	}

	slotSuffix := ""
	if out, err := a.run("shell", "getprop", "ro.boot.slot_suffix"); err == nil {
		slotSuffix = strings.TrimSpace(string(out))
	}
	if slotSuffix != "" {
		logf("adb: active slot suffix %q", slotSuffix)
	}

	mountsRaw, err := a.shellSu("cat /proc/mounts")
	if err != nil {
		return fmt.Errorf("reading /proc/mounts: %w", err)
	}
	mounts := parseProcMounts(string(mountsRaw))
	byName := a.listBlockDir("/dev/block/by-name")
	byMapper := a.listBlockDir("/dev/block/mapper")

	// Collect candidate partition names: discovered mounts + default AOSP targets + explicitly requested partitions.
	mountMap := map[string]adbMount{}
	nameSet := map[string]bool{}
	for _, mt := range mounts {
		mountMap[mt.Name] = mt
		nameSet[mt.Name] = true
	}
	for _, name := range defaultADBTargets {
		nameSet[name] = true
	}
	for name := range opts.Partitions {
		nameSet[name] = true
	}
	names := make([]string, 0, len(nameSet))
	for n := range nameSet {
		if opts.WantPartition(n) {
			names = append(names, n)
		}
	}
	sort.Strings(names)

	m := &report.Manifest{
		Source:    "adb-device",
		Generated: time.Now().Format("2006-01-02 15:04:05"),
	}
	for _, name := range names {
		mt, isMounted := mountMap[name]
		blkPath := resolveBlockDevice(name, slotSuffix, byMapper, byName)
		if !isMounted && blkPath == "" {
			if len(opts.Partitions) > 0 {
				logf("partition %s not mounted and no block device found — skipped", name)
			}
			continue
		}

		dst := filepath.Join(outDir, "files", name)
		if err := os.MkdirAll(dst, 0o755); err != nil {
			return err
		}
		pr := report.Partition{Name: name, FS: mt.FS, Source: "adb"}
		if isMounted {
			logf("partition %-14s mounted (%s at %s), streaming tar...", name, mt.FS, mt.TarDir)
			n, err := a.pullTar(mt.TarDir, dst, patterns)
			if err != nil {
				return fmt.Errorf("tar of %s: %w", mt.TarDir, err)
			}
			pr.Source = "adb-tar"
			logf("  %-14s %d files", name, n)
		} else {
			logf("partition %-14s unmounted, pulling block %s...", name, blkPath)
			imgPath := filepath.Join(outDir, "partitions", name+".img")
			if err := os.MkdirAll(filepath.Dir(imgPath), 0o755); err != nil {
				return err
			}
			if err := a.pullBlock(blkPath, imgPath); err != nil {
				return fmt.Errorf("pulling %s: %w", name, err)
			}
			st, err := fsys.Extract(imgPath, dst, logf)
			if err != nil {
				return err
			}
			pr.FS = st.FS
			pr.Source = "adb-block"
			if fi, err := os.Stat(imgPath); err == nil {
				pr.SizeMB = float64(fi.Size()) / (1 << 20)
			}
		}
		m.Partitions = append(m.Partitions, pr)
	}
	if err := report.SaveManifest(outDir, m); err != nil {
		return err
	}
	logf("dump completed in %s (%d partitions)", outDir, len(m.Partitions))
	return nil
}

func (a *adb) listBlockDir(dir string) map[string]bool {
	out, err := a.shellSu("ls -1 " + shellQuote(dir) + " 2>/dev/null")
	if err != nil {
		return nil
	}
	res := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		name := strings.TrimSpace(line)
		if name != "" {
			res[name] = true
		}
	}
	return res
}

func resolveBlockDevice(name, slotSuffix string, byMapper, byName map[string]bool) string {
	candidates := []string{name}
	if slotSuffix != "" {
		candidates = []string{name + slotSuffix, name}
	}
	for _, c := range candidates {
		if byMapper[c] {
			return "/dev/block/mapper/" + c
		}
	}
	for _, c := range candidates {
		if byName[c] {
			return "/dev/block/by-name/" + c
		}
	}
	return ""
}

// unescapeMountPath decodes Linux /proc/mounts octal escapes (\040, \011, \012, \134).
func unescapeMountPath(s string) string {
	r := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	return r.Replace(s)
}

// parseProcMounts extracts candidate ROM partitions (AOSP + OEM) from /proc/mounts.
func parseProcMounts(text string) []adbMount {
	byName := map[string]adbMount{}
	var sarRoot *adbMount

	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		mp := unescapeMountPath(fields[1])
		fsType := fields[2]
		if pseudoFSTypes[fsType] {
			continue
		}
		if mp == "/" {
			// System-as-root: pull /system instead of / to avoid device-side recursion into /data, /proc, /sys.
			sarRoot = &adbMount{Name: "system", TarDir: "/system", FS: fsType}
			continue
		}
		if excludedMountRoots[mp] {
			continue
		}
		// Only top-level mounts ("/<name>"), skipping nested bind mounts or submounts.
		trimmed := strings.TrimPrefix(mp, "/")
		if trimmed == "" || strings.Contains(trimmed, "/") {
			continue
		}
		// Keep first real filesystem mount (prefer non-overlay over overlay if both appear).
		if prev, exists := byName[trimmed]; exists && prev.FS != "overlay" {
			continue
		}
		byName[trimmed] = adbMount{Name: trimmed, TarDir: mp, FS: fsType}
	}

	if sarRoot != nil {
		if _, hasSys := byName["system"]; !hasSys {
			byName["system"] = *sarRoot
		}
	}

	out := make([]adbMount, 0, len(byName))
	for _, name := range sortedKeys(byName) {
		out = append(out, byName[name])
	}
	return out
}

// pullTar streams a tar of the mounted partition directory into dstDir,
// dropping entries that match the exclude patterns.
func (a *adb) pullTar(tarDir, dstDir string, patterns []string) (int, error) {
	script := "tar -C " + shellQuote(tarDir) + " -cf - . 2>/dev/null"
	cmd := exec.Command(a.bin, a.args("exec-out", "su -c "+shellQuote(script))...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return 0, err
	}
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	count, extractErr := extractTarStream(stdout, dstDir, patterns)
	waitErr := cmd.Wait()
	if extractErr != nil {
		return count, extractErr
	}
	return count, waitErr
}

// extractTarStream reads a tar stream into dstDir safely, preventing path
// traversal and symlink-escape writes outside dstDir.
func extractTarStream(r io.Reader, dstDir string, patterns []string) (int, error) {
	tr := tar.NewReader(r)
	count := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return count, fmt.Errorf("corrupt tar stream: %w", err)
		}
		rel := strings.TrimPrefix(path.Clean("/"+hdr.Name), "/")
		if rel == "." || rel == "" || strings.HasPrefix(rel, "..") {
			continue
		}
		if filtered(rel, patterns) {
			continue
		}
		if err := ensureNoSymlinkParent(dstDir, rel); err != nil {
			return count, err
		}
		dst := filepath.Join(dstDir, filepath.FromSlash(rel))
		switch hdr.Typeflag {
		case tar.TypeDir:
			if fi, err := os.Lstat(dst); err == nil && fi.Mode()&os.ModeSymlink != 0 {
				return count, fmt.Errorf("refusing to traverse symlink %q as directory", rel)
			}
			if err := os.MkdirAll(dst, 0o755); err != nil {
				return count, err
			}
		case tar.TypeSymlink:
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				return count, err
			}
			os.Remove(dst)
			if err := os.Symlink(hdr.Linkname, dst); err != nil {
				return count, err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				return count, err
			}
			// Remove any existing symlink at dst so os.Create never follows a symlink outside dstDir.
			if fi, err := os.Lstat(dst); err == nil && fi.Mode()&os.ModeSymlink != 0 {
				os.Remove(dst)
			}
			w, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(hdr.Mode)&0o777)
			if err != nil {
				return count, err
			}
			if _, err := io.Copy(w, tr); err != nil {
				w.Close()
				return count, err
			}
			if err := w.Close(); err != nil {
				return count, err
			}
			count++
		}
	}
	return count, nil
}

// ensureNoSymlinkParent verifies that no existing parent directory component
// of rel inside dstDir is a symlink (blocking tar symlink-escape attacks).
func ensureNoSymlinkParent(dstDir, rel string) error {
	parts := strings.Split(rel, "/")
	cur := dstDir
	for _, seg := range parts[:len(parts)-1] {
		cur = filepath.Join(cur, seg)
		fi, err := os.Lstat(cur)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to write through symlink parent %q", cur)
		}
	}
	return nil
}

// filtered reports whether rel matches any glob pattern (a directory
// match excludes the whole subtree).
func filtered(rel string, patterns []string) bool {
	rel = "/" + rel
	for p := rel; ; {
		for _, pat := range patterns {
			if ok, _ := path.Match(pat, p); ok {
				return true
			}
		}
		parent := path.Dir(p)
		if parent == p || parent == "." {
			return false
		}
		p = parent
	}
}

// pullBlock streams a raw partition block device into a local image.
func (a *adb) pullBlock(blkPath, imgPath string) error {
	script := "cat " + shellQuote(blkPath)
	cmd := exec.Command(a.bin, a.args("exec-out", "su -c "+shellQuote(script))...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	w, err := os.Create(imgPath)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(w, stdout)
	w.Close()
	waitErr := cmd.Wait()
	if copyErr != nil {
		return copyErr
	}
	if waitErr != nil {
		return fmt.Errorf("block read failed: %w", waitErr)
	}
	st, _ := os.Stat(imgPath)
	if st != nil && st.Size() == 0 {
		os.Remove(imgPath)
		return fmt.Errorf("block %s read 0 bytes", blkPath)
	}
	return nil
}
