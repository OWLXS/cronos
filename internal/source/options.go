// Package source implements dump sources: stock OTA zip (payload.bin),
// fastboot image directories (including sparsechunks), Samsung/generic tar
// firmware archives, and rooted live Android devices over ADB.
package source

import "strings"

// LogFunc receives one-line progress messages.
type LogFunc = func(format string, args ...any)

// DumpOptions configures optional filters and device settings shared across dump sources.
type DumpOptions struct {
	Partitions  map[string]bool // if non-empty, only dump these normalized partition names
	Serial      string          // adb device serial
	ExcludeFile string          // path to exclude patterns file (for --adb)
}

// WantPartition reports whether name should be included according to Partitions.
func (o DumpOptions) WantPartition(name string) bool {
	if len(o.Partitions) == 0 {
		return true
	}
	return o.Partitions[name]
}

// ParsePartitions parses a comma-separated list of partition names into a set.
// Returns nil if csv is empty.
func ParsePartitions(csv string) map[string]bool {
	csv = strings.TrimSpace(csv)
	if csv == "" {
		return nil
	}
	out := map[string]bool{}
	for _, part := range strings.Split(csv, ",") {
		p := strings.TrimSpace(part)
		if p != "" {
			out[p] = true
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
