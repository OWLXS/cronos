package main

import "testing"

func TestParseFlagsAndAliases(t *testing.T) {
	flags, err := parseFlags([]string{
		"--adb",
		"--out", "out/dev",
		"--partitions=vendor,odm",
		"--ksu-filter", "out/filter.txt",
	}, map[string]bool{"adb": true})
	if err != nil {
		t.Fatal(err)
	}
	if flags["adb"] != "true" || flags["out"] != "out/dev" || flags["partitions"] != "vendor,odm" {
		t.Fatalf("unexpected flags: %v", flags)
	}
	if got := resolveExcludeFile(flags); got != "out/filter.txt" {
		t.Fatalf("resolveExcludeFile fallback = %q", got)
	}

	flags["exclude-file"] = "out/custom.txt"
	if got := resolveExcludeFile(flags); got != "out/custom.txt" {
		t.Fatalf("resolveExcludeFile override = %q", got)
	}
}

func TestParseFlagsErrors(t *testing.T) {
	if _, err := parseFlags([]string{"positional"}, nil); err == nil {
		t.Fatal("expected error for positional argument")
	}
	if _, err := parseFlags([]string{"--out"}, nil); err == nil {
		t.Fatal("expected error for missing flag value")
	}
}
