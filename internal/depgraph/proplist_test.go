package depgraph

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestParseProprietaryList(t *testing.T) {
	content := `# comentário
# --- Seção libs ---
vendor/lib64/libfoo.so
vendor/lib64/libbar.so;DISABLE_CHECKELF
vendor/bin/hw/baz-service|9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
-vendor/lib/libdep.so
vendor/lib/libtrail.so # comentário no fim

   `
	path := filepath.Join(t.TempDir(), "proprietary-files.txt")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := ParseProprietaryList(path)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"vendor/lib64/libfoo.so",
		"vendor/lib64/libbar.so",
		"vendor/bin/hw/baz-service",
		"vendor/lib/libdep.so",
		"vendor/lib/libtrail.so",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestDiffProprietaryList(t *testing.T) {
	list := []string{"vendor/lib/a.so", "vendor/lib/b.so"}
	dump := []string{"vendor/lib/a.so", "vendor/lib/c.so"}
	missing, extra := DiffProprietaryList(list, dump)
	if !reflect.DeepEqual(missing, []string{"vendor/lib/b.so"}) {
		t.Fatalf("missing = %v", missing)
	}
	if !reflect.DeepEqual(extra, []string{"vendor/lib/c.so"}) {
		t.Fatalf("extra = %v", extra)
	}
}
