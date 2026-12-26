package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCollectBuildPropsAndBootIntegrity(t *testing.T) {
	dir := t.TempDir()
	oemProp := filepath.Join(dir, "files", "my_product", "etc", "build.prop")
	if err := os.MkdirAll(filepath.Dir(oemProp), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oemProp, []byte("ro.product.brand=ExampleOEM\nro.build.version.release=15\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	partDir := filepath.Join(dir, "partitions")
	if err := os.MkdirAll(partDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"boot.img", "vendor_boot.img"} {
		if err := os.WriteFile(filepath.Join(partDir, name), []byte("img-"+name), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	if err := Generate(dir, nil); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "README.txt"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{
		"ro.product.brand",
		"ExampleOEM",
		"--- BOOT / INTEGRITY ---",
		"boot.img sha256",
		"vendor_boot.img sha256",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("README.txt missing %q:\n%s", want, text)
		}
	}
}
