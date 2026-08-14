package bootstrap_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// TestDependencyDirection keeps the normalized internal layout architectural,
// not cosmetic. Lower layers must not reach outward toward infrastructure or
// process composition.
func TestDependencyDirection(t *testing.T) {
	t.Parallel()

	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("locate architecture test")
	}
	internalDir := filepath.Clean(filepath.Join(filepath.Dir(file), ".."))

	rules := map[string][]string{
		"domain":      {"application", "adapters", "platform", "bootstrap"},
		"application": {"adapters", "platform", "bootstrap"},
		"adapters":    {"bootstrap"},
		"platform":    {"application", "adapters", "bootstrap"},
	}

	for layer, forbidden := range rules {
		layer, forbidden := layer, forbidden
		t.Run(layer, func(t *testing.T) {
			t.Parallel()
			root := filepath.Join(internalDir, layer)
			err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if entry.IsDir() || filepath.Ext(path) != ".go" {
					return nil
				}
				imports, err := importsOf(path)
				if err != nil {
					return err
				}
				for _, imported := range imports {
					for _, outer := range forbidden {
						prefix := "postlane/internal/" + outer
						if imported == prefix || strings.HasPrefix(imported, prefix+"/") {
							t.Errorf("%s imports outward layer %q via %q", relative(internalDir, path), outer, imported)
						}
					}
				}
				return nil
			})
			if err != nil {
				t.Fatalf("walk %s: %v", layer, err)
			}
		})
	}
}

func importsOf(path string) ([]string, error) {
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
	if err != nil {
		return nil, err
	}
	imports := make([]string, 0, len(file.Imports))
	for _, spec := range file.Imports {
		value, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			return nil, err
		}
		imports = append(imports, value)
	}
	return imports, nil
}

func relative(root, path string) string {
	value, err := filepath.Rel(root, path)
	if err != nil {
		return path
	}
	return value
}
