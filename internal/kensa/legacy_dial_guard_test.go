package kensa

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// legacyDialConstructors build TransportFactory, whose Connect calls the
// unprotected owssh.Dial. They stay unwired; only this package may name them.
var legacyDialConstructors = map[string]bool{"NewProductionScanFunc": true, "NewProductionRemediateFunc": true}

const kensaImportPath = "github.com/Hanalyx/openwatch/internal/kensa"

// legacyDialReferences returns every reference to a legacy dial constructor in
// the non-test Go files under root, outside internal/kensa. Build tags are
// ignored, so a tagged file counts too.
func legacyDialReferences(t *testing.T, root string) []string {
	t.Helper()
	var found []string
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			switch {
			case rel == "internal/kensa", rel == ".git", rel == "frontend", strings.HasPrefix(d.Name(), ".") && rel != ".", d.Name() == "node_modules", d.Name() == "testdata":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		names := map[string]bool{}
		dot := false
		for _, spec := range file.Imports {
			ip, err := strconv.Unquote(spec.Path.Value)
			if err != nil || ip != kensaImportPath {
				continue
			}
			switch {
			case spec.Name == nil:
				names["kensa"] = true
			case spec.Name.Name == ".":
				dot = true
			case spec.Name.Name != "_":
				names[spec.Name.Name] = true
			}
		}
		if len(names) == 0 && !dot {
			return nil
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.SelectorExpr:
				if id, ok := x.X.(*ast.Ident); ok && names[id.Name] && legacyDialConstructors[x.Sel.Name] {
					found = append(found, fset.Position(x.Pos()).String())
				}
			case *ast.Ident:
				if dot && legacyDialConstructors[x.Name] {
					found = append(found, fset.Position(x.Pos()).String())
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

// @spec system-kensa-executor
// @ac AC-39
// TransportFactory.Connect dials with the unprotected owssh.Dial. The two
// constructors that build it must not be referenced from any other package.
func TestLegacyDialConstructorsStayUnwired(t *testing.T) {
	t.Run("system-kensa-executor/AC-39", func(t *testing.T) {
		// The scan recognizes an aliased import, a dot import and a reference
		// that is not a call, and exempts test files.
		fixture := t.TempDir()
		for name, src := range map[string]string{
			"cmd/a/main.go":      "package main\n\nimport k \"" + kensaImportPath + "\"\n\nvar _ = k.NewProductionScanFunc\n",
			"cmd/b/main.go":      "package main\n\nimport . \"" + kensaImportPath + "\"\n\nvar _ = NewProductionRemediateFunc\n",
			"cmd/c/main_test.go": "package main\n\nimport \"" + kensaImportPath + "\"\n\nvar _ = kensa.NewProductionScanFunc\n",
		} {
			path := filepath.Join(fixture, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if got := legacyDialReferences(t, fixture); len(got) != 2 {
			t.Fatalf("guard found %d references in the fixture tree, want 2: %v", len(got), got)
		}

		root := filepath.Join(pkgDir(t), "..", "..")
		if refs := legacyDialReferences(t, root); len(refs) != 0 {
			t.Fatalf("legacy unprotected-dial constructors referenced outside internal/kensa: %s", strings.Join(refs, ", "))
		}
	})
}
