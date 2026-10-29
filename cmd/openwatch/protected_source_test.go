package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

type protectedSourcePackage struct {
	ImportPath, Dir, Export string
	GoFiles, Imports        []string
	Error                   *struct{ Err string }
}

// @spec system-ssh-connectivity
// @ac AC-66
// @spec system-host-discovery
// @ac AC-34
// @spec system-os-intelligence
// @ac AC-23
func TestProtectedConsumerProductionBoundary(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-66", func(t *testing.T) {
		t.Run("system-host-discovery/AC-34", func(t *testing.T) {
			t.Run("system-os-intelligence/AC-23", func(t *testing.T) {
				root := filepath.Join("..", "..")
				cmd := exec.Command("go", "list", "-deps", "-export", "-json", "./cmd/openwatch")
				cmd.Dir = root
				raw, err := cmd.Output()
				if err != nil {
					t.Fatal("production package graph", err)
				}
				packages := map[string]protectedSourcePackage{}
				dec := json.NewDecoder(bytes.NewReader(raw))
				for {
					var p protectedSourcePackage
					err = dec.Decode(&p)
					if err == io.EOF {
						break
					}
					if err != nil {
						t.Fatal(err)
					}
					if p.Error != nil {
						t.Fatal(p.Error.Err)
					}
					packages[p.ImportPath] = p
				}
				const prefix = "github.com/Hanalyx/openwatch/"
				// Traverse production dependencies of the bounded consumers. Treat the sealed
				// protection and SSH implementations as reviewed authority boundaries. Kensa
				// remains reachable from serve/worker and is explicitly outside this claim.
				selected := map[string]bool{prefix + "cmd/openwatch": true}
				var visit func(string)
				visit = func(path string) {
					if !strings.HasPrefix(path, prefix) || selected[path] {
						return
					}
					if path == prefix+"internal/ssh" || path == prefix+"internal/credprotect" {
						return
					}
					selected[path] = true
					for _, dep := range packages[path].Imports {
						visit(dep)
					}
				}
				for _, path := range []string{"internal/intelligence/collector", "internal/intelligence/discovery", "internal/sshprivilege", "internal/protectedread", "internal/liveness"} {
					if _, ok := packages[prefix+path]; !ok {
						t.Fatal("consumer absent from production graph", path)
					}
					visit(prefix + path)
				}
				if _, ok := packages[prefix+"internal/kensa"]; !ok {
					t.Fatal("later Kensa boundary disappeared; review the entry graph")
				}
				t.Log("Kensa remains a reachable later integration boundary; this is not an aggregate no-bypass claim")
				fset := token.NewFileSet()
				imports := importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) {
					p, ok := packages[path]
					if !ok || p.Export == "" {
						return nil, fmt.Errorf("missing export %s", path)
					}
					return os.Open(p.Export)
				})
				paths := make([]string, 0, len(selected))
				for path := range selected {
					paths = append(paths, path)
				}
				sort.Strings(paths)
				for _, path := range paths {
					p := packages[path]
					if len(p.GoFiles) == 0 {
						t.Fatal("empty production package", path)
					}
					files := make([]*ast.File, 0, len(p.GoFiles))
					for _, name := range p.GoFiles {
						f, e := parser.ParseFile(fset, filepath.Join(p.Dir, name), nil, 0)
						if e != nil {
							t.Fatal(e)
						}
						files = append(files, f)
					}
					info := &types.Info{Uses: map[*ast.Ident]types.Object{}, Defs: map[*ast.Ident]types.Object{}}
					config := types.Config{Importer: imports}
					if _, err = config.Check(path, fset, files, info); err != nil {
						t.Fatal("type check", path, err)
					}
					for id, obj := range info.Uses {
						if obj.Pkg() == nil {
							continue
						}
						owner, name := obj.Pkg().Path(), obj.Name()
						forbidden := owner == "golang.org/x/crypto/ssh"
						if owner == prefix+"internal/ssh" {
							switch name {
							case "Dial", "DialContext", "Client", "SSHClient":
								forbidden = true
							}
						}
						if owner == prefix+"internal/credential" && (name == "Credential" || name == "Resolve" || name == "ResolveWith") {
							forbidden = true
						}
						if owner == "net" && (name == "Dial" || name == "DialTimeout" || name == "DialContext") && path != prefix+"internal/liveness" {
							forbidden = true
						}
						if owner == prefix+"internal/ssh" && name == "RunSudo" {
							fn, ok := obj.(*types.Func)
							if !ok || fn.Type().(*types.Signature).Recv() == nil {
								forbidden = true
							}
						}
						if name == "RunWithStdin" {
							forbidden = true
						}
						if strings.Contains(owner, "/readfixture") {
							forbidden = true
						}
						if forbidden {
							t.Errorf("unprotected capability %s.%s at %s", owner, name, fset.Position(id.Pos()))
						}
					}
					for id, obj := range info.Defs {
						if obj == nil {
							continue
						}
						switch obj.Name() {
						case "WithSSHTransport", "WithCredentialService", "NewSSHTransport", "SessionExecutor", "SSHTransport", "SSHTransportProd", "SSHClientSession":
							if path != prefix+"cmd/openwatch" {
								t.Errorf("retired adapter remains exported: %s at %s", obj.Name(), fset.Position(id.Pos()))
							}
						}
					}
				}
			})
		})
	})
}
