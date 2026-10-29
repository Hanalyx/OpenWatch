package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

// @spec system-credential-protection
// @ac AC-107
func TestProtectionBootComposition(t *testing.T) {
	t.Run("system-credential-protection/AC-107", func(t *testing.T) {
		for filename, entry := range map[string]string{"main.go": "cmdServe", "worker.go": "cmdWorker"} {
			t.Run(entry, func(t *testing.T) {
				file, err := parser.ParseFile(token.NewFileSet(), filename, nil, 0)
				if err != nil {
					t.Fatal(err)
				}
				starts, closes := 0, 0
				for _, declaration := range file.Decls {
					fn, ok := declaration.(*ast.FuncDecl)
					if !ok || fn.Name.Name != entry {
						continue
					}
					ast.Inspect(fn.Body, func(node ast.Node) bool {
						call, ok := node.(*ast.CallExpr)
						if !ok {
							return true
						}
						if name, ok := call.Fun.(*ast.Ident); ok && name.Name == "startCredentialProtection" {
							starts++
						}
						return true
					})
					ast.Inspect(fn.Body, func(node ast.Node) bool {
						deferred, ok := node.(*ast.DeferStmt)
						if ok {
							if selector, ok := deferred.Call.Fun.(*ast.SelectorExpr); ok && selector.Sel.Name == "Close" {
								if name, ok := selector.X.(*ast.Ident); ok && name.Name == "protection" {
									closes++
								}
							}
						}
						return true
					})
				}
				if starts != 1 || closes != 1 {
					t.Fatalf("%s: protection startup=%d cleanup=%d; need one each", entry, starts, closes)
				}
			})
		}
	})
}

// @spec system-credential-protection
// @ac AC-108
func TestProtectionCleanupBeforeConsumerResources(t *testing.T) {
	t.Run("system-credential-protection/AC-108", func(t *testing.T) {
		source := mainGoSource(t)
		bus := strings.Index(source, "defer bus.Shutdown()")
		protection := strings.Index(source, "defer protection.Close()")
		if bus < 0 || protection < 0 || bus > protection {
			t.Fatal("defer order closes the event bus before consumers join")
		}
		run := strings.Index(source, "runErr := srv.Run(ctx)")
		if run < 0 {
			t.Fatal("server run missing")
		}
		if _, missing := orderedContains(source[run:], []string{"protection.Close()", "router.Stop()"}); missing != "" {
			t.Fatal("normal shutdown stops the alert router before consumers join")
		}
	})
}

// @spec system-credential-protection
// @ac AC-108
func TestProtectionSchedulerDrainComposition(t *testing.T) {
	t.Run("system-credential-protection/AC-108", func(t *testing.T) {
		file, err := parser.ParseFile(token.NewFileSet(), "main.go", nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, scheduler := range []string{"intelSched", "discoSched"} {
			joined := false
			ast.Inspect(file, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if !ok || len(call.Args) != 1 {
					return true
				}
				selector, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || selector.Sel.Name != "Go" {
					return true
				}
				owner, ok := selector.X.(*ast.Ident)
				if !ok || owner.Name != "protection" {
					return true
				}
				fn, ok := call.Args[0].(*ast.FuncLit)
				if !ok {
					return true
				}
				ast.Inspect(fn.Body, func(node ast.Node) bool {
					deferred, ok := node.(*ast.DeferStmt)
					if !ok {
						return true
					}
					stop, ok := deferred.Call.Fun.(*ast.SelectorExpr)
					if ok && stop.Sel.Name == "Stop" {
						name, ok := stop.X.(*ast.Ident)
						joined = joined || ok && name.Name == scheduler
					}
					return true
				})
				return true
			})
			if !joined {
				t.Errorf("%s work is not joined before its lifecycle consumer returns", scheduler)
			}
		}
	})
}
