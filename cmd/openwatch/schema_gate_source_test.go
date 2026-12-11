// @spec system-schema-version-gate
//
// Source-order guard for the schema version gate (CP bugs/OW-OW-219).

package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// @ac AC-06
// In cmdServe and cmdWorker the schema gate is the first statement after
// db.NewPool that uses the pool, apart from `defer pool.Close()`. A boot step
// added later, such as credential protection, cannot then run against a
// schema the binary was not built for.
func TestSchemaGate_RunsFirstAfterThePoolOpens(t *testing.T) {
	t.Run("system-schema-version-gate/AC-06", testGateRunsFirst)
}

func testGateRunsFirst(t *testing.T) {
	for file, fn := range map[string]string{"main.go": "cmdServe", "worker.go": "cmdWorker"} {
		t.Run(fn, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, file, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			var body []ast.Stmt
			for _, d := range f.Decls {
				if fd, ok := d.(*ast.FuncDecl); ok && fd.Name.Name == fn && fd.Body != nil {
					body = fd.Body.List
				}
			}
			if body == nil {
				t.Fatalf("%s not found in %s", fn, file)
			}
			opened := -1
			for i, st := range body {
				if as, ok := st.(*ast.AssignStmt); ok && len(as.Rhs) == 1 && isCall(as.Rhs[0], "db", "NewPool") {
					opened = i
					break
				}
			}
			if opened < 0 {
				t.Fatalf("%s: no `pool, err := db.NewPool(...)` statement", fn)
			}
			for _, st := range body[opened+1:] {
				if isGate(st) {
					return
				}
				if isDeferPoolClose(st) || !usesIdent(st, "pool") {
					continue
				}
				t.Fatalf("%s: %s uses the pool before refuseMismatchedSchema runs", fn, fset.Position(st.Pos()))
			}
			t.Fatalf("%s: refuseMismatchedSchema is never called after db.NewPool", fn)
		})
	}
}

func isCall(e ast.Expr, pkg, name string) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != name {
		return false
	}
	x, ok := sel.X.(*ast.Ident)
	return ok && x.Name == pkg
}

// isGate matches `if code := refuseMismatchedSchema(...); code != 0 { return code }`.
func isGate(st ast.Stmt) bool {
	ifs, ok := st.(*ast.IfStmt)
	if !ok || ifs.Init == nil {
		return false
	}
	as, ok := ifs.Init.(*ast.AssignStmt)
	if !ok || len(as.Rhs) != 1 {
		return false
	}
	call, ok := as.Rhs[0].(*ast.CallExpr)
	if !ok {
		return false
	}
	id, ok := call.Fun.(*ast.Ident)
	if !ok || id.Name != "refuseMismatchedSchema" || len(ifs.Body.List) != 1 {
		return false
	}
	_, returns := ifs.Body.List[0].(*ast.ReturnStmt)
	return returns
}

func isDeferPoolClose(st ast.Stmt) bool {
	d, ok := st.(*ast.DeferStmt)
	return ok && isCall(d.Call, "pool", "Close")
}

func usesIdent(n ast.Node, name string) bool {
	found := false
	ast.Inspect(n, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && id.Name == name {
			found = true
		}
		return !found
	})
	return found
}
