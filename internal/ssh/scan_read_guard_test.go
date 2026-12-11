package ssh

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// The scan read admission runs Kensa's bytes without the reviewed catalog. These
// rules keep it reachable from the scan branch only, so preview and mutation can
// never borrow it. Each finding is prefixed with its rule letter.
const (
	scanReadCaller   = "internal/kensa/read_command.go"
	scanReadFunc     = "(*readTransport).runScan"
	scanReadDispatch = "(*readTransport).Run"
	scanReadGuard    = "s.request.Kind == ScanRead"
	scanReadSetter   = "internal/ssh/inventory_connector.go"
	scanReadSetFunc  = "(*ProtectedConnector).ConnectInventory"
)

// scanReadExported are the identifiers scan_read.go exports. Outside
// internal/ssh only the scan caller may name them.
var scanReadExported = map[string]bool{"RunScanRead": true, "ScanReadMode": true, "ScanReadRoot": true, "ScanReadCachedSudo": true}

// scanReadPrivate are internal/ssh helpers and the files allowed to name them.
var scanReadPrivate = map[string][]string{
	"scanReadData":   {"internal/ssh/scan_read.go"},
	"cachedExchange": {"internal/ssh/scan_read.go", "internal/ssh/invocation_session.go"},
}

func guardFuncName(d *ast.FuncDecl) string {
	if d.Recv == nil || len(d.Recv.List) == 0 {
		return d.Name.Name
	}
	var b bytes.Buffer
	_ = printer.Fprint(&b, token.NewFileSet(), d.Recv.List[0].Type)
	return "(" + b.String() + ")." + d.Name.Name
}

// scanReadFindings returns rule violations in the non-test Go files under root.
// With requirePresence it also reports a missing guarded call site.
func scanReadFindings(t *testing.T, root string, requirePresence bool) []string {
	t.Helper()
	var found []string
	add := func(rule string, pos token.Position, format string, args ...any) {
		found = append(found, fmt.Sprintf("%s: %s:%d: %s", rule, pos.Filename, pos.Line, fmt.Sprintf(format, args...)))
	}
	callerCalls, guardedDispatch, setterWrites := 0, 0, 0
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
			if rel != "." && (strings.HasPrefix(d.Name(), ".") || d.Name() == "node_modules" || d.Name() == "testdata" || rel == "frontend") {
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
		inSSH := strings.HasPrefix(rel, "internal/ssh/")
		var stack []ast.Node
		fn := ""
		ast.Inspect(file, func(n ast.Node) bool {
			if n == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			stack = append(stack, n)
			if d, ok := n.(*ast.FuncDecl); ok {
				fn = guardFuncName(d)
			}
			pos := fset.Position(n.Pos())
			pos.Filename = rel
			switch x := n.(type) {
			case *ast.BasicLit:
				if x.Kind == token.STRING && strings.Contains(x.Value, "RunScanRead") {
					add("b", pos, "string literal names RunScanRead")
				}
			case *ast.SelectorExpr:
				name := x.Sel.Name
				switch {
				case name == "RunScanRead":
					if rel == scanReadCaller && fn == scanReadFunc {
						callerCalls++
					} else {
						add("a", pos, "RunScanRead named in %s", fn)
					}
				case scanReadExported[name] && !inSSH && rel != scanReadCaller:
					add("f", pos, "%s named outside the scan caller", name)
				case name == "runScan":
					if rel == scanReadCaller && fn == scanReadDispatch && underScanGuard(stack) {
						guardedDispatch++
					} else {
						add("c", pos, "runScan reached outside the scan guard in %s", fn)
					}
				case name == "scanRead" && isWrite(stack):
					if rel == scanReadSetter && fn == scanReadSetFunc {
						setterWrites++
					} else {
						add("d", pos, "scanRead set in %s", fn)
					}
				}
			case *ast.KeyValueExpr:
				if k, ok := x.Key.(*ast.Ident); ok && k.Name == "scanRead" {
					add("d", pos, "scanRead set in a composite literal in %s", fn)
				}
			case *ast.Ident:
				if files, ok := scanReadPrivate[x.Name]; ok && !contains(files, rel) {
					add("e", pos, "%s named in %s", x.Name, rel)
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if requirePresence {
		if callerCalls != 1 {
			found = append(found, fmt.Sprintf("presence: %d RunScanRead calls in %s %s, want 1", callerCalls, scanReadCaller, scanReadFunc))
		}
		if guardedDispatch != 1 {
			found = append(found, fmt.Sprintf("presence: %d runScan calls under %q in %s, want 1", guardedDispatch, scanReadGuard, scanReadDispatch))
		}
		if setterWrites < 1 {
			found = append(found, fmt.Sprintf("presence: no scanRead write in %s %s", scanReadSetter, scanReadSetFunc))
		}
	}
	sort.Strings(found)
	return found
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// underScanGuard reports whether the innermost enclosing if statement whose
// body holds the node tests exactly the scan kind.
func underScanGuard(stack []ast.Node) bool {
	for i := len(stack) - 2; i >= 0; i-- {
		s, ok := stack[i].(*ast.IfStmt)
		if !ok {
			continue
		}
		if i+1 >= len(stack) || stack[i+1] != s.Body {
			return false
		}
		var b bytes.Buffer
		_ = printer.Fprint(&b, token.NewFileSet(), s.Cond)
		return b.String() == scanReadGuard
	}
	return false
}

// isWrite reports whether the selector on top of the stack is assigned to.
func isWrite(stack []ast.Node) bool {
	if len(stack) < 2 {
		return false
	}
	sel := stack[len(stack)-1]
	switch p := stack[len(stack)-2].(type) {
	case *ast.AssignStmt:
		for _, l := range p.Lhs {
			if l == sel {
				return true
			}
		}
	case *ast.IncDecStmt:
		return p.X == sel
	case *ast.UnaryExpr:
		return p.Op == token.AND
	}
	return false
}

// @spec system-kensa-executor
// @ac AC-42
func TestScanReadAdmissionStaysOnTheScanPath(t *testing.T) {
	t.Run("system-kensa-executor/AC-42", func(t *testing.T) {
		// Positive control: one file per rule, two for rule d's assignment
		// and composite-literal forms, plus a compliant caller and setter,
		// and a test file that is exempt.
		fixture := t.TempDir()
		for name, src := range map[string]string{
			scanReadCaller: `package kensa
func (t *readTransport) runScan() { _, _ = t.c.RunScanRead(nil, owssh.ScanReadRoot, nil, l, w) }
func (t *readTransport) Run() {
	if s.request.Kind == ScanRead {
		t.runScan()
	}
}
`,
			scanReadSetter:                         "package ssh\nfunc (c *ProtectedConnector) ConnectInventory() { client.scanRead = true }\n",
			"internal/protectedmutation/value.go":  "package protectedmutation\nvar f = client.RunScanRead\n",
			"internal/protectedmutation/mode.go":   "package protectedmutation\nvar m = owssh.ScanReadCachedSudo\n",
			"internal/server/reflect.go":           "package server\nvar n = v.MethodByName(\"RunScanRead\")\n",
			"internal/kensa/preview.go":            "package kensa\nfunc (t *readTransport) preview() { t.runScan() }\n",
			"internal/ssh/mutation_connector.go":   "package ssh\nfunc (c *ProtectedConnector) ConnectMutation() { client.scanRead = true }\n",
			"internal/ssh/other.go":                "package ssh\nfunc other() { cachedExchange() }\n",
			"internal/ssh/literal.go":              "package ssh\nvar c = ProtectedClient{scanRead: true}\n",
			"internal/protectedmutation/x_test.go": "package protectedmutation\nvar f = client.RunScanRead\n",
		} {
			path := filepath.Join(fixture, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		got := scanReadFindings(t, fixture, true)
		rules := map[string]int{}
		for _, f := range got {
			rules[f[:strings.Index(f, ":")]]++
		}
		want := map[string]int{"a": 1, "b": 1, "c": 1, "d": 2, "e": 1, "f": 1}
		if fmt.Sprint(rules) != fmt.Sprint(want) {
			t.Fatalf("guard fixture findings %v, want one per rule %v:\n%s", rules, want, strings.Join(got, "\n"))
		}

		if found := scanReadFindings(t, filepath.Join("..", ".."), true); len(found) != 0 {
			t.Fatalf("scan read admission escapes the scan path:\n%s", strings.Join(found, "\n"))
		}
	})
}
