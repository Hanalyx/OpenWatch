package makelock

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// The fixture recipe has the same shape as the Makefile's `spa` target
// (Makefile:414-417): remove the staging directory, recreate it, copy a build
// into it. Run unserialised from two processes, one run's rm -rf removes the
// directory the other is copying into. The real `make build` takes minutes,
// so this fixture stands in for it.
const fixtureMakefile = "stage:\n\t@rm -rf out && mkdir -p out && cp -r src/. out/\n"

const (
	fixtureFiles  = 400
	childProcs    = 4
	childRuns     = 6
	childEnvDir   = "MAKELOCK_TEST_CHILD_DIR"
	childEnvMarks = "MAKELOCK_TEST_CHILD_MARKS"
)

func newFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "Makefile"), []byte(fixtureMakefile), 0o644); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(dir, "src", "assets")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < fixtureFiles; i++ {
		body := strings.Repeat(fmt.Sprintf("asset %d\n", i), 64)
		if err := os.WriteFile(filepath.Join(src, fmt.Sprintf("a%03d.js", i)), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// stageOnce is what a test helper does: take the lock, run make, and check
// the staged tree while still holding the lock.
func stageOnce(dir string) error {
	unlock, err := Lock(dir)
	if err != nil {
		return fmt.Errorf("lock: %w", err)
	}
	defer unlock()
	cmd := exec.Command("make", "stage")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("make stage: %w\n%s", err, out)
	}
	got, err := os.ReadDir(filepath.Join(dir, "out", "assets"))
	if err != nil {
		return fmt.Errorf("read staged tree: %w", err)
	}
	if len(got) != fixtureFiles {
		return fmt.Errorf("staged %d files, want %d", len(got), fixtureFiles)
	}
	return nil
}

// TestMain runs the child-process body when this binary is started as a
// child by TestMakeLock_ConcurrentMakeInOneCheckoutAllSucceed, and the tests
// otherwise. The body is not a test, so a normal run reports no skipped test
// (ci-strict counts a skip as not run).
func TestMain(m *testing.M) {
	if dir := os.Getenv(childEnvDir); dir != "" {
		os.Exit(childMain(dir))
	}
	os.Exit(m.Run())
}

// childMain stages the fixture the requested number of times through the
// helper path and returns the process exit code.
func childMain(dir string) int {
	runs, err := strconv.Atoi(os.Getenv(childEnvMarks))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	for i := 0; i < runs; i++ {
		if err := stageOnce(dir); err != nil {
			fmt.Fprintf(os.Stderr, "run %d: %v\n", i, err)
			return 1
		}
	}
	return 0
}

// Separate processes, as `go test -p N` runs separate test packages, each run
// `make` in the same checkout through the helper path. Every run must succeed
// and leave a complete staged tree. CP bugs/OW-OW-218.
func TestMakeLock_ConcurrentMakeInOneCheckoutAllSucceed(t *testing.T) {
	if _, err := exec.LookPath("make"); err != nil {
		t.Skip("make not installed")
	}
	dir := newFixture(t)
	var wg sync.WaitGroup
	errs := make([]string, childProcs)
	for p := 0; p < childProcs; p++ {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			cmd := exec.Command(os.Args[0])
			cmd.Env = append(os.Environ(), childEnvDir+"="+dir, childEnvMarks+"="+strconv.Itoa(childRuns))
			if out, err := cmd.CombinedOutput(); err != nil {
				errs[p] = fmt.Sprintf("child %d: %v\n%s", p, err, out)
			}
		}(p)
	}
	wg.Wait()
	var failed []string
	for _, e := range errs {
		if e != "" {
			failed = append(failed, e)
		}
	}
	if len(failed) > 0 {
		t.Fatalf("%d of %d processes failed running make in one checkout at once:\n%s",
			len(failed), childProcs, strings.Join(failed, "\n"))
	}
}

// Every function under packaging/tests that runs `make` must take the lock in
// the same function, so a helper added later cannot bypass it. A call counts
// as running make when exec.Command or exec.CommandContext gets the literal
// "make" as its program.
func TestMakeLock_EveryMakeHelperTakesTheLock(t *testing.T) {
	root := filepath.Join("..", "..")
	fset := token.NewFileSet()
	var helpers, missing []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") {
			return err
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			runsMake, locks := false, false
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				switch name := calleeName(call); name {
				case "exec.Command", "exec.CommandContext":
					arg := 0
					if name == "exec.CommandContext" {
						arg = 1
					}
					if len(call.Args) > arg {
						if lit, ok := call.Args[arg].(*ast.BasicLit); ok && lit.Value == `"make"` {
							runsMake = true
						}
					}
				case "makelock.Lock", "Lock":
					locks = true
				}
				return true
			})
			if runsMake {
				where := fmt.Sprintf("%s:%s", fset.Position(fn.Pos()).Filename, fn.Name.Name)
				helpers = append(helpers, where)
				if !locks {
					missing = append(missing, where)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(helpers) < 3 {
		t.Fatalf("found %d functions that run make (%v); expected at least runMake, makeTarget and distBinary, so the scan is not seeing them", len(helpers), helpers)
	}
	if len(missing) > 0 {
		t.Fatalf("these functions run make without makelock.Lock: %v", missing)
	}
}

func calleeName(call *ast.CallExpr) string {
	switch fn := call.Fun.(type) {
	case *ast.SelectorExpr:
		if x, ok := fn.X.(*ast.Ident); ok {
			return x.Name + "." + fn.Sel.Name
		}
	case *ast.Ident:
		return fn.Name
	}
	return ""
}
