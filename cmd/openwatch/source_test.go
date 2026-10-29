// @spec system-daemon-orchestration
//
// AC traceability (this file):
//   AC-01  TestMainImportsSliceBPackages
//   AC-02  TestCmdServe_BootSequenceOrder
//   AC-03  TestCmdServe_ShutdownOrder
//   AC-04  TestCmdServe_RouterStartBeforeLivenessRun
//   AC-05  TestSliceBPackages_DoNotImportAuditEmit
//   AC-06  TestCmdServe_RegistersStdoutWildcardChannel
//   AC-08  TestCmdServe_DiscoveryServiceWired
//   AC-09  TestCmdServe_IntelligenceSchedulerWired
//   AC-10  TestCmdServe_MaintenancePauseWarnLog
//   AC-11  TestCmdServe_AllServerBuildersWired
//   AC-12  TestCmdServe_RetentionSweeperWired
//
// These tests inspect the serve path, its shared protected constructor and
// package sources. They enforce structural wiring alongside runtime consumer tests.

package main

import (
	"bytes"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func mainGoSource(t *testing.T) string {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	src, err := os.ReadFile(filepath.Join(filepath.Dir(file), "main.go"))
	if err != nil {
		t.Fatalf("read main.go: %v", err)
	}
	return string(src)
}

// compositionSource follows actual function bodies without counting comments.
func compositionSource(t *testing.T, filename, name string) string {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, filepath.Join(filepath.Dir(file), filename), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, decl := range parsed.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != name {
			continue
		}
		var out bytes.Buffer
		if err := format.Node(&out, fset, fn.Body); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	t.Fatalf("%s missing function %s", filename, name)
	return ""
}

func protectedComposition(t *testing.T) (string, string) {
	t.Helper()
	serve := compositionSource(t, "main.go", "cmdServe")
	for _, want := range []string{
		"inventory, inventoryErr := buildProtectedInventory(pool, protection.process, cfgStore, bus, pinger)",
		"liveSvc, discoSvc, collSvc := inventory.liveness, inventory.discovery, inventory.collector",
	} {
		if !strings.Contains(serve, want) {
			t.Errorf("serve missing protected composition: %s", want)
		}
	}
	inventory := compositionSource(t, "protected_inventory.go", "buildProtectedInventory")
	for _, want := range []string{
		"observations := process.Observations()",
		"protectedread.New(protectedread.Dependencies{Process: process, Observations: observations,",
	} {
		if !strings.Contains(inventory, want) {
			t.Errorf("inventory missing shared protection input: %s", want)
		}
	}
	return serve, inventory
}

// orderedContains reports whether all needles appear in src in the
// listed order (non-overlapping). Used by AC-02/03/04 to assert textual
// boot-sequence ordering.
func orderedContains(src string, needles []string) (int, string) {
	pos := 0
	for _, n := range needles {
		idx := strings.Index(src[pos:], n)
		if idx < 0 {
			return -1, n
		}
		pos += idx + len(n)
	}
	return pos, ""
}

// @ac AC-01
// AC-01: cmd/openwatch imports the Slice B packages it wires.
func TestMainImportsSliceBPackages(t *testing.T) {
	t.Run("system-daemon-orchestration/AC-01", func(t *testing.T) {
		src := mainGoSource(t)
		for _, want := range []string{
			`"github.com/Hanalyx/openwatch/internal/alertrouter"`,
			`"github.com/Hanalyx/openwatch/internal/alertrouter/channels/stdout"`,
			`"github.com/Hanalyx/openwatch/internal/eventbus"`,
			`"github.com/Hanalyx/openwatch/internal/liveness"`,
		} {
			if !strings.Contains(src, want) {
				t.Errorf("main.go imports do not include %s", want)
			}
		}
	})
}

// @ac AC-02
// AC-02: cmdServe's textual boot sequence matches C-01.
func TestCmdServe_BootSequenceOrder(t *testing.T) {
	t.Run("system-daemon-orchestration/AC-02", func(t *testing.T) {
		src, inventory := protectedComposition(t)
		seq := []string{
			"eventbus.NewBus",
			"alertrouter.NewRouter",
			"router.Register",
			"router.Start",
			"buildProtectedInventory",
			"protection.Go(liveSvc.Run)",
			"server.New",
			"srv.Run",
		}
		if _, missing := orderedContains(src, seq); missing != "" {
			t.Errorf("boot sequence broken — could not find %q after the preceding step", missing)
		}
		if !strings.Contains(inventory, "liveness.NewService(pool, audit.Emit, bus).WithPinger(pinger).WithProtectedPrivilegeProbe(observations, sshprivilege.ProtectedProbe(reads))") {
			t.Error("inventory does not construct liveness with its protected probe")
		}
	})
}

// @ac AC-03
// AC-03: router.Stop appears AFTER srv.Run; bus.Shutdown is deferred
// BEFORE alertrouter is constructed (so its defer runs after router.Stop).
func TestCmdServe_ShutdownOrder(t *testing.T) {
	t.Run("system-daemon-orchestration/AC-03", func(t *testing.T) {
		src := mainGoSource(t)
		idxSrvRun := strings.Index(src, "srv.Run(ctx)")
		idxRouterStop := strings.Index(src, "router.Stop()")
		if idxSrvRun < 0 || idxRouterStop < 0 {
			t.Fatalf("srv.Run / router.Stop missing — boot sequence broken")
		}
		if idxRouterStop < idxSrvRun {
			t.Errorf("router.Stop() appears BEFORE srv.Run(ctx) — shutdown order broken")
		}
		// defer bus.Shutdown() must appear before NewRouter so its
		// deferred call fires after router.Stop().
		idxDefer := strings.Index(src, "defer bus.Shutdown()")
		idxNewRouter := strings.Index(src, "alertrouter.NewRouter")
		if idxDefer < 0 || idxNewRouter < 0 {
			t.Fatalf("defer bus.Shutdown() / alertrouter.NewRouter missing")
		}
		if idxDefer > idxNewRouter {
			t.Errorf("defer bus.Shutdown() appears AFTER alertrouter.NewRouter — deferred shutdown would fire BEFORE router.Stop, violating reverse order")
		}
	})
}

// @ac AC-04
// AC-04: alertrouter.Start (router.Start(ctx)) precedes the goroutine
// that spawns liveSvc.Run.
func TestCmdServe_RouterStartBeforeLivenessRun(t *testing.T) {
	t.Run("system-daemon-orchestration/AC-04", func(t *testing.T) {
		src := mainGoSource(t)
		idxRouterStart := strings.Index(src, "router.Start(ctx)")
		idxGoLive := strings.Index(src, "protection.Go(liveSvc.Run)")
		if idxRouterStart < 0 || idxGoLive < 0 {
			t.Fatalf("router.Start / joined liveSvc.Run missing")
		}
		if idxRouterStart > idxGoLive {
			t.Errorf("router.Start(ctx) appears after liveSvc.Run starts; a publish could precede subscription (C-09)")
		}
	})
}

// @ac AC-05
// AC-05: no Slice B package calls audit.Emit directly. Each takes its
// EmitFunc via NewX constructor injection.
func TestSliceBPackages_DoNotImportAuditEmit(t *testing.T) {
	t.Run("system-daemon-orchestration/AC-05", func(t *testing.T) {
		_, file, _, _ := runtime.Caller(0)
		appDir := filepath.Join(filepath.Dir(file), "..", "..")
		sliceBDirs := []string{
			"internal/scheduler",
			"internal/kensa",
			"internal/transactionlog",
			"internal/liveness",
			"internal/alertrouter",
			"internal/eventbus",
			"internal/fleetrollup",
			"internal/drift",
		}

		// Pattern: audit.Emit(ctx, ...) — direct package-global call.
		// Annotation-only allowance: any line containing //nolint:audit
		// is exempt. (No package uses that today.)
		directCall := regexp.MustCompile(`\baudit\.Emit\(`)

		fset := token.NewFileSet()
		for _, d := range sliceBDirs {
			full := filepath.Join(appDir, d)
			entries, err := os.ReadDir(full)
			if err != nil {
				t.Logf("skip %s (not present): %v", d, err)
				continue
			}
			for _, e := range entries {
				if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
					continue
				}
				if strings.HasSuffix(e.Name(), "_test.go") {
					continue
				}
				path := filepath.Join(full, e.Name())
				// Parse to ensure file is valid Go (lints + helps avoid
				// false positives in string literals — though regex above
				// is intentionally narrow).
				if _, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly); err != nil {
					t.Errorf("parse %s: %v", path, err)
					continue
				}
				b, err := os.ReadFile(path)
				if err != nil {
					t.Errorf("read %s: %v", path, err)
					continue
				}
				if directCall.MatchString(string(b)) {
					t.Errorf("%s contains a direct audit.Emit(...) call — Slice B packages MUST receive audit.Emit via NewX constructor injection (system-daemon-orchestration AC-05)", path)
				}
			}
		}
	})
}

// @ac AC-06
// AC-06: cmdServe registers the stdout channel with no Tags (wildcard).
func TestCmdServe_RegistersStdoutWildcardChannel(t *testing.T) {
	t.Run("system-daemon-orchestration/AC-06", func(t *testing.T) {
		src := mainGoSource(t)
		// Look for the canonical registration block.
		if !strings.Contains(src, "stdoutchan.New(") {
			t.Error("main.go does not call stdoutchan.New — stdout alert channel not constructed")
		}
		// Channel registered via router.Register with a
		// ChannelRegistration whose Tags field is omitted (nil) or
		// explicit empty map. Regex catches both forms; rejects an
		// explicit non-nil filter that would prevent wildcard match.
		registerRe := regexp.MustCompile(`router\.Register\(alertrouter\.ChannelRegistration\{[^}]*Channel:\s*stdoutchan\.New\([^)]*\)[^}]*\}\)`)
		m := registerRe.FindString(src)
		if m == "" {
			t.Fatal("main.go does not register the stdoutchan via router.Register with a ChannelRegistration{Channel: stdoutchan.New(...)}")
		}
		// Inside the matched block, if a Tags: field is present its
		// value must be nil or an empty map.
		if strings.Contains(m, "Tags:") {
			// Accept Tags: nil or Tags: map[string]string{}.
			tagsOK := strings.Contains(m, "Tags: nil") ||
				strings.Contains(m, "Tags: map[string]string{}") ||
				strings.Contains(m, "Tags:map[string]string{}")
			if !tagsOK {
				t.Errorf("stdout channel registered with a non-wildcard Tags filter; got %q", m)
			}
		}
	})
}

// @ac AC-08
// AC-08: protected discovery construction reaches the HTTP server.
func TestCmdServe_DiscoveryServiceWired(t *testing.T) {
	t.Run("system-daemon-orchestration/AC-08", func(t *testing.T) {
		src, inventory := protectedComposition(t)
		if !strings.Contains(inventory, "discovery.NewService(pool, audit.Emit, publisher).WithProtectedReads(observations, reads)") {
			t.Error("inventory does not construct protected discovery")
		}
		if !strings.Contains(src, "WithDiscovery(discoSvc)") {
			t.Error("protected discovery does not reach the HTTP server")
		}
	})
}

// @ac AC-09
// AC-09: the scheduler uses protected collection and the shared lifecycle.
func TestCmdServe_IntelligenceSchedulerWired(t *testing.T) {
	t.Run("system-daemon-orchestration/AC-09", func(t *testing.T) {
		src, inventory := protectedComposition(t)
		if !strings.Contains(inventory, "collector.NewService(pool, audit.Emit, publisher).WithProtectedReads(observations, reads)") {
			t.Error("inventory does not construct protected collection")
		}
		patterns := []string{
			"scheduler.NewService(pool, intelRunner{collector: collSvc})",
			"WithConfigLoader(cfgStore.LoadIntelligence)",
		}
		for _, p := range patterns {
			if !strings.Contains(src, p) {
				t.Errorf("main.go missing required pattern for AC-09: %q", p)
			}
		}
		runRe := regexp.MustCompile(`protection\.Go\(func\(ctx context\.Context\)\s*\{\s*defer\s+intelSched\.Stop\(\)\s*_\s*=\s*intelSched\.Run\(ctx\)\s*\}\)`)
		if !runRe.MatchString(src) {
			t.Error("main.go does not start intelSched.Run in a goroutine")
		}
	})
}

// @ac AC-10
// AC-10: the boot path logs a WARN when MaintenanceGlobal=true at
// startup. Without this, a paused scheduler is silent and operators
// chase the symptom for an hour.
func TestCmdServe_MaintenancePauseWarnLog(t *testing.T) {
	t.Run("system-daemon-orchestration/AC-10", func(t *testing.T) {
		src := mainGoSource(t)
		if !strings.Contains(src, "cfgStore.LoadIntelligence(bootCtx)") {
			t.Error("main.go does not call cfgStore.LoadIntelligence at boot for the maintenance check")
		}
		if !strings.Contains(src, "cfg.MaintenanceGlobal") {
			t.Error("main.go does not check cfg.MaintenanceGlobal at boot")
		}
		warnRe := regexp.MustCompile(`slog\.WarnContext\(bootCtx,\s*"intelligence scheduler paused at startup"`)
		if !warnRe.MatchString(src) {
			t.Error(`main.go missing slog.WarnContext(bootCtx, "intelligence scheduler paused at startup", ...)`)
		}
	})
}

// @ac AC-11
// AC-11: every server.Server WithX builder must be invoked in the
// serve chain. Generic guard - enumerates builders from server.go
// source so a newly added builder is covered automatically. This is
// the regression backstop for the class of gap that left every
// /api/v1/alerts endpoint 503 (alerts service defined a builder but
// main.go never called it).
func TestCmdServe_AllServerBuildersWired(t *testing.T) {
	t.Run("system-daemon-orchestration/AC-11", func(t *testing.T) {
		_, file, _, _ := runtime.Caller(0)
		serverDir := filepath.Join(filepath.Dir(file), "..", "..", "internal", "server")
		entries, err := os.ReadDir(serverDir)
		if err != nil {
			t.Fatalf("read server dir: %v", err)
		}

		builderRe := regexp.MustCompile(`func \(s \*Server\) (With[A-Za-z]+)\(`)
		builders := map[string]bool{}
		for _, e := range entries {
			name := e.Name()
			if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			b, err := os.ReadFile(filepath.Join(serverDir, name))
			if err != nil {
				t.Fatalf("read %s: %v", name, err)
			}
			for _, m := range builderRe.FindAllStringSubmatch(string(b), -1) {
				builders[m[1]] = true
			}
		}
		if len(builders) == 0 {
			t.Fatal("found no Server WithX builders — enumeration regex is broken")
		}

		main := mainGoSource(t)
		for b := range builders {
			// The chain formats each call on its own line ("\n\t\tWithX(")
			// so match the bare token followed by '('.
			if !regexp.MustCompile(`\b` + b + `\(`).MatchString(main) {
				t.Errorf("server builder %s is defined but never called in main.go — its handler field stays nil and the guarded endpoints 503 in production (the alerts-service gap)", b)
			}
		}
	})
}

// cmdServeBody parses main.go and returns the body of cmdServe. The
// retention guard has to be scoped to that function: constructing the
// sweeper anywhere else in the file, or in a helper nothing calls, is the
// same dead code this spec exists to prevent.
func cmdServeBody(t *testing.T) (*ast.BlockStmt, *token.FileSet) {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filepath.Join(filepath.Dir(file), "main.go"), nil, 0)
	if err != nil {
		t.Fatalf("parse main.go: %v", err)
	}
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if ok && fn.Recv == nil && fn.Name.Name == "cmdServe" {
			return fn.Body, fset
		}
	}
	t.Fatal("main.go has no top-level cmdServe function")
	return nil, nil
}

// pkgCall reports whether n is a call to pkg.name(...).
func pkgCall(n ast.Node, pkg, name string) bool {
	call, ok := n.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != name {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == pkg
}

// @ac AC-12
// AC-12: cmdServe constructs the retention sweeper AND starts it with a
// Run call taking ctx, on the pattern of exceptionSvc.Run(ctx, 0) and
// accountpolicy.New(...).Run(ctx, 0).
//
// This is an AST check, not a text match, because the failure it guards
// is precise. internal/sso PurgeExpiredStates and internal/identity
// PurgeStaleOTPs were each written, tested and left with no caller for
// months. A sweeper that is constructed and never started reproduces
// that exactly, so "constructed" alone must not pass. The check follows
// the value: either the constructor is chained straight into .Run, or it
// is bound to a name and that name is what gets run.
//
// system-retention-sweeper AC-10 asserts the other half, that the sweep
// walks the registry instead of a hard-coded table list.
func TestCmdServe_RetentionSweeperWired(t *testing.T) {
	t.Run("system-daemon-orchestration/AC-12", func(t *testing.T) {
		body, fset := cmdServeBody(t)

		// Pass 1: find retention.NewSweeper( and record how its result is
		// bound. sweeperVars holds the names it was assigned to;
		// a chained retention.NewSweeper(...).Run(ctx) is accepted too.
		sweeperVars := map[string]bool{}
		construct := token.NoPos

		ast.Inspect(body, func(n ast.Node) bool {
			if pkgCall(n, "retention", "NewSweeper") {
				construct = n.(*ast.CallExpr).Lparen
			}
			// name := retention.NewSweeper(...) or name = ...
			var lhs, rhs []ast.Expr
			switch s := n.(type) {
			case *ast.AssignStmt:
				lhs, rhs = s.Lhs, s.Rhs
			default:
				return true
			}
			for i, r := range rhs {
				if !pkgCall(r, "retention", "NewSweeper") || i >= len(lhs) {
					continue
				}
				if id, ok := lhs[i].(*ast.Ident); ok && id.Name != "_" {
					sweeperVars[id.Name] = true
				}
			}
			return true
		})

		if !construct.IsValid() {
			t.Fatal("cmdServe never calls retention.NewSweeper( — the retention sweeper is not wired, so no table is ever swept in production. This is the defect system-retention-sweeper was written for (see bugs/OW-013)")
		}

		// Pass 2: find the Run call that starts it.
		ranAt := token.NoPos
		ast.Inspect(body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Run" {
				return true
			}
			// The receiver is either the constructor call itself
			// (chained) or a name bound to it.
			switch recv := sel.X.(type) {
			case *ast.CallExpr:
				if !pkgCall(recv, "retention", "NewSweeper") {
					return true
				}
			case *ast.Ident:
				if !sweeperVars[recv.Name] {
					return true
				}
			default:
				return true
			}
			// First argument must be ctx.
			if len(call.Args) == 0 {
				return true
			}
			if id, ok := call.Args[0].(*ast.Ident); !ok || id.Name != "ctx" {
				return true
			}
			ranAt = call.Lparen
			return true
		})

		if !ranAt.IsValid() {
			t.Errorf("cmdServe constructs the retention sweeper at %s but never starts it with a Run call taking ctx. A sweeper that is built and not run deletes nothing, which is the state this spec corrects, not a partial fix of it", fset.Position(construct))
		}
	})
}
