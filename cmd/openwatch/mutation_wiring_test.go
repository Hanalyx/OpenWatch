package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// @spec system-kensa-executor
// @ac AC-37
func TestMutationProductionComposition(t *testing.T) {
	t.Run("system-kensa-executor/AC-37", func(t *testing.T) {
		for _, path := range []string{"main.go", "worker.go"} {
			t.Run(path, func(t *testing.T) {
				raw, e := os.ReadFile(path)
				if e != nil {
					t.Fatal(e)
				}
				src := string(raw)
				for _, required := range []string{"protectedmutation.New(", "protectedmutation.NewCoordinator(", "MutationDependencies{Signing: evidenceKeySigning(bootCtx, cfg),", "WithMutationCoordinator(", "NewProtectedRemediationWorker("} {
					if !strings.Contains(src, required) {
						t.Errorf("%s missing %s", path, required)
					}
				}
				for _, forbidden := range []string{"NewProductionRemediateFunc(", "NewProductionRemediation(", "WithRemediateFunc(", "worker.NewRemediationWorker("} {
					if strings.Contains(src, forbidden) {
						t.Errorf("%s retains unsafe mutation fallback %s", path, forbidden)
					}
				}
				if strings.Contains(src, "remExecutor") {
					t.Error("separate mutation Executor bypasses shared scan owner")
				}
				if !strings.Contains(src, "mutationCoordinator.Close()") {
					t.Error("mutation coordinator lifecycle is not joined")
				}
			})
		}
	})
}

// @spec system-kensa-executor
// @ac AC-37
func TestMutationNativeStorePathIsAbsolute(t *testing.T) {
	t.Run("system-kensa-executor/AC-37", func(t *testing.T) {
		for _, configured := range []string{"", "relative/native.sqlite", "/tmp/fixture-native.sqlite"} {
			t.Run(configured, func(t *testing.T) {
				t.Setenv("OPENWATCH_KENSA_STORE_PATH", configured)
				path := kensaStorePath(context.Background())
				if !filepath.IsAbs(path) {
					t.Fatal("protected constructor cannot use configured native path", path)
				}
			})
		}
	})
}

// @spec api-remediation
// @ac AC-23
// Restated from 1.10.0 (OW-106), where serve kept running without an engine
// and the plan endpoint answered 503 "planning needs the Kensa engine, which
// could not start on this server": when the protected read or Kensa
// composition fails, serve and the worker log it and exit 1, so no plan
// endpoint runs without its engine. A server with no plan closure bound
// still answers 503 remediation.plan_unavailable (AC-13 no_plan_closure).
func TestProtectedCompositionFailureStopsTheProcess(t *testing.T) {
	t.Run("api-remediation/AC-23", func(t *testing.T) {
		for _, path := range []string{"main.go", "worker.go"} {
			raw, e := os.ReadFile(path)
			if e != nil {
				t.Fatal(e)
			}
			src := string(raw)
			for _, c := range []struct{ call, log string }{
				{"kensa.NewReadCoordinator(readDeps)", "protected read composition unavailable"},
				{"kensa.NewProductionReadFuncs(readDeps)", "protected Kensa composition unavailable"},
			} {
				at := strings.Index(src, c.call)
				if at < 0 {
					t.Errorf("%s: %s has moved; this check is stale", path, c.call)
					continue
				}
				rest := src[at:]
				block := rest[strings.Index(rest, "\n")+1:]
				if end := strings.Index(block, "\n\t}\n"); end > 0 {
					block = block[:end]
				}
				if !strings.HasPrefix(block, "\tif err != nil {") || !strings.Contains(block, c.log) || !strings.HasSuffix(strings.TrimSpace(block), "return 1") {
					t.Errorf("%s: a failed %s must log %q and exit 1; the block after it is:\n%s", path, c.call, c.log, block)
				}
			}
		}
	})
}
