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
