package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/secretkey"
)

// @spec api-health
// @ac AC-08
func TestAPIHealthRequiresProtectionProcess(t *testing.T) {
	t.Run("api-health/AC-08", func(t *testing.T) {
		_, pool, ready := freshAPIServerWithHandles(t)
		missing := New(ready.cfg, pool)
		recorder := httptest.NewRecorder()
		missing.router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/health", nil))
		if recorder.Code != http.StatusServiceUnavailable || !strings.Contains(recorder.Body.String(), "server.unavailable") {
			t.Fatalf("missing protection was healthy: status=%d body=%s", recorder.Code, recorder.Body.String())
		}
	})
}

// @spec api-health
// @ac AC-08
func TestAPIHealthProtectionStates(t *testing.T) {
	t.Run("api-health/AC-08", func(t *testing.T) {
		_, pool, base := freshAPIServerWithHandles(t)
		wrapper, err := secretkey.Active()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		process, err := credprotect.StartProcess(ctx, pool, wrapper)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(process.Close)
		s := New(base.cfg, pool).WithProtectionProcess(process)
		check := func(want int) {
			t.Helper()
			r := httptest.NewRecorder()
			s.router.ServeHTTP(r, httptest.NewRequest(http.MethodGet, "/api/v1/health", nil))
			if r.Code != want {
				t.Fatalf("health=%d want=%d body=%s", r.Code, want, r.Body.String())
			}
			for _, secret := range []string{"machine_id", "boot_id", "wrapped", "fingerprint", "pid_namespace"} {
				if strings.Contains(r.Body.String(), secret) {
					t.Fatalf("health disclosed %s", secret)
				}
			}
		}
		check(http.StatusOK)
		cancel()
		check(http.StatusServiceUnavailable)
		if _, err := pool.Exec(context.Background(), `UPDATE credprotect_fingerprint_keys SET wrapped='\x01'::bytea WHERE is_current`); err != nil {
			t.Fatal(err)
		}
		degraded, err := credprotect.StartProcess(context.Background(), pool, wrapper)
		if degraded == nil || err == nil {
			t.Fatal("damaged keyring did not leave diagnostic process")
		}
		t.Cleanup(degraded.Close)
		s.WithProtectionProcess(degraded)
		var before, after string
		query := `SELECT jsonb_agg(to_jsonb(k) ORDER BY id)::text FROM credprotect_fingerprint_keys k`
		if err := pool.QueryRow(context.Background(), query).Scan(&before); err != nil {
			t.Fatal(err)
		}
		check(http.StatusServiceUnavailable)
		if err := pool.QueryRow(context.Background(), query).Scan(&after); err != nil || before != after {
			t.Fatal("health changed damaged keys")
		}
	})
}
