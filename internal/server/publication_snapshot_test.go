package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/auth"
	"github.com/Hanalyx/openwatch/internal/db/corpustest"
	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/Hanalyx/openwatch/internal/server/api"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type publicationQueryKey struct{}
type publicationBarrier struct {
	needle           string
	reached, release chan struct{}
	once             sync.Once
}

func (b *publicationBarrier) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	return context.WithValue(ctx, publicationQueryKey{}, strings.Contains(d.SQL, b.needle))
}
func (b *publicationBarrier) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryEndData) {
	if matched, _ := ctx.Value(publicationQueryKey{}).(bool); matched && d.Err == nil {
		b.once.Do(func() {
			close(b.reached)
			select {
			case <-b.release:
			case <-ctx.Done():
			}
		})
	}
}

// @spec api-host-compliance
// @ac AC-10
// @ac AC-14
func TestPublicationHTTPReadSnapshot(t *testing.T) {
	for _, tc := range []struct{ name, token, needle, path string }{
		{"lens", "api-host-compliance/AC-10", "FROM scan_runs WHERE id=$1 AND host_id=$2", "/compliance"},
		{"frameworks", "api-host-compliance/AC-14", "GROUP BY key", "/compliance/frameworks"},
	} {
		// Literal runner tokens are required by the static spec mapper.
		run := func(t *testing.T) {
			base := dbtest.FreshPool(t)
			barrier := &publicationBarrier{needle: tc.needle, reached: make(chan struct{}), release: make(chan struct{})}
			var release sync.Once
			unblock := func() { release.Do(func() { close(barrier.release) }) }
			defer unblock()
			cfg := base.Config()
			cfg.ConnConfig.Tracer = barrier
			pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(pool.Close)
			url, _, _ := apiServerOnPool(t, pool)
			host := seedHostForIntel(t, base)
			now := time.Now().UTC()
			seedRuleState(t, base, host, "same-rule", "pass", "high", now, 1, `{"nist":["AC-1"]}`)
			old := corpustest.CurrentRun(t, base, host)
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			request := asRole(t, http.MethodGet, url+"/api/v1/hosts/"+host.String()+tc.path, auth.RoleViewer, nil).WithContext(ctx)
			type result struct {
				response *http.Response
				err      error
			}
			done := make(chan result, 1)
			go func() { r, e := (&http.Client{}).Do(request); done <- result{r, e} }()
			select {
			case <-barrier.reached:
			case <-ctx.Done():
				t.Fatal("handler never reached publication read")
			}
			newer := corpustest.SeedRun(t, base, host, "completed", now, now.Add(time.Minute))
			if _, err = base.Exec(ctx, "UPDATE host_rule_state SET last_scan_id=$2,current_status='fail' WHERE host_id=$1", host, newer); err != nil {
				t.Fatal(err)
			}
			unblock()
			got := <-done
			if got.err != nil {
				t.Fatal(got.err)
			}
			defer got.response.Body.Close()
			if got.response.StatusCode != http.StatusOK {
				t.Fatalf("HTTP %d", got.response.StatusCode)
			}
			if tc.name == "lens" {
				var body api.HostComplianceLensResponse
				if err = json.NewDecoder(got.response.Body).Decode(&body); err != nil {
					t.Fatal(err)
				}
				if body.ScanContext.ScanId == nil || *body.ScanContext.ScanId != old || body.Summary.Passing != 1 || body.Summary.Failing != 0 || len(body.Rules) != 1 || body.Rules[0].Status != "pass" {
					t.Fatalf("mixed publication response: %+v", body)
				}
			} else {
				var body api.HostComplianceFrameworksResponse
				if err = json.NewDecoder(got.response.Body).Decode(&body); err != nil {
					t.Fatal(err)
				}
				if len(body.Frameworks) != 1 || body.Frameworks[0].Passing != 1 || body.Overall.Passing != 1 || body.Overall.Failing != 0 {
					t.Fatalf("mixed framework response: %+v", body)
				}
			}
		}
		if tc.name == "lens" {
			t.Run("api-host-compliance/AC-10", run)
		} else {
			t.Run("api-host-compliance/AC-14", run)
		}
	}
}
