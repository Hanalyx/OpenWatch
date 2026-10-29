package liveness_test

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/intelligence/collector"
	"github.com/Hanalyx/openwatch/internal/intelligence/discovery"
	"github.com/Hanalyx/openwatch/internal/liveness"
	"github.com/Hanalyx/openwatch/internal/protectedread/readfixture"
	"github.com/Hanalyx/openwatch/internal/sshprivilege"
	gossh "github.com/gliderlabs/ssh"
	"github.com/google/uuid"
)

// @spec system-credential-protection
// @ac AC-109
// @spec system-liveness-loop
// @ac AC-37
func TestConsumerSharedAccountContention(t *testing.T) {
	t.Run("system-credential-protection/AC-109", func(t *testing.T) {
		t.Run("system-liveness-loop/AC-37", func(t *testing.T) {
			entered, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			f := readfixture.NewWithAuthBarrier(t, func(s gossh.Session) {
				if strings.Contains(s.RawCommand(), "/usr/bin/id") {
					_, _ = io.WriteString(s, "0\n")
					_ = s.Exit(0)
				} else {
					_ = s.Exit(127)
				}
			}, func(c gossh.Context) {
				if c.User() == "ops" {
					once.Do(func() { close(entered); <-release })
				}
			})
			var unhold sync.Once
			defer unhold.Do(func() { close(release) })
			ctx := correlation.Set(context.Background(), correlation.Generate(correlation.PrefixRequest))
			store := f.Process.Observations()
			// Both target hosts reach one SSH server, but the second has a different
			// effective account and must proceed while ops has an in-flight login.
			other, credential := uuid.New(), uuid.New()
			if _, err := f.Pool.Exec(ctx, `INSERT INTO hosts(id,hostname,ip_address,port,created_by) SELECT $1,'distinct-account',ip_address,port,created_by FROM hosts WHERE id=$2`, other, f.Host); err != nil {
				t.Fatal(err)
			}
			if _, err := f.Pool.Exec(ctx, `INSERT INTO credentials(id,name,scope,scope_id,username,auth_method,encrypted_password,is_active,created_by) SELECT $1,'distinct-account','host',$2,'other',auth_method,encrypted_password,true,created_by FROM credentials WHERE id=$3`, credential, other, f.Credential); err != nil {
				t.Fatal(err)
			}
			first := make(chan error, 1)
			go func() {
				_, err := collector.NewService(f.Pool, nil, nil).WithProtectedReads(store, f.Reads).RunCycle(ctx, f.Host)
				first <- err
			}()
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("first consumer did not reach authentication")
			}
			var held int
			if err := f.Pool.QueryRow(ctx, `SELECT count(*) FROM credprotect_submissions WHERE slot_held`).Scan(&held); err != nil || held != 1 {
				t.Fatal("first login not held", held, err)
			}
			distinct := make(chan error, 1)
			go func() {
				_, err := collector.NewService(f.Pool, nil, nil).WithProtectedReads(store, f.Reads).RunCycle(ctx, other)
				distinct <- err
			}()
			select {
			case err := <-distinct:
				if err != nil {
					t.Fatal("different account blocked", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("different account serialized behind ops")
			}
			before := f.Authentications.Load()
			waits := []struct {
				name, table, field string
				run                func(context.Context) error
			}{
				{"collector", "host_intelligence_state", "users.passwd", func(c context.Context) error {
					_, err := collector.NewService(f.Pool, nil, nil).WithProtectedReads(store, f.Reads).RunCycle(c, f.Host)
					return err
				}},
				{"discovery", "host_system_info", "os_release", func(c context.Context) error {
					lease, ok, err := discovery.ClaimRun(c, f.Pool, f.Host)
					if err != nil || !ok {
						return err
					}
					_, err = discovery.NewService(f.Pool, nil, nil).WithProtectedReads(store, f.Reads).Discover(c, f.Host, lease)
					return err
				}},
				{"liveness", "host_liveness", "privilege", func(c context.Context) error {
					return liveness.NewService(f.Pool, nil, nil).WithProtectedPrivilegeProbe(store, sshprivilege.ProtectedProbe(f.Reads)).ProbeScheduledForTest(c, f.Host)
				}},
			}
			for _, w := range waits {
				t.Run(w.name, func(t *testing.T) {
					// The caller leaves 0.5s of work and the unchanged 10s recording reserve.
					c, cancel := context.WithTimeout(ctx, 10500*time.Millisecond)
					defer cancel()
					started := time.Now()
					err := w.run(c)
					if time.Since(started) > 3*time.Second {
						t.Fatal("shorter caller did not bound admission", err)
					}
					var raw []byte
					if e := f.Pool.QueryRow(ctx, `SELECT observation_state FROM `+w.table+` WHERE host_id=$1`, f.Host).Scan(&raw); e != nil {
						t.Fatal("contention was not recorded", e, err)
					}
					var state credprotect.ObservationState
					if e := json.Unmarshal(raw, &state); e != nil {
						t.Fatal(e)
					}
					field := state.Fields[w.field]
					if field.Evaluation != credprotect.ObservationNotEvaluated || field.ValueOrigin != nil || field.Reason == "" {
						t.Fatal("contention minted an observation", field, err)
					}
					if f.Authentications.Load() != before {
						t.Fatal("shared account submitted a second password while the first was active")
					}
				})
			}
			var networkFailures int
			if err := f.Pool.QueryRow(ctx, `SELECT coalesce((SELECT consecutive_failures FROM host_discovery_backoff WHERE host_id=$1),0)`, f.Host).Scan(&networkFailures); err != nil || networkFailures != 0 {
				t.Fatal("slot contention caused network backoff", networkFailures, err)
			}
			unhold.Do(func() { close(release) })
			select {
			case err := <-first:
				if err != nil {
					t.Fatal("first consumer did not settle", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("first consumer did not join")
			}
			var outstanding int
			if err := f.Pool.QueryRow(ctx, `SELECT count(*) FROM credprotect_submissions WHERE slot_held OR outcome IS NULL`).Scan(&outstanding); err != nil || outstanding != 0 {
				t.Fatal("consumer left unsettled work", outstanding, err)
			}
			if f.Authentications.Load() != 2 || f.StdinBytes.Load() != 0 {
				t.Fatal("consumer replay or sudo password", f.Authentications.Load(), f.StdinBytes.Load())
			}
		})
	})
}
