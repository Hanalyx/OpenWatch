package protectedread_test

import (
	"context"
	"errors"
	"testing"
	"time"

	pr "github.com/Hanalyx/openwatch/internal/protectedread"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/credprotect/fingerprint"
	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/Hanalyx/openwatch/internal/knownhosts"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	"github.com/Hanalyx/openwatch/internal/systemconfig"
	"github.com/google/uuid"
)

type testPolicy struct{}

func (*testPolicy) LoadSecurity(context.Context) (systemconfig.SecurityConfig, error) {
	return systemconfig.SecurityConfig{}, nil
}

type failedWrapper struct{}

func (failedWrapper) Encrypt([]byte) ([]byte, error) {
	return nil, errors.New("key unavailable")
}
func (failedWrapper) Decrypt([]byte) ([]byte, error) {
	return nil, errors.New("key unavailable")
}

var _ fingerprint.Wrapper = failedWrapper{}

// @spec system-credential-protection
// @ac AC-109
func TestReadServiceUnavailable(t *testing.T) {
	t.Run("system-credential-protection/AC-109", func(t *testing.T) {
		if _, err := pr.New(pr.Dependencies{}); err == nil {
			t.Fatal("missing composition accepted")
		}
		pool := dbtest.FreshPool(t)
		p, err := credprotect.StartProcess(context.Background(), pool, failedWrapper{})
		if p != nil {
			t.Cleanup(p.Close)
		}
		if p == nil || err == nil {
			t.Fatal("fixture did not degrade", err)
		}
		d := pr.Dependencies{Process: p, Observations: p.Observations(), KnownHosts: knownhosts.NewStore(pool), HostKeyMode: owssh.ModeTOFU, Policy: &testPolicy{}}
		service, err := pr.New(d)
		if err != nil {
			t.Fatal(err)
		}
		foreign := d
		foreign.Observations = credprotect.New(pool)
		if _, err = pr.New(foreign); err == nil {
			t.Fatal("foreign origin authority accepted")
		}
		nilPolicy := d
		nilPolicy.Policy = (*testPolicy)(nil)
		if _, err = pr.New(nilPolicy); err == nil {
			t.Fatal("typed nil policy accepted")
		}
		host := uuid.New()
		user := uuid.New()
		if _, err = pool.Exec(context.Background(), `INSERT INTO users(id,username,email,password_hash) VALUES($1,$2,$3,'fixture')`, user, "reader-"+user.String(), user.String()+"@example.com"); err != nil {
			t.Fatal(err)
		}
		if _, err = pool.Exec(context.Background(), `INSERT INTO hosts(id,hostname,ip_address,created_by) VALUES($1,'unavailable','127.0.0.1',$2)`, host, user); err != nil {
			t.Fatal(err)
		}
		origin, err := p.Observations().CaptureObservation(context.Background(), credprotect.ObservationSelection{HostID: host, Consumer: credprotect.ObservationScheduled})
		if err != nil {
			t.Fatal(err)
		}
		budget, err := credprotect.NewReadBudget(context.Background(), time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		defer budget.Close()
		operation, report, err := service.Begin(context.Background(), pr.Request{Origin: origin, Consumer: pr.Liveness, NetworkTimeout: time.Second, Budget: budget})
		if !errors.Is(err, credprotect.ErrProcessUnavailable) || operation != nil || len(report.Attempts) != 0 {
			t.Fatal("degraded process reached login", err)
		}
		var count int
		if err = pool.QueryRow(context.Background(), `SELECT count(*) FROM credprotect_submissions`).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Fatal("degraded process reserved a submission")
		}
	})
}
