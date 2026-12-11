package server

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/config"
	"github.com/Hanalyx/openwatch/internal/credential"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/Hanalyx/openwatch/internal/secretkey"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func httpDrainSubmission(t *testing.T, pool *pgxpool.Pool, a credprotect.ProcessAdmission) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	actor, host := uuid.New(), uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO users (id,username,email,password_hash) VALUES ($1,'http-drain','http-drain@example.invalid','not-a-login')`, actor); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO hosts (id,hostname,ip_address,created_by) VALUES ($1,'http-drain','192.0.2.8',$2)`, host, actor); err != nil {
		t.Fatal(err)
	}
	cred, err := credential.NewService(pool).NewCredential(ctx, credential.NewParams{Scope: credential.ScopeSystem, Name: "http-drain", Username: "http-drain", AuthMethod: credential.AuthPassword, Password: uuid.NewString(), CreatedBy: actor})
	if err != nil {
		t.Fatal(err)
	}
	account, err := a.Store.PrepareAccount(ctx, host, cred)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := a.Keyrings.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := a.Store.PrepareAuthentication(ctx, account, credprotect.SecretPassword, &ring)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := a.Store.Reserve(ctx, credprotect.Request{Authentication: auth, Kind: credprotect.KindVerification, Stage: "ssh", Owner: a.Owner, TTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	return sub.ID
}

// @spec system-credential-protection
// @ac AC-108
func TestProtectionHTTPFinalSettlement(t *testing.T) {
	t.Run("system-credential-protection/AC-108", func(t *testing.T) {
		for _, expireGrace := range []bool{false, true} {
			name := "normal-drain"
			if expireGrace {
				name = "full-30-second-timeout"
			}
			t.Run(name, func(t *testing.T) { testHTTPFinalSettlement(t, expireGrace) })
		}
	})
}

func testHTTPFinalSettlement(t *testing.T, expireGrace bool) {
	t.Helper()
	pool := dbtest.FreshPool(t)
	if err := secretkey.SetEphemeral(); err != nil {
		t.Fatal(err)
	}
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
	a, err := process.Admission()
	if err != nil {
		t.Fatal(err)
	}
	id := httpDrainSubmission(t, pool, a)
	observer, err := pgxpool.NewWithConfig(context.Background(), pool.Config())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(observer.Close)

	cfg := config.Defaults()
	cfg.Server.Listen = "127.0.0.1:" + pickFreePort(t)
	cfg.Server.TLSCert, cfg.Server.TLSKey = mintSelfSignedCert(t, t.TempDir())
	s := New(cfg, nil).WithProtectionProcess(process)
	entered, canceled, exited := make(chan struct{}), make(chan struct{}), make(chan struct{})
	finish := make(chan struct{})
	finishOnce := sync.OnceFunc(func() { close(finish) })
	shutting := make(chan struct{})
	s.srv.RegisterOnShutdown(func() { close(shutting) })
	type observation struct{ contextErr, enqueueErr, poolErr error }
	recorded := make(chan observation, 1)
	s.Routes().Post("/drain-work", func(w http.ResponseWriter, r *http.Request) {
		defer close(exited)
		work, stop := context.WithTimeout(r.Context(), time.Minute)
		defer stop()
		close(entered)
		select {
		case <-finish:
		case <-work.Done():
			close(canceled)
			<-finish
		}
		// Outcome recording has its own finite budget after work cancellation.
		recordCtx, stopRecord := context.WithTimeout(context.Background(), 2*time.Second)
		defer stopRecord()
		recorded <- observation{work.Err(), a.Retry.Enqueue(recordCtx, id, credprotect.OutcomeUnknown), pool.Ping(recordCtx)}
		w.WriteHeader(http.StatusNoContent)
	})
	var lateCalls atomic.Int32
	s.Routes().Get("/late", func(w http.ResponseWriter, _ *http.Request) {
		lateCalls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})
	s.Routes().Get("/ready", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	runErr := make(chan error, 1)
	allDone := make(chan struct{})
	go func() {
		err := s.Run(ctx)
		process.Close()
		pool.Close()
		runErr <- err
		close(allDone)
	}()
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // local test certificate
	client := &http.Client{Transport: transport, Timeout: 45 * time.Second}
	requestDone := make(chan struct{})
	t.Cleanup(func() {
		finishOnce()
		cancel()
		_ = s.srv.Close()
		transport.CloseIdleConnections()
		select {
		case <-allDone:
		case <-time.After(5 * time.Second):
			t.Error("server cleanup did not join")
		}
	})
	ready := false
	for i := 0; i < 100; i++ {
		resp, err := client.Get("https://" + cfg.Server.Listen + "/ready")
		if err == nil {
			_ = resp.Body.Close()
			ready = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !ready {
		t.Fatal("TLS listener did not start")
	}
	go func() {
		defer close(requestDone)
		resp, err := client.Post("https://"+cfg.Server.Listen+"/drain-work", "application/json", nil)
		if err == nil {
			_ = resp.Body.Close()
		}
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("TLS request did not enter handler")
	}
	cancel()
	select {
	case <-shutting:
	case <-time.After(5 * time.Second):
		t.Fatal("HTTP shutdown did not start")
	}
	if expireGrace {
		select {
		case <-canceled:
		case <-allDone:
			t.Error("Run closed protection and pool while the HTTP consumer was still active")
		case <-time.After(35 * time.Second):
			t.Error("HTTP consumer was not canceled after the real 30-second grace")
		}
	} else {
		select {
		case <-canceled:
			t.Error("normal graceful drain canceled the active request early")
		case <-time.After(100 * time.Millisecond):
		}
	}
	select {
	case <-allDone:
		t.Error("Run did not wait for final HTTP outcome recording")
	case <-time.After(100 * time.Millisecond):
	}
	if process.Status().Stopped {
		t.Error("settlement queue stopped before HTTP cleanup")
	}
	finishOnce()
	select {
	case <-allDone:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not finish after handler returned")
	}
	err = <-runErr
	if expireGrace && !errors.Is(err, context.DeadlineExceeded) || !expireGrace && err != nil {
		t.Errorf("shutdown error = %v, expired grace = %v", err, expireGrace)
	}
	select {
	case <-exited:
	default:
		t.Fatal("handler still active after resource closure")
	}
	o := <-recorded
	if o.enqueueErr != nil || o.poolErr != nil {
		t.Errorf("resources closed before recording: enqueue=%v pool=%v", o.enqueueErr, o.poolErr)
	}
	if expireGrace && !errors.Is(o.contextErr, context.Canceled) || !expireGrace && o.contextErr != nil {
		t.Errorf("request cancellation = %v, expired grace = %v", o.contextErr, expireGrace)
	}
	settled, err := credprotect.New(observer).Settle(context.Background(), id, credprotect.OutcomeUnknown)
	if err != nil || !settled.Duplicate {
		t.Errorf("final outcome was not durable before queue closure: %+v %v", settled, err)
	}
	<-requestDone

	// A request already dispatched by net/http can reach the outer handler
	// after Close. It must not enter application code or add work to a finished join.
	var calls sync.WaitGroup
	for range 32 {
		calls.Go(func() {
			w := httptest.NewRecorder()
			s.srv.Handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/late", nil))
			if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "server.unavailable") ||
				w.Header().Get("X-Correlation-Id") == "" || w.Header().Get("X-Frame-Options") != "DENY" {
				t.Errorf("late request did not get safe shutdown refusal: %d %v", w.Code, w.Header())
			}
		})
	}
	calls.Wait()
	if got := lateCalls.Load(); got != 0 {
		t.Errorf("%d late requests entered application code after resource closure", got)
	}
}
