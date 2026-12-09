// @spec system-http-server

package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/config"
	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/Hanalyx/openwatch/internal/eventbus"
)

// mintSelfSignedCert writes a self-signed ECDSA cert + key pair to dir and
// returns their paths. Cert lives only for the test.
func mintSelfSignedCert(t *testing.T, dir string) (certPath, keyPath string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("genkey: %v", err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "openwatch-test"},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("createcert: %v", err)
	}
	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return certPath, keyPath
}

// pickFreePort returns a port that's free at the moment of the call.
// (Inherently racy, but adequate for test isolation when followed
// immediately by ListenAndServeTLS.)
func pickFreePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return strconvI(port)
}

func strconvI(p int) string {
	// Avoid pulling in strconv just for this single use.
	const digits = "0123456789"
	if p == 0 {
		return "0"
	}
	out := []byte{}
	for p > 0 {
		out = append([]byte{digits[p%10]}, out...)
		p /= 10
	}
	return string(out)
}

// @ac AC-02
// AC-02: http.Server timeouts match the locked values from the spec.
func TestServer_TimeoutsLocked(t *testing.T) {
	t.Run("system-http-server/AC-02", func(t *testing.T) {

		cfg := config.Defaults()
		s := New(cfg, nil)

		cases := []struct {
			name string
			got  time.Duration
			want time.Duration
		}{
			{"ReadHeaderTimeout", s.srv.ReadHeaderTimeout, 10 * time.Second},
			{"ReadTimeout", s.srv.ReadTimeout, 30 * time.Second},
			{"WriteTimeout", s.srv.WriteTimeout, 60 * time.Second},
			{"IdleTimeout", s.srv.IdleTimeout, 120 * time.Second},
		}
		for _, c := range cases {
			if c.got != c.want {
				t.Errorf("%s = %v, want %v", c.name, c.got, c.want)
			}
		}
		if s.srv.MaxHeaderBytes != 1<<16 {
			t.Errorf("MaxHeaderBytes = %d, want 65536", s.srv.MaxHeaderBytes)
		}
	})
}

// @ac AC-03
// AC-03: TLS MinVersion is TLS 1.2 or higher.
func TestServer_TLSMinVersion(t *testing.T) {
	t.Run("system-http-server/AC-03", func(t *testing.T) {

		cfg := config.Defaults()
		s := New(cfg, nil)
		if s.srv.TLSConfig.MinVersion < tls.VersionTLS12 {
			t.Errorf("MinVersion = 0x%x, want >= 0x%x (TLS 1.2)", s.srv.TLSConfig.MinVersion, tls.VersionTLS12)
		}
		if s.srv.TLSConfig.GetCertificate == nil {
			t.Error("GetCertificate callback is nil; cert hot-reload won't work")
		}
	})
}

// @ac AC-08
// AC-08: correlation.HTTPMiddleware is the first middleware on the chi
// router, and the handler sees on its context the same correlation id the
// response carries.
func TestServer_CorrelationHeaderEchoed(t *testing.T) {
	t.Run("system-http-server/AC-08", func(t *testing.T) {

		cfg := config.Defaults()
		s := New(cfg, nil)

		mws := s.router.Middlewares()
		if len(mws) == 0 {
			t.Fatal("the router has no middleware")
		}
		if reflect.ValueOf(mws[0]).Pointer() != reflect.ValueOf(correlation.HTTPMiddleware).Pointer() {
			t.Error("the first middleware is not correlation.HTTPMiddleware")
		}

		var seen string
		s.Routes().Get("/probe", func(w http.ResponseWriter, r *http.Request) {
			id, ok := correlation.From(r.Context())
			if !ok {
				t.Error("correlation middleware did not run before handler")
			}
			seen = id
			w.WriteHeader(http.StatusNoContent)
		})

		req := httptest.NewRequest(http.MethodGet, "/probe", nil)
		rec := httptest.NewRecorder()
		s.router.ServeHTTP(rec, req)

		got := rec.Header().Get(correlation.HeaderName)
		if got == "" {
			t.Fatal("response missing X-Correlation-Id")
		}
		if seen != got {
			t.Error("the handler's context id is not the response's X-Correlation-Id")
		}
	})
}

// @ac AC-01
// AC-01: (Server.Run binds to cfg.Server.Listen and accepts HTTPS
// connections using GetCertificate.) Minted self-signed cert; arbitrary
// port via net.Listen probe before Run.
func TestServer_RunBindsAndAcceptsHTTPS(t *testing.T) {
	t.Run("system-http-server/AC-01", func(t *testing.T) {
		dir := t.TempDir()
		certPath, keyPath := mintSelfSignedCert(t, dir)

		// Probe a free port, then close — Run will rebind to it.
		port := pickFreePort(t)

		cfg := config.Defaults()
		cfg.Server.Listen = "127.0.0.1:" + port
		cfg.Server.TLSCert = certPath
		cfg.Server.TLSKey = keyPath
		s := New(cfg, nil)
		s.Routes().Get("/probe", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})

		ctx, cancel := context.WithCancel(context.Background())
		runDone := make(chan error, 1)
		go func() { runDone <- s.Run(ctx) }()

		// Wait for listener to be live.
		client := &http.Client{
			Timeout: 2 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // test-only
			},
		}
		var resp *http.Response
		for i := 0; i < 50; i++ {
			r, err := client.Get("https://127.0.0.1:" + port + "/probe")
			if err == nil {
				resp = r
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if resp == nil {
			cancel()
			<-runDone
			t.Fatal("server did not accept HTTPS within 1s")
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Errorf("status = %d, want 204", resp.StatusCode)
		}
		// The handshake presents the certificate in TLSCert, byte for byte.
		pemBytes, err := os.ReadFile(certPath)
		if err != nil {
			t.Fatalf("read the TLSCert file: %v", err)
		}
		block, _ := pem.Decode(pemBytes)
		if block == nil {
			t.Fatal("the TLSCert file holds no PEM block")
		}
		if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
			t.Error("the response has no peer certificate: the connection was not TLS")
		} else if !bytes.Equal(resp.TLS.PeerCertificates[0].Raw, block.Bytes) {
			t.Error("the handshake presented a certificate other than the one in TLSCert")
		}
		cancel()
		if err := <-runDone; err != nil {
			t.Errorf("Run returned an error on graceful shutdown; want nil")
		}
	})
}

// @ac AC-10
// AC-10: In-flight request during ctx cancellation is served to
// completion or rejected cleanly — no panic.
func TestServer_RunHandlesInflightDuringShutdown(t *testing.T) {
	t.Run("system-http-server/AC-10", func(t *testing.T) {
		dir := t.TempDir()
		certPath, keyPath := mintSelfSignedCert(t, dir)
		port := pickFreePort(t)

		cfg := config.Defaults()
		cfg.Server.Listen = "127.0.0.1:" + port
		cfg.Server.TLSCert = certPath
		cfg.Server.TLSKey = keyPath
		s := New(cfg, nil)
		// Slow handler; ctx cancellation must not break it.
		// reached closes when the measured request enters the handler, so
		// the test cancels while it is in flight rather than after a guess.
		reached := make(chan struct{})
		var inflight sync.Once
		s.Routes().Get("/slow", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("measured") == "1" {
				inflight.Do(func() { close(reached) })
			}
			time.Sleep(100 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
		})

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		runDone := make(chan error, 1)
		go func() { runDone <- s.Run(ctx) }()

		client := &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // test-only
			},
		}
		// Wait for listen.
		for i := 0; i < 50; i++ {
			resp, err := client.Get("https://127.0.0.1:" + port + "/slow")
			if err == nil {
				resp.Body.Close()
				break
			}
			time.Sleep(20 * time.Millisecond)
		}

		// Kick off a request, then cancel mid-flight.
		respCh := make(chan *http.Response, 1)
		errCh := make(chan error, 1)
		go func() {
			r, err := client.Get("https://127.0.0.1:" + port + "/slow?measured=1")
			if err != nil {
				errCh <- err
				return
			}
			respCh <- r
		}()
		select {
		case <-reached:
		case <-time.After(5 * time.Second):
			t.Fatal("the measured request never reached its handler")
		}
		cancel()

		select {
		case r := <-respCh:
			// Served to completion under graceful shutdown — acceptable per AC-10.
			r.Body.Close()
			if r.StatusCode != http.StatusOK {
				t.Errorf("inflight status = %d, want 200 (served-to-completion path)", r.StatusCode)
			}
		case <-errCh:
			// Connection closed: also acceptable per AC-10 ("rejected cleanly").
			t.Log("in-flight request rejected cleanly")
		case <-time.After(3 * time.Second):
			t.Error("inflight request neither completed nor errored within 3s")
		}
		select {
		case err := <-runDone:
			if err != nil {
				t.Errorf("Run returned an error after cancellation; want nil")
			}
		case <-time.After(5 * time.Second):
			t.Error("Run did not return within 5 s of cancellation")
		}
	})
}

// @ac AC-21
// AC-21: an open SSE stream must not hold graceful shutdown. Before the
// fix, http.Server.Shutdown waited for the stream to go idle, which it
// never does, so Run returned "context deadline exceeded" after 30 s and
// the process exited 1 (CP bugs/OW-OW-131). A plain request in flight at
// the same moment must still be served: the grace is not shortened.
func TestServer_ShutdownEndsSSEStreams(t *testing.T) {
	t.Run("system-http-server/AC-21", func(t *testing.T) {
		dir := t.TempDir()
		certPath, keyPath := mintSelfSignedCert(t, dir)
		port := pickFreePort(t)

		cfg := config.Defaults()
		cfg.Server.Listen = "127.0.0.1:" + port
		cfg.Server.TLSCert = certPath
		cfg.Server.TLSKey = keyPath
		s := New(cfg, nil)
		bus := eventbus.NewBus()
		defer bus.Shutdown()
		s.WithEventBus(bus)
		// The real events handler, with an admin identity, as the
		// handler tests in sse_handler_test.go reach it.
		s.Routes().Get("/sse-probe", func(w http.ResponseWriter, r *http.Request) {
			s.handlers.GetEventsStream(w, r.WithContext(withMergedIdentity(r.Context(), adminIdentity(t))))
		})
		s.Routes().Get("/ready", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		})
		// /slow answers 503 if its request context is canceled, so a fix
		// that cancels every request at shutdown fails this test too. It
		// signals reached on entry, so the test cancels only once the
		// request is in flight rather than after a guessed sleep.
		reached := make(chan struct{})
		var reachedOnce sync.Once
		s.Routes().Get("/slow", func(w http.ResponseWriter, r *http.Request) {
			reachedOnce.Do(func() { close(reached) })
			select {
			case <-time.After(500 * time.Millisecond):
				w.WriteHeader(http.StatusOK)
			case <-r.Context().Done():
				w.WriteHeader(http.StatusServiceUnavailable)
			}
		})

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		runDone := make(chan error, 1)
		go func() { runDone <- s.Run(ctx) }()

		client := &http.Client{Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // test-only
		}}
		base := "https://127.0.0.1:" + port
		ready := false
		for i := 0; i < 100 && !ready; i++ {
			if resp, err := client.Get(base + "/ready"); err == nil {
				resp.Body.Close()
				ready = true
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if !ready {
			t.Fatal("server did not start listening")
		}

		stream, err := client.Get(base + "/sse-probe?topics=host.changed")
		if err != nil {
			t.Fatalf("open SSE stream: %v", err)
		}
		// On failure the stream would hold the server for 30 s; closing it
		// lets the background Run finish before the test binary moves on.
		defer stream.Body.Close()
		if stream.StatusCode != http.StatusOK || stream.Header.Get("Content-Type") != "text/event-stream" {
			t.Fatalf("SSE stream: status %d, Content-Type %q", stream.StatusCode, stream.Header.Get("Content-Type"))
		}
		streamEnded := make(chan struct{})
		go func() {
			_, _ = io.Copy(io.Discard, stream.Body)
			close(streamEnded)
		}()

		slowStatus := make(chan int, 1)
		go func() {
			resp, err := client.Get(base + "/slow")
			if err != nil {
				slowStatus <- -1
				return
			}
			resp.Body.Close()
			slowStatus <- resp.StatusCode
		}()
		select {
		case <-reached:
		case <-time.After(5 * time.Second):
			t.Fatal("/slow never reached its handler")
		}

		cancel()
		select {
		case err := <-runDone:
			if err != nil {
				t.Fatalf("Run returned %v, want nil after a graceful shutdown with an SSE stream open", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("Run did not return within 5 s of cancellation: an open SSE stream held graceful shutdown")
		}
		select {
		case <-streamEnded:
		case <-time.After(time.Second):
			t.Error("the SSE stream was still open after Run returned")
		}
		if got := <-slowStatus; got != http.StatusOK {
			t.Errorf("in-flight /slow status = %d, want 200: shutdown must not cut short ordinary requests", got)
		}
	})
}

// @ac AC-11
// AC-11: Run returns the listener's own error, not http.ErrServerClosed,
// and returns it at once rather than when its context ends. Two named
// cases: the listen address is already in use, and the certificate file
// is missing.
func TestServer_RunReturnsListenerError(t *testing.T) {
	t.Run("system-http-server/AC-11", func(t *testing.T) {
		dir := t.TempDir()
		certPath, keyPath := mintSelfSignedCert(t, dir)

		busy, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer busy.Close()

		cases := []struct {
			name             string
			listen           string
			cert, key        string
			wantErrIs        error
			wantErrIsMessage string
		}{
			{"address_in_use", busy.Addr().String(), certPath, keyPath,
				syscall.EADDRINUSE, "the address-in-use error"},
			{"cert_file_missing", "127.0.0.1:" + pickFreePort(t), filepath.Join(dir, "absent-cert.pem"), keyPath,
				fs.ErrNotExist, "a file-not-found error"},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				cfg := config.Defaults()
				cfg.Server.Listen = c.listen
				cfg.Server.TLSCert = c.cert
				cfg.Server.TLSKey = c.key
				s := New(cfg, nil)

				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				err := s.Run(ctx)
				if err == nil {
					t.Fatal("Run returned nil; want the listener's error")
				}
				if errors.Is(err, http.ErrServerClosed) {
					t.Errorf("Run returned ErrServerClosed; want the listener's error")
				}
				if !errors.Is(err, c.wantErrIs) {
					t.Errorf("Run's error does not wrap %s", c.wantErrIsMessage)
				}
				if ctx.Err() != nil {
					t.Errorf("Run returned only when its context ended; want it to return the listener error at once")
				}
			})
		}
	})
}

// @ac AC-09
// AC-09: a response to any path carries X-Correlation-Id: a fresh req- id
// when the request sent none, and the client's own id when it sent a valid
// one. Four named cases, on a registered route, an unmatched /api/ path and
// an SPA path.
func TestServer_CorrelationClientEcho(t *testing.T) {
	t.Run("system-http-server/AC-09", func(t *testing.T) {

		cfg := config.Defaults()
		s := New(cfg, nil)
		s.Routes().Get("/probe", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})
		generated := regexp.MustCompile(`^req-[0-9a-f]{16}$`)

		cases := []struct {
			name, path, client string
			status             int
		}{
			{"route_without_header", "/probe", "", http.StatusNoContent},
			{"route_with_client_header", "/probe", "my-client-001", http.StatusNoContent},
			{"unmatched_api_path_without_header", "/api/v1/definitely-not-a-route", "", http.StatusNotFound},
			{"spa_path_with_client_header", "/hosts", "my-client-002", http.StatusOK},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodGet, c.path, nil)
				if c.client != "" {
					req.Header.Set(correlation.HeaderName, c.client)
				}
				rec := httptest.NewRecorder()
				s.router.ServeHTTP(rec, req)
				if rec.Code != c.status {
					t.Fatalf("status = %d, want %d", rec.Code, c.status)
				}
				got := rec.Header().Get(correlation.HeaderName)
				switch {
				case c.client != "" && got != c.client:
					t.Error("X-Correlation-Id is not the client's id")
				case c.client == "" && !generated.MatchString(got):
					t.Error("X-Correlation-Id is not a generated req- id (req- and 16 hex digits)")
				}
			})
		}
	})
}
