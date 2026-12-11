// @spec system-idempotency
//
// AC traceability:
//   AC-17  TestIdempotency_StoreIsBoundedWhenTheDatabaseStalls

package idempotency

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/jackc/pgx/v5/pgxpool"
)

// stallProxy forwards TCP between the pool and PostgreSQL until stall is
// called. After that it keeps every connection open and forwards nothing in
// either direction, so a query sent on it never gets an answer. Close
// releases everything.
type stallProxy struct {
	ln      net.Listener
	target  string
	stalled atomic.Bool
	mu      sync.Mutex
	conns   []net.Conn
}

func newStallProxy(t *testing.T, target string) *stallProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &stallProxy{ln: ln, target: target}
	go p.accept()
	t.Cleanup(p.close)
	return p
}

func (p *stallProxy) accept() {
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		u, err := net.Dial("tcp", p.target)
		if err != nil {
			_ = c.Close()
			continue
		}
		p.mu.Lock()
		p.conns = append(p.conns, c, u)
		p.mu.Unlock()
		go p.pipe(u, c)
		go p.pipe(c, u)
	}
}

// pipe copies src to dst while not stalled. Once stalled, bytes are read
// and dropped, so neither side sees an error or an answer.
func (p *stallProxy) pipe(dst, src net.Conn) {
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 && !p.stalled.Load() {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func (p *stallProxy) stall() { p.stalled.Store(true) }

// close is safe to call more than once.
func (p *stallProxy) close() {
	_ = p.ln.Close()
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.conns {
		_ = c.Close()
	}
	p.conns = nil
}

// stallAfterWrite answers 201, then stalls the proxy, so the lookup has
// already succeeded and only the store meets a database that never answers.
type stallAfterWrite struct{ proxy *stallProxy }

func (h stallAfterWrite) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write([]byte(`{}`))
	h.proxy.stall()
}

// @ac AC-17
func TestIdempotency_StoreIsBoundedWhenTheDatabaseStalls(t *testing.T) {
	t.Run("system-idempotency/AC-17", func(t *testing.T) {
		cfg, err := pgxpool.ParseConfig(dbtest.DSN(t))
		if err != nil {
			t.Fatal("parse the test DSN") // the error can carry the DSN
		}
		target := net.JoinHostPort(cfg.ConnConfig.Host, strconv.Itoa(int(cfg.ConnConfig.Port)))
		proxy := newStallProxy(t, target)
		host, port, err := net.SplitHostPort(proxy.ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		p, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			t.Fatal(err)
		}
		cfg.ConnConfig.Host = host
		cfg.ConnConfig.Port = uint16(p)
		cfg.ConnConfig.ConnectTimeout = 0
		cfg.MaxConns = 1
		pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
		if err != nil {
			t.Fatal("open the proxied pool")
		}
		t.Cleanup(pool.Close)
		if _, err := pool.Exec(context.Background(), "DELETE FROM idempotency_keys WHERE key = 'key-stall'"); err != nil {
			t.Fatal("prepare: delete any earlier row")
		}

		mw := Middleware(pool)(stallAfterWrite{proxy: proxy})
		done := make(chan time.Duration, 1)
		start := time.Now()
		go func() {
			mw.ServeHTTP(httptest.NewRecorder(), postAs("actor-a", "/test", `{}`, "key-stall"))
			done <- time.Since(start)
		}()

		limit := time.NewTimer(storeTimeout + 5*time.Second)
		defer limit.Stop()
		select {
		case took := <-done:
			// Release the stalled connections now, so closing the pool does
			// not wait on a database that will never answer.
			proxy.close()
			if took < storeTimeout {
				t.Errorf("request returned after %v, before the store timeout %v; the store did not wait on the database", took, storeTimeout)
			}
		case <-limit.C:
			proxy.close() // release the stuck store so the goroutine ends
			<-done
			t.Fatalf("the request was still held %v after a stalled store; the store has no bound", storeTimeout+5*time.Second)
		}
	})
}
