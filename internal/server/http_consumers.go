package server

import (
	"context"
	"net/http"
	"sync"

	"github.com/Hanalyx/openwatch/internal/correlation"
)

// httpConsumers owns application handlers through their final cleanup.
// Admission closes under the same lock as Add, before any Wait can begin.
// A request dispatched after closure cannot touch application resources.
type httpConsumers struct {
	mu      sync.Mutex
	closing bool
	active  sync.WaitGroup
	ctx     context.Context
	cancel  context.CancelFunc
}

func newHTTPConsumers() *httpConsumers {
	ctx, cancel := context.WithCancel(context.Background())
	return &httpConsumers{ctx: ctx, cancel: cancel}
}

func (c *httpConsumers) wrap(next http.Handler) http.Handler {
	refuse := correlation.HTTPMiddleware(securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusServiceUnavailable, "server.unavailable", "server", "server is shutting down", true)
	})))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		if c.closing {
			c.mu.Unlock()
			refuse.ServeHTTP(w, r)
			return
		}
		c.active.Add(1)
		c.mu.Unlock()
		defer c.active.Done()

		// Preserve client cancellation and original deadlines during grace.
		// Process shutdown cancels this context only after graceful drain.
		ctx, cancel := context.WithCancel(r.Context())
		stop := context.AfterFunc(c.ctx, cancel)
		defer func() { stop(); cancel() }()
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (c *httpConsumers) closeAdmission() {
	c.mu.Lock()
	c.closing = true
	c.mu.Unlock()
}

func (c *httpConsumers) stop() {
	c.closeAdmission()
	c.cancel()
}

func (c *httpConsumers) wait() { c.active.Wait() }
