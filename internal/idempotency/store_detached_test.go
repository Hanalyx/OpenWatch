// @spec system-idempotency
//
// AC traceability:
//   AC-16  TestIdempotency_StoreSurvivesClientCancel

package idempotency

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// scanEnqueuer is shaped like POST /api/v1/hosts/{id}/scans on main, the
// route whose repeat is unbounded: each call enqueues one scan and answers
// 202 with a ScanRunQueued body carrying that scan's own ID. It then cancels
// the request's own context, the way a client disconnect does once the
// enqueue has committed. The middleware's store runs after this returns.
type scanEnqueuer struct {
	enqueued atomic.Int64
	cancel   context.CancelFunc
}

func (h *scanEnqueuer) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	n := h.enqueued.Add(1)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_, _ = fmt.Fprintf(w, `{"scan_id":"00000000-0000-4000-8000-%012d","status":"queued","queued_at":"2026-12-11T00:00:00Z"}`, n)
	if h.cancel != nil {
		h.cancel()
	}
}

const (
	scanPath      = "/api/v1/hosts/6f1c2b9e-0000-4000-8000-000000000001/scans"
	firstScanBody = `{"scan_id":"00000000-0000-4000-8000-000000000001","status":"queued","queued_at":"2026-12-11T00:00:00Z"}`
)

// @ac AC-16
func TestIdempotency_StoreSurvivesClientCancel(t *testing.T) {
	t.Run("system-idempotency/AC-16", func(t *testing.T) {
		pool := freshPool(t)
		h := &scanEnqueuer{}
		mw := Middleware(pool)(h)

		req := postAs("actor-a", scanPath, "", "key-cancel")
		ctx, cancel := context.WithCancel(req.Context())
		t.Cleanup(cancel)
		h.cancel = cancel
		req = req.WithContext(ctx)

		rec1 := httptest.NewRecorder()
		mw.ServeHTTP(rec1, req)
		if rec1.Code != http.StatusAccepted {
			t.Fatalf("first call status = %d, want 202", rec1.Code)
		}
		if ctx.Err() == nil {
			t.Fatal("the request context was not cancelled; the test proves nothing")
		}

		row, ok := readRow(t, pool, "actor-a", "key-cancel")
		if !ok {
			t.Fatal("no idempotency record after the client went away; a retry would enqueue a second scan")
		}
		if row.Status != http.StatusAccepted {
			t.Errorf("stored status = %d, want 202", row.Status)
		}
		if want := wantHash(http.MethodPost, scanPath, "", ""); row.Hash != want {
			t.Errorf("stored request_hash does not match the request")
		}

		h.cancel = nil
		rec2 := httptest.NewRecorder()
		mw.ServeHTTP(rec2, postAs("actor-a", scanPath, "", "key-cancel"))
		if n := h.enqueued.Load(); n != 1 {
			t.Errorf("scans enqueued = %d, want 1: the retry enqueued a second scan", n)
		}
		if rec2.Code != http.StatusAccepted {
			t.Errorf("retry status = %d, want the replayed 202", rec2.Code)
		}
		jsonEqual(t, rec2.Body.Bytes(), []byte(firstScanBody))
	})
}
