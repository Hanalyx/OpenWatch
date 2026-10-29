package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// @spec system-http-server
// @ac AC-10
func TestHTTPConsumersAdmissionAndCancel(t *testing.T) {
	t.Run("system-http-server/AC-10", func(t *testing.T) {
		consumers := newHTTPConsumers()
		parent, cancelParent := context.WithTimeout(context.Background(), time.Minute)
		defer cancelParent()
		deadline, _ := parent.Deadline()
		entered := make(chan context.Context, 1)
		finish := make(chan struct{})
		finishOnce := sync.OnceFunc(func() { close(finish) })
		returned := make(chan struct{})
		handler := consumers.wrap(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/" {
				t.Error("late request entered the application handler")
				return
			}
			entered <- r.Context()
			<-finish
		}))
		go func() {
			defer close(returned)
			handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil).WithContext(parent))
		}()
		t.Cleanup(func() { cancelParent(); finishOnce(); consumers.stop(); consumers.wait(); <-returned })
		requestCtx := <-entered
		if got, _ := requestCtx.Deadline(); !got.Equal(deadline) {
			t.Fatal("request tracking changed the caller's deadline")
		}
		consumers.closeAdmission()
		if requestCtx.Err() != nil {
			t.Fatal("closing admission canceled work before its grace")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/late", nil))
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("late request was not refused: %d", w.Code)
		}
		consumers.stop()
		select {
		case <-requestCtx.Done():
		case <-time.After(time.Second):
			t.Fatal("stopping consumers did not cancel request work")
		}
		joined := make(chan struct{})
		go func() { consumers.wait(); close(joined) }()
		select {
		case <-joined:
			t.Fatal("join returned before the handler completed")
		case <-time.After(100 * time.Millisecond):
		}
		finishOnce()
		select {
		case <-joined:
		case <-time.After(time.Second):
			t.Fatal("join did not finish after the handler returned")
		}
	})
}
