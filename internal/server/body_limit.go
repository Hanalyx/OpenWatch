package server

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"strconv"
)

// maxRequestBodyBytes is the request body limit for every route. Every
// request body api/openapi.yaml declares is application/json and none needs
// more than 1 MiB, so one limit serves them all. Spec system-http-server
// C-17; CP bugs/OW-OW-178.
const maxRequestBodyBytes int64 = 1 << 20

// limitRequestBody bounds every request body before any later middleware or
// handler reads it. A declared Content-Length over the limit is refused
// without reading. Any other body is read through http.MaxBytesReader, at
// most limit+1 bytes, and refused once it passes the limit, which covers a
// chunked body. A body within the limit is handed on in memory, so the
// handler never runs for an over-limit request and the idempotency
// middleware's read is bounded too. Mounted after correlation and the
// security headers, which read no body, so the 413 carries both.
func limitRequestBody(limit int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.ContentLength > limit {
				writeBodyTooLarge(w, limit)
				return
			}
			if r.Body == nil || r.Body == http.NoBody {
				next.ServeHTTP(w, r)
				return
			}
			var buf bytes.Buffer
			if r.ContentLength > 0 {
				buf.Grow(int(r.ContentLength))
			}
			_, err := buf.ReadFrom(http.MaxBytesReader(w, r.Body, limit))
			if err != nil {
				var tooLarge *http.MaxBytesError
				if errors.As(err, &tooLarge) {
					writeBodyTooLarge(w, limit)
					return
				}
				writeError(w, http.StatusBadRequest, "validation.invalid_body", "client",
					"the request body could not be read", false)
				return
			}
			_ = r.Body.Close()
			r.Body = io.NopCloser(bytes.NewReader(buf.Bytes()))
			next.ServeHTTP(w, r)
		})
	}
}

// writeBodyTooLarge is the 413 envelope for an over-limit body
// (api/error_codes.yaml validation.body_too_large).
func writeBodyTooLarge(w http.ResponseWriter, limit int64) {
	writeErrorWithDetail(w, http.StatusRequestEntityTooLarge, "validation.body_too_large", "client",
		"the request body exceeds the "+strconv.FormatInt(limit, 10)+"-byte limit", false,
		map[string]any{"max_bytes": limit})
}
