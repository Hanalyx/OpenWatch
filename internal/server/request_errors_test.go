// @spec system-http-server
package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Hanalyx/openwatch/internal/auth"
)

// @ac AC-20
// AC-20: the three 4xx responses no handler produces carry the canonical
// envelope with every C-15 field: an unmatched /api/ path (404), a method
// the route does not accept (405), and a parameter that fails to bind
// (400). error.correlation_id is the response's X-Correlation-Id, which is
// the id the request sent. The parameter message names the parameter and
// never repeats the rejected value. Three named cases.
func TestRequestErrors_EnvelopeEverywhere(t *testing.T) {
	t.Run("system-http-server/AC-20", func(t *testing.T) {
		srv, _ := freshAPIServer(t)

		cases := []struct {
			name      string
			req       *http.Request
			corr      string
			status    int
			code      string
			mentions  string
			forbidden string
		}{
			{
				name:   "unmatched_api_path",
				req:    asRole(t, "GET", srv+"/api/v1/definitely-not-a-route", auth.RoleViewer, nil),
				corr:   "ac20-unmatched-api-path",
				status: http.StatusNotFound, code: "request.not_found",
			},
			{
				name:   "method_not_allowed",
				req:    asRole(t, "DELETE", srv+"/api/v1/health", auth.RoleViewer, nil),
				corr:   "ac20-method-not-allowed",
				status: http.StatusMethodNotAllowed, code: "request.method_not_allowed",
			},
			{
				name:   "invalid_parameter",
				req:    asRole(t, "GET", srv+"/api/v1/audit/events?limit=abc", auth.RoleViewer, nil),
				corr:   "ac20-invalid-parameter",
				status: http.StatusBadRequest, code: "request.invalid_parameter",
				mentions: "limit", forbidden: "abc",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				tc.req.Header.Set("X-Correlation-Id", tc.corr)
				resp := doReq(t, tc.req)
				defer resp.Body.Close()
				raw, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatalf("read body: %v", err)
				}
				if resp.StatusCode != tc.status {
					t.Fatalf("status = %d, want %d; got %s", resp.StatusCode, tc.status, bodySummary(raw))
				}
				if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
					t.Errorf("Content-Type is not application/json")
				}
				if resp.Header.Get("X-Correlation-Id") != tc.corr {
					t.Errorf("X-Correlation-Id is not the request's id")
				}
				checkErrorEnvelope(t, "body", raw)
				e := jsonObject(t, "body.error", jsonObject(t, "body", raw)["error"])
				wantValue(t, "error", e, "code", tc.code)
				wantValue(t, "error", e, "fault", "client")
				wantValue(t, "error", e, "retryable", false)
				wantValue(t, "error", e, "correlation_id", tc.corr)
				msg := jsonString(t, "body.error", e, "human_message")
				if tc.mentions != "" && !strings.Contains(msg, tc.mentions) {
					t.Errorf("human_message does not name %q", tc.mentions)
				}
				if tc.forbidden != "" && strings.Contains(string(raw), tc.forbidden) {
					t.Errorf("body echoes the rejected value %q", tc.forbidden)
				}
			})
		}
	})
}

// @ac AC-32
// AC-32: no non-test, non-generated Go file in internal/server calls
// http.Error, so a new plain-text error response cannot be added without
// failing this criterion (C-15).
func TestRequestErrors_NoBareHTTPError(t *testing.T) {
	t.Run("system-http-server/AC-32", func(t *testing.T) {
		files, err := filepath.Glob("*.go")
		if err != nil {
			t.Fatal(err)
		}
		bare := regexp.MustCompile(`\bhttp\.Error\(`)
		scanned := 0
		var offenders []string
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			src, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			scanned++
			if bare.Match(src) {
				offenders = append(offenders, f)
			}
		}
		if scanned == 0 {
			t.Fatal("scanned no source files: the walk read nothing")
		}
		if len(offenders) != 0 {
			t.Errorf("files calling http.Error (use writeError so the response is the envelope, C-15): %s", strings.Join(offenders, ", "))
		}
	})
}

// @ac AC-34
// AC-34: each of internal/server's three envelope writers sets
// error.correlation_id to the response's X-Correlation-Id header, which
// correlation.HTTPMiddleware sets first in the chain, and omits the field
// when that header is empty (a writer reached without the middleware).
// Six named cases: three writers, with and without the header.
func TestRequestErrors_WritersCarryCorrelationID(t *testing.T) {
	t.Run("system-http-server/AC-34", func(t *testing.T) {
		writers := []struct {
			name  string
			write func(w http.ResponseWriter)
		}{
			{"writeError", func(w http.ResponseWriter) {
				writeError(w, http.StatusNotFound, "request.not_found", "client", "no such API route", false)
			}},
			{"writeErrorWithDetail", func(w http.ResponseWriter) {
				writeErrorWithDetail(w, http.StatusRequestEntityTooLarge, "validation.body_too_large", "client", "too large", false, map[string]any{"max_bytes": 1})
			}},
			{"writeErrorDetail", func(w http.ResponseWriter) {
				writeErrorDetail(w, http.StatusBadRequest, "validation.invalid_body", "client", "bad", false, map[string]any{"field": "x"})
			}},
		}
		for _, wr := range writers {
			for _, corr := range []string{"ac34-" + strings.ToLower(wr.name), ""} {
				name := wr.name + "/with_header"
				if corr == "" {
					name = wr.name + "/without_header"
				}
				t.Run(name, func(t *testing.T) {
					rec := httptest.NewRecorder()
					if corr != "" {
						rec.Header().Set("X-Correlation-Id", corr)
					}
					wr.write(rec)
					raw := rec.Body.Bytes()
					checkErrorEnvelope(t, "body", raw)
					e := jsonObject(t, "body.error", jsonObject(t, "body", raw)["error"])
					got, present := e["correlation_id"]
					switch {
					case corr != "":
						wantValue(t, "error", e, "correlation_id", corr)
					case present:
						t.Errorf("error.correlation_id is present (%s) with no X-Correlation-Id header, want it omitted", got)
					}
				})
			}
		}
	})
}
