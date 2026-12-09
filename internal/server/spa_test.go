// @spec system-http-server
package server

import (
	"bytes"
	"compress/gzip"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/Hanalyx/openwatch/internal/config"
)

// spaFixture is a self-contained in-memory SPA tree. The static-delivery
// tests (gzip, cache, ETag) build their handler from this instead of the
// staged internal/server/spa/ directory, so they assert the same way whether
// the on-disk tree is the Makefile stub, a real `vite build`, or absent.
// assets/app.js is padded past the 256-byte gzip threshold and contains a
// known marker the gzip test decodes and checks for.
func spaFixture() fstest.MapFS {
	// Pad well past the 256-byte gzip threshold so buildAsset's compression
	// path engages; the repeated, highly compressible filler guarantees the
	// gzipped result is smaller than the raw body (buildAsset only keeps gz
	// when it actually shrinks). The leading console.log is the marker the
	// gzip test decodes and checks for.
	js := []byte("console.log(\"OpenWatch SPA fixture\");\n" +
		strings.Repeat("/* compressible padding so the gzip path engages. */\n", 8))
	return fstest.MapFS{
		"index.html":    {Data: []byte("<!doctype html><html><body>OpenWatch</body></html>")},
		"assets/app.js": {Data: js},
	}
}

// SPA serving: the embedded single-page app is returned for non-API routes
// (with an index.html fallback for client-side routing), and unmatched /api/
// paths return 404 rather than the SPA. These tests run against whatever is
// staged in internal/server/spa/ — the lightweight stub in CI, the real
// `vite build` output locally — so they assert structure, not page content.
//
// Subtests are named "system-http-server/AC-NN" so specter maps the test
// result to the acceptance criterion (sync ingests test names, not source
// comments).

func doSPAGet(t *testing.T, path string) *http.Response {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	rec := httptest.NewRecorder()
	newSPAHandler().ServeHTTP(rec, req)
	return rec.Result()
}

// embeddedIndex returns the index.html the binary embeds, which the SPA
// handler serves for / and for client routes.
func embeddedIndex(t *testing.T) []byte {
	t.Helper()
	b, err := fs.ReadFile(spaFiles, "spa/index.html")
	if err != nil {
		t.Fatalf("read embedded spa/index.html: %v", err)
	}
	return b
}

// @ac AC-12
// AC-12: GET / returns 200, a text/html content type and the embedded
// index.html, byte for byte.
func TestSPA_RootServesIndexHTML(t *testing.T) {
	t.Run("system-http-server/AC-12", func(t *testing.T) {
		resp := doSPAGet(t, "/")
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET / status = %d, want 200", resp.StatusCode)
		}
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
			t.Errorf("GET / Content-Type is not text/html")
		}
		body, _ := io.ReadAll(resp.Body)
		if !bytes.Equal(body, embeddedIndex(t)) {
			t.Errorf("GET / body is not the embedded index.html")
		}
	})
}

// @ac AC-13
// AC-13: a non-API path that is no file (a client-side route) returns 200
// and the embedded index.html, so deep links and reloads resolve. Two
// named cases.
func TestSPA_ClientRouteFallsBackToIndex(t *testing.T) {
	t.Run("system-http-server/AC-13", func(t *testing.T) {
		index := embeddedIndex(t)
		for _, path := range []string{"/hosts", "/hosts/deep/link"} {
			t.Run(caseName(path), func(t *testing.T) {
				resp := doSPAGet(t, path)
				defer resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("status = %d, want 200 (SPA fallback)", resp.StatusCode)
				}
				if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
					t.Errorf("fallback Content-Type is not text/html")
				}
				body, _ := io.ReadAll(resp.Body)
				if !bytes.Equal(body, index) {
					t.Errorf("fallback body is not the embedded index.html")
				}
			})
		}
	})
}

// @ac AC-14
// AC-14: an unmatched /api/ path returns 404 and not the SPA: the content
// type is not text/html and the body is not index.html. Three named cases.
func TestSPA_UnmatchedAPIPathReturns404(t *testing.T) {
	t.Run("system-http-server/AC-14", func(t *testing.T) {
		index := embeddedIndex(t)
		for _, path := range []string{"/api/v1/definitely-not-a-route", "/api/v2/hosts", "/api/"} {
			t.Run(caseName(path), func(t *testing.T) {
				resp := doSPAGet(t, path)
				defer resp.Body.Close()
				if resp.StatusCode != http.StatusNotFound {
					t.Fatalf("status = %d, want 404", resp.StatusCode)
				}
				if ct := resp.Header.Get("Content-Type"); strings.HasPrefix(ct, "text/html") {
					t.Errorf("unmatched /api/ path served text/html: must not serve the SPA")
				}
				body, _ := io.ReadAll(resp.Body)
				if bytes.Equal(body, index) {
					t.Errorf("unmatched /api/ path served index.html")
				}
			})
		}
	})
}

// @ac AC-15
// AC-15: a compressible asset is gzip-encoded, with Vary: Accept-Encoding
// and a body that decodes to the original exactly, when and only when the
// request accepts gzip. Three named cases.
func TestSPA_GzipWhenAccepted(t *testing.T) {
	t.Run("system-http-server/AC-15", func(t *testing.T) {
		fixture := spaFixture()
		original := fixture["assets/app.js"].Data
		h := newSPAHandlerFS(fixture)

		cases := []struct {
			name, acceptEncoding string
			gzipped              bool
		}{
			{"accepts_gzip", "gzip, deflate, br", true},
			{"no_accept_encoding", "", false},
			{"accepts_br_only", "br", false},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodGet, "/assets/app.js", nil)
				if c.acceptEncoding != "" {
					req.Header.Set("Accept-Encoding", c.acceptEncoding)
				}
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				resp := rec.Result()
				defer resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("status = %d, want 200", resp.StatusCode)
				}
				body, _ := io.ReadAll(resp.Body)
				if !c.gzipped {
					if resp.Header.Get("Content-Encoding") != "" {
						t.Errorf("Content-Encoding is set; want identity")
					}
					if !bytes.Equal(body, original) {
						t.Errorf("identity body is not the original asset")
					}
					return
				}
				if resp.Header.Get("Content-Encoding") != "gzip" {
					t.Fatalf("Content-Encoding is not gzip")
				}
				if v := resp.Header.Get("Vary"); !strings.Contains(v, "Accept-Encoding") {
					t.Errorf("Vary does not name Accept-Encoding")
				}
				gr, err := gzip.NewReader(bytes.NewReader(body))
				if err != nil {
					t.Fatalf("body is not valid gzip")
				}
				dec, err := io.ReadAll(gr)
				if err != nil {
					t.Fatalf("gzip body does not decode")
				}
				if !bytes.Equal(dec, original) {
					t.Errorf("decoded gzip body is not the original asset")
				}
			})
		}
	})
}

// @ac AC-16
// AC-16: a content-hashed asset under assets/ is served with Cache-Control
// immutable and max-age=31536000 and an ETag; index.html is served with
// Cache-Control no-cache, so a new deploy is seen at once. Two named cases.
func TestSPA_CacheHeaders(t *testing.T) {
	t.Run("system-http-server/AC-16", func(t *testing.T) {
		h := newSPAHandlerFS(spaFixture())

		t.Run("hashed_asset", func(t *testing.T) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/assets/app.js", nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			dirs := cacheDirectives(rec.Header().Get("Cache-Control"))
			if !dirs["immutable"] || !dirs["max-age=31536000"] {
				t.Errorf("asset Cache-Control lacks immutable or max-age=31536000")
			}
			if !strongETag.MatchString(rec.Header().Get("ETag")) {
				t.Errorf("asset ETag is missing or not a quoted strong tag")
			}
		})
		t.Run("index_html", func(t *testing.T) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			if got := rec.Header().Get("Cache-Control"); got != "no-cache" {
				t.Errorf("index.html Cache-Control is not no-cache")
			}
		})
	})
}

// @ac AC-27
// AC-27: a GET whose If-None-Match matches the resource's ETag returns 304
// with no body, for a hashed asset and for index.html, so a non-immutable
// response revalidates. A non-matching tag gets the full 200.
func TestSPA_ConditionalGetReturns304(t *testing.T) {
	t.Run("system-http-server/AC-27", func(t *testing.T) {
		h := newSPAHandlerFS(spaFixture())
		for _, c := range []struct{ name, path string }{
			{"hashed_asset", "/assets/app.js"},
			{"index_html", "/"},
		} {
			t.Run(c.name, func(t *testing.T) {
				first := httptest.NewRecorder()
				h.ServeHTTP(first, httptest.NewRequest(http.MethodGet, c.path, nil))
				etag := first.Header().Get("ETag")
				if first.Code != http.StatusOK || etag == "" {
					t.Fatalf("first GET: status %d, ETag present %t; want 200 with an ETag", first.Code, etag != "")
				}

				req := httptest.NewRequest(http.MethodGet, c.path, nil)
				req.Header.Set("If-None-Match", etag)
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code != http.StatusNotModified {
					t.Errorf("matching If-None-Match: status = %d, want 304", rec.Code)
				}
				if rec.Body.Len() != 0 {
					t.Errorf("the 304 has a body of %d bytes, want none", rec.Body.Len())
				}

				// Control: a tag that does not match gets the full response.
				req = httptest.NewRequest(http.MethodGet, c.path, nil)
				req.Header.Set("If-None-Match", `"0000000000000000"`)
				rec = httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK || rec.Body.Len() == 0 {
					t.Errorf("non-matching If-None-Match: status = %d with %d body bytes, want 200 with the body", rec.Code, rec.Body.Len())
				}
			})
		}
	})
}

// caseName turns a request path into a subtest name without slashes.
func caseName(path string) string {
	return strings.ReplaceAll(strings.Trim(path, "/"), "/", "_")
}

// strongETag matches a quoted, non-empty strong entity tag.
var strongETag = regexp.MustCompile(`^"[^"]+"$`)

// cacheDirectives splits a Cache-Control value into its directives.
func cacheDirectives(v string) map[string]bool {
	out := map[string]bool{}
	for _, d := range strings.Split(v, ",") {
		if d = strings.TrimSpace(d); d != "" {
			out[strings.ToLower(d)] = true
		}
	}
	return out
}

// @ac AC-17
// AC-17: every response from the router New builds carries the security
// headers: HSTS with max-age of at least a year and includeSubDomains,
// nosniff, X-Frame-Options DENY, Referrer-Policy no-referrer, and a CSP
// that denies framing. The app CSP restricts default-src to 'self' and
// allows no inline script; the /docs CSP relaxes script and style to
// 'unsafe-inline' for Swagger UI. Three named cases, one of them an error.
func TestSecurityHeaders(t *testing.T) {
	t.Run("system-http-server/AC-17", func(t *testing.T) {
		s := New(config.Defaults(), nil)

		cases := []struct {
			name, path string
			docs       bool
		}{
			{"spa_route", "/dashboard", false},
			{"unmatched_api_path", "/api/v1/definitely-not-a-route", false},
			{"docs", "/docs", true},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				rec := httptest.NewRecorder()
				s.router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, c.path, nil))
				hd := rec.Header()

				hsts := cacheDirectives(strings.ReplaceAll(hd.Get("Strict-Transport-Security"), ";", ","))
				maxAge := -1
				for d := range hsts {
					if v, ok := strings.CutPrefix(d, "max-age="); ok {
						maxAge, _ = strconv.Atoi(v)
					}
				}
				if maxAge < 31536000 || !hsts["includesubdomains"] {
					t.Errorf("Strict-Transport-Security lacks max-age of at least 31536000 or includeSubDomains")
				}
				if hd.Get("X-Content-Type-Options") != "nosniff" {
					t.Errorf("X-Content-Type-Options is not nosniff")
				}
				if hd.Get("X-Frame-Options") != "DENY" {
					t.Errorf("X-Frame-Options is not DENY")
				}
				if hd.Get("Referrer-Policy") != "no-referrer" {
					t.Errorf("Referrer-Policy is not no-referrer")
				}

				csp := cspDirectives(hd.Get("Content-Security-Policy"))
				if got := csp["frame-ancestors"]; len(got) != 1 || got[0] != "'none'" {
					t.Errorf("CSP frame-ancestors is not exactly 'none'")
				}
				if got := csp["default-src"]; len(got) != 1 || got[0] != "'self'" {
					t.Errorf("CSP default-src is not exactly 'self'")
				}
				inline := func(name string) bool {
					for _, v := range csp[name] {
						if v == "'unsafe-inline'" {
							return true
						}
					}
					return false
				}
				if _, ok := csp["script-src"]; !ok {
					t.Errorf("CSP has no script-src")
				}
				if c.docs {
					if !inline("script-src") || !inline("style-src") {
						t.Errorf("/docs CSP does not relax script-src and style-src to 'unsafe-inline'")
					}
				} else if inline("script-src") {
					t.Errorf("app CSP allows inline scripts")
				}
			})
		}
	})
}

// cspDirectives splits a Content-Security-Policy into directive name and
// source list.
func cspDirectives(v string) map[string][]string {
	out := map[string][]string{}
	for _, d := range strings.Split(v, ";") {
		f := strings.Fields(d)
		if len(f) > 0 {
			out[strings.ToLower(f[0])] = f[1:]
		}
	}
	return out
}
