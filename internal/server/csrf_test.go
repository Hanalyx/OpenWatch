// @spec system-http-server
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"testing"

	"github.com/Hanalyx/openwatch/internal/auth"
	"github.com/Hanalyx/openwatch/internal/identity"
	"github.com/Hanalyx/openwatch/internal/users"
)

// rawDo sends req as is. doReq would attach a matching CSRF pair to a
// cookie-authenticated unsafe request, which these tests must control.
func rawDo(t *testing.T, req *http.Request) (*http.Response, []byte) {
	t.Helper()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s: %s", requestRoute(req.Method, req.URL.String()), requestFailure(err))
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, raw
}

// echoRequest builds a POST /api/v1/diagnostics:echo with an
// Idempotency-Key and a correlation id, and no CSRF header.
func echoRequest(t *testing.T, url, message, key, corr string) *http.Request {
	t.Helper()
	bs, _ := json.Marshal(map[string]string{"message": message})
	req, err := http.NewRequest(http.MethodPost, url+"/api/v1/diagnostics:echo", bytes.NewReader(bs))
	if err != nil {
		t.Fatalf("build the echo request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", key)
	req.Header.Set("X-Correlation-Id", corr)
	return req
}

// @ac AC-19
// AC-19: a cookie-authenticated unsafe request whose X-CSRF-Token is
// missing or does not match the XSRF-TOKEN cookie gets 403 with the
// envelope, code authz.csrf_invalid, and the handler never runs. Three
// named cases.
func TestCSRF_Enforcement(t *testing.T) {
	t.Run("system-http-server/AC-19", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		session := roleCookies[auth.RoleViewer]

		cases := []struct {
			name, cookie, header string
		}{
			{"header_missing", "ac19-token", ""},
			{"header_mismatched", "ac19-token", "ac19-other"},
			{"cookie_missing", "", "ac19-token"},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				corr := "ac19-" + c.name
				req := echoRequest(t, url, "ac19 "+c.name, corr, corr)
				req.AddCookie(session)
				if c.cookie != "" {
					req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: c.cookie})
				}
				if c.header != "" {
					req.Header.Set(csrfHeaderName, c.header)
				}
				resp, raw := rawDo(t, req)
				if resp.StatusCode != http.StatusForbidden {
					t.Fatalf("status = %d, want 403; got %s", resp.StatusCode, bodySummary(raw))
				}
				checkErrorEnvelope(t, "body", raw)
				e := jsonObject(t, "body.error", jsonObject(t, "body", raw)["error"])
				wantValue(t, "error", e, "code", "authz.csrf_invalid")
				wantValue(t, "error", e, "fault", "client")
				wantValue(t, "error", e, "retryable", false)
				if rows := auditRowsFor(t, pool, corr, "integration.plugin.executed"); len(rows) != 0 {
					t.Errorf("integration.plugin.executed rows = %d, want 0: the handler ran", len(rows))
				}
			})
		}
	})
}

// @ac AC-29
// AC-29: the same request with an X-CSRF-Token that matches the
// XSRF-TOKEN cookie reaches the handler: 200, the echoed message, and one
// audit event.
func TestCSRF_MatchingTokenProceeds(t *testing.T) {
	t.Run("system-http-server/AC-29", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		const corr, message = "ac29-matching", "ac29 matching pair"
		req := echoRequest(t, url, message, corr, corr)
		req.AddCookie(roleCookies[auth.RoleViewer])
		req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: "ac29-token"})
		req.Header.Set(csrfHeaderName, "ac29-token")
		resp, raw := rawDo(t, req)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200; got %s", resp.StatusCode, bodySummary(raw))
		}
		wantValue(t, "body", jsonObject(t, "body", raw), "echoed", message)
		if rows := auditRowsFor(t, pool, corr, "integration.plugin.executed"); len(rows) != 1 {
			t.Errorf("integration.plugin.executed rows = %d, want 1", len(rows))
		}
	})
}

// @ac AC-30
// AC-30: three unsafe requests without any X-CSRF-Token pass the CSRF
// middleware and reach their handlers: one with no session cookie, one
// with a Bearer token beside the session cookie, and one to an
// /api/v1/auth/ path with the session cookie. Each gets its handler's own
// status, never authz.csrf_invalid.
func TestCSRF_Exemptions(t *testing.T) {
	t.Run("system-http-server/AC-30", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		usrSvc := users.NewService(pool, nil)
		u := seedAuthUser(t, usrSvc, "ac30-viewer", false)
		if err := usrSvc.AssignRole(context.Background(), u.ID, "viewer", nil); err != nil {
			t.Fatalf("assign viewer role: %v", err)
		}
		lr := login(t, url, map[string]string{"username": u.Username, "password": u.Password})
		lraw, _ := io.ReadAll(lr.Body)
		lr.Body.Close()
		if lr.StatusCode != http.StatusOK {
			t.Fatalf("login status = %d, want 200", lr.StatusCode)
		}
		access := jsonString(t, "login body", jsonObject(t, "login body", lraw), "access_token")
		var session, refresh *http.Cookie
		for _, c := range lr.Cookies() {
			switch c.Name {
			case identity.SessionCookieName:
				session = c
			case identity.RefreshCookieName:
				refresh = c
			}
		}
		if session == nil {
			t.Fatal("login set no session cookie")
		}

		check := func(t *testing.T, resp *http.Response, raw []byte, want int, wantCode string) {
			t.Helper()
			if resp.StatusCode != want {
				t.Fatalf("status = %d, want %d; got %s", resp.StatusCode, want, bodySummary(raw))
			}
			if wantCode != "" {
				if code := checkErrorEnvelope(t, "body", raw); code != wantCode {
					t.Errorf("error.code is not %s", wantCode)
				}
			}
		}

		t.Run("no_session_cookie", func(t *testing.T) {
			resp, raw := rawDo(t, echoRequest(t, url, "ac30 anonymous", "ac30-anonymous", "ac30-anonymous"))
			check(t, resp, raw, http.StatusUnauthorized, "auth.required")
		})
		t.Run("bearer_token", func(t *testing.T) {
			req := echoRequest(t, url, "ac30 bearer", "ac30-bearer", "ac30-bearer")
			req.AddCookie(session)
			req.Header.Set("Authorization", "Bearer "+access)
			resp, raw := rawDo(t, req)
			check(t, resp, raw, http.StatusOK, "")
			wantValue(t, "body", jsonObject(t, "body", raw), "echoed", "ac30 bearer")
		})
		// refresh-cookie has no double-submit check of its own, so it shows
		// the middleware's exemption. Logout checks the pair itself
		// (system-auth-identity C-42), so it would not.
		t.Run("auth_path", func(t *testing.T) {
			if refresh == nil {
				t.Fatal("login set no refresh cookie")
			}
			req, _ := http.NewRequest(http.MethodPost, url+"/api/v1/auth/refresh-cookie", nil)
			req.AddCookie(session)
			req.AddCookie(refresh)
			resp, raw := rawDo(t, req)
			check(t, resp, raw, http.StatusOK, "")
		})
	})
}

// xsrfValue is the form of an issued XSRF-TOKEN: 32 random bytes in hex.
var xsrfValue = regexp.MustCompile(`^[0-9a-f]{64}$`)

// @ac AC-31
// AC-31: a successful login, and a cookie refresh, each Set-Cookie an
// XSRF-TOKEN that JavaScript can read: not HttpOnly, Secure, SameSite Lax,
// Path /, and 64 hex digits. Two named cases.
func TestCSRF_CookieIssued(t *testing.T) {
	t.Run("system-http-server/AC-31", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		u := seedAuthUser(t, users.NewService(pool, nil), "ac31-signin", false)

		wantXSRF := func(t *testing.T, cs []*http.Cookie) {
			t.Helper()
			var x *http.Cookie
			for _, c := range cs {
				if c.Name == csrfCookieName {
					x = c
				}
			}
			if x == nil {
				t.Fatalf("no XSRF-TOKEN cookie set; got %s", cookieSummary(cs))
			}
			if !xsrfValue.MatchString(x.Value) {
				t.Error("XSRF-TOKEN is not 64 hex digits")
			}
			if x.HttpOnly {
				t.Error("XSRF-TOKEN is HttpOnly; the SPA cannot read it")
			}
			if !x.Secure {
				t.Error("XSRF-TOKEN is not Secure")
			}
			if x.SameSite != http.SameSiteLaxMode {
				t.Error("XSRF-TOKEN is not SameSite Lax")
			}
			if x.Path != "/" {
				t.Error("XSRF-TOKEN Path is not /")
			}
		}

		lr := login(t, url, map[string]string{"username": u.Username, "password": u.Password})
		lr.Body.Close()
		if lr.StatusCode != http.StatusOK {
			t.Fatalf("login status = %d, want 200", lr.StatusCode)
		}
		t.Run("login", func(t *testing.T) { wantXSRF(t, lr.Cookies()) })

		t.Run("refresh_cookie", func(t *testing.T) {
			var refresh *http.Cookie
			for _, c := range lr.Cookies() {
				if c.Name == identity.RefreshCookieName {
					refresh = c
				}
			}
			if refresh == nil {
				t.Fatal("login set no refresh cookie")
			}
			req, _ := http.NewRequest(http.MethodPost, url+"/api/v1/auth/refresh-cookie", nil)
			req.AddCookie(refresh)
			resp, raw := rawDo(t, req)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("refresh-cookie status = %d, want 200; got %s", resp.StatusCode, bodySummary(raw))
			}
			wantXSRF(t, resp.Cookies())
		})
	})
}
