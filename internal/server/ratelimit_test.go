// @spec system-http-server
package server

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"testing"
	"time"
)

// @ac AC-18
// AC-18: the limiter allows up to its limit and denies the limit+1th for the
// same key; a different key is independent. (The end-to-end login 429 is
// asserted by TestRateLimitAuth_LoginReturns429.)
func TestRateLimiter_AllowsThenDenies(t *testing.T) {
	t.Run("system-http-server/AC-18", func(t *testing.T) {
		rl := newRateLimiter(3, time.Minute)
		for i := 1; i <= 3; i++ {
			if !rl.allow("ip-a") {
				t.Fatalf("attempt %d denied, want allowed (within limit)", i)
			}
		}
		if rl.allow("ip-a") {
			t.Error("limit+1 attempt allowed, want denied")
		}
		if !rl.allow("ip-b") {
			t.Error("a different key was denied; keys must be independent")
		}
	})
}

// @ac AC-28
// AC-28: once a client IP has spent its 20 authentication attempts in a
// minute, the next POST to /api/v1/auth/login or /api/v1/auth/mfa:verify
// gets 429 with a Retry-After of 1 to 60 seconds and the envelope (fault
// client, retryable true), and the credential check does not run. The
// budget is keyed on the connection, so a new X-Forwarded-For on every
// attempt does not reset it. Three named cases, each on a fresh server.
func TestRateLimitAuth_LoginReturns429(t *testing.T) {
	t.Run("system-http-server/AC-28", func(t *testing.T) {
		cases := []struct {
			name, path, body string
			rotateXFF        bool
			login            bool
		}{
			{"login_same_ip", "/api/v1/auth/login", `{"username":"nobody-ratelimit","password":"whatever1234"}`, false, true},
			{"login_rotating_x_forwarded_for", "/api/v1/auth/login", `{"username":"nobody-ratelimit","password":"whatever1234"}`, true, true},
			{"mfa_verify_same_ip", "/api/v1/auth/mfa:verify", `{"challenge_token":"ac28-not-a-token","code":"000000"}`, false, false},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				url, pool := freshAPIServer(t)
				send := func(i int) (*http.Response, []byte, string) {
					t.Helper()
					corr := fmt.Sprintf("ac28-%s-%d", c.name, i)
					req, _ := http.NewRequest(http.MethodPost, url+c.path, bytes.NewReader([]byte(c.body)))
					req.Header.Set("Content-Type", "application/json")
					req.Header.Set("X-Correlation-Id", corr)
					if c.rotateXFF {
						req.Header.Set("X-Forwarded-For", fmt.Sprintf("203.0.113.%d", i))
					}
					resp := doReq(t, req)
					raw, _ := io.ReadAll(resp.Body)
					resp.Body.Close()
					return resp, raw, corr
				}
				var lastCorr string
				for i := 1; i <= authRateLimitPerMinute; i++ {
					resp, _, corr := send(i)
					if resp.StatusCode == http.StatusTooManyRequests {
						t.Fatalf("attempt %d of %d got 429; the budget is %d", i, authRateLimitPerMinute, authRateLimitPerMinute)
					}
					lastCorr = corr
				}
				resp, raw, corr := send(authRateLimitPerMinute + 1)
				if resp.StatusCode != http.StatusTooManyRequests {
					t.Fatalf("attempt %d status = %d, want 429; got %s", authRateLimitPerMinute+1, resp.StatusCode, bodySummary(raw))
				}
				secs, err := strconv.Atoi(resp.Header.Get("Retry-After"))
				if err != nil || secs < 1 || secs > 60 {
					t.Errorf("Retry-After is not a whole number of seconds from 1 to 60")
				}
				checkErrorEnvelope(t, "body", raw)
				e := jsonObject(t, "body.error", jsonObject(t, "body", raw)["error"])
				wantValue(t, "error", e, "fault", "client")
				wantValue(t, "error", e, "retryable", true)
				if c.login {
					if rows := auditRowsFor(t, pool, corr, "auth.login.failure"); len(rows) != 0 {
						t.Errorf("auth.login.failure rows for the 429 = %d, want 0: the credential check ran", len(rows))
					}
					// Control: the last attempt inside the budget ran the
					// check and was audited, so the zero above can fail.
					if rows := auditRowsFor(t, pool, lastCorr, "auth.login.failure"); len(rows) != 1 {
						t.Errorf("auth.login.failure rows for attempt %d = %d, want 1", authRateLimitPerMinute, len(rows))
					}
				}
			})
		}
	})
}
