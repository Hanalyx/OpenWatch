// @spec api-users
//
// Admin user-management endpoint coverage (DSN-gated): reset-password +
// disable/enable. Exercises the full stack — RBAC, real login, and session
// revocation.
//
//	AC-14  TestAPI_AdminResetPassword
//	AC-15  TestAPI_AdminResetOwnPassword
//	AC-16  TestAPI_AdminDisableEnable (disable half)
//	AC-17  TestAPI_AdminDisableEnable (enable half)
//	AC-18  TestAPI_AdminDisableEnable (self-disable guard)
//	AC-19  TestAPI_AdminUserMgmt_NotFoundAndRBAC
//	AC-20  TestAPI_AdminEnable_AuditRecordsTheTransition
package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Hanalyx/openwatch/internal/auth"
	"github.com/Hanalyx/openwatch/internal/identity"
	"github.com/Hanalyx/openwatch/internal/users"
)

// getMe issues GET /auth/me carrying the given session cookie; returns the
// status. Used to prove a session is live (200) or revoked (401).
func getMeWithCookie(t *testing.T, url, cookie string) int {
	t.Helper()
	req, _ := http.NewRequest("GET", url+"/api/v1/auth/me", nil)
	req.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: cookie})
	resp := doReq(t, req)
	resp.Body.Close()
	return resp.StatusCode
}

func sessionCookie(resp *http.Response) string {
	for _, c := range resp.Cookies() {
		if c.Name == identity.SessionCookieName {
			return c.Value
		}
	}
	return ""
}

// @ac AC-14
func TestAPI_AdminResetPassword(t *testing.T) {
	t.Run("api-users/AC-14", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		svc := users.NewService(pool, nil)
		target := seedAuthUser(t, svc, "resettarget", false)
		_ = svc.AssignRole(context.Background(), target.ID, "viewer", nil)
		base := url + "/api/v1/users/" + target.ID.String() + ":reset-password"

		// non-admin (viewer) cannot reset -> 403
		vr := doReq(t, asRole(t, "POST", base, auth.RoleViewer, map[string]any{"new_password": "whatever-strong-9Z"}))
		vr.Body.Close()
		if vr.StatusCode != http.StatusForbidden {
			t.Fatalf("viewer reset = %d, want 403", vr.StatusCode)
		}

		// admin resets to a strong new password -> 204
		newPw := "brand-new-strong-pass-9Z"
		ar := doReq(t, asRole(t, "POST", base, auth.RoleAdmin, map[string]any{"new_password": newPw}))
		ar.Body.Close()
		if ar.StatusCode != http.StatusNoContent {
			t.Fatalf("admin reset = %d, want 204", ar.StatusCode)
		}

		// old password rejected, new password authenticates
		oldResp := login(t, url, map[string]string{"username": target.Username, "password": target.Password})
		oldResp.Body.Close()
		if oldResp.StatusCode != http.StatusUnauthorized {
			t.Errorf("login with old password = %d, want 401", oldResp.StatusCode)
		}
		newResp := login(t, url, map[string]string{"username": target.Username, "password": newPw})
		newResp.Body.Close()
		if newResp.StatusCode != http.StatusOK {
			t.Errorf("login with new password = %d, want 200", newResp.StatusCode)
		}

		// a password that fails policy -> 400, old (new) password still works
		short := doReq(t, asRole(t, "POST", base, auth.RoleAdmin, map[string]any{"new_password": "abc"}))
		short.Body.Close()
		if short.StatusCode != http.StatusBadRequest {
			t.Errorf("too-short reset = %d, want 400", short.StatusCode)
		}
	})
}

// @ac AC-15
func TestAPI_AdminResetOwnPassword(t *testing.T) {
	t.Run("api-users/AC-15", func(t *testing.T) {
		url, _ := freshAPIServer(t)
		adminID := roleUserIDs[auth.RoleAdmin]
		base := url + "/api/v1/users/" + adminID.String() + ":reset-password"

		// admin resets their OWN password without a current password -> 204
		r := doReq(t, asRole(t, "POST", base, auth.RoleAdmin, map[string]any{"new_password": "my-own-fresh-pass-15chars"}))
		r.Body.Close()
		if r.StatusCode != http.StatusNoContent {
			t.Fatalf("admin self-reset = %d, want 204", r.StatusCode)
		}
	})
}

// @ac AC-16
// @ac AC-17
// @ac AC-18
func TestAPI_AdminDisableEnable(t *testing.T) {
	// Shared setup: a viewer target with a live session, used to prove that
	// disable revokes the session. The three ACs run as ORDERED subtests
	// (no t.Parallel), so AC-17's enable observes AC-16's disable. Each AC
	// carries its own api-users/AC-NN token so the coverage gate credits it.
	url, pool := freshAPIServer(t)
	svc := users.NewService(pool, nil)
	target := seedAuthUser(t, svc, "disabletarget", false)
	_ = svc.AssignRole(context.Background(), target.ID, "viewer", nil)

	lr := login(t, url, map[string]string{"username": target.Username, "password": target.Password})
	lr.Body.Close()
	if lr.StatusCode != http.StatusOK {
		t.Fatalf("target login = %d, want 200", lr.StatusCode)
	}
	cookie := sessionCookie(lr)
	if cookie == "" {
		t.Fatal("no session cookie from target login")
	}
	if code := getMeWithCookie(t, url, cookie); code != http.StatusOK {
		t.Fatalf("target /me before disable = %d, want 200", code)
	}
	// A service-account token owned by the same user. Interactive
	// revocation must leave it alone: that lifecycle is separate.
	if _, err := pool.Exec(context.Background(), `
		INSERT INTO api_tokens (name, token_hash, prefix, role_id, created_by)
		VALUES ('ac16-control', $1, 'owk_ac16', 'viewer', $2)`,
		[]byte("ac16-token-hash-not-a-real-secret"), target.ID); err != nil {
		t.Fatalf("seed api token: %v", err)
	}

	t.Run("api-users/AC-16", func(t *testing.T) {
		// admin disables target -> 200, disabled_at set
		dr := doReq(t, asRole(t, "POST", url+"/api/v1/users/"+target.ID.String()+":disable", auth.RoleAdmin, nil))
		dr.Body.Close()
		if dr.StatusCode != http.StatusOK {
			t.Fatalf("disable = %d, want 200", dr.StatusCode)
		}
		// existing session revoked + login now blocked
		if code := getMeWithCookie(t, url, cookie); code != http.StatusUnauthorized {
			t.Errorf("target /me after disable = %d, want 401 (session revoked)", code)
		}
		blocked := login(t, url, map[string]string{"username": target.Username, "password": target.Password})
		blocked.Body.Close()
		if blocked.StatusCode != http.StatusUnauthorized {
			t.Errorf("disabled login = %d, want 401", blocked.StatusCode)
		}
		// C-07 widened in 1.3.0: the refresh FAMILY is revoked too.
		// Revoking sessions alone left a live refresh token that could
		// mint a working session for a locked-out account (bugs/OW-069).
		var refreshLive, tokensLive int
		if err := pool.QueryRow(context.Background(), `
			SELECT (SELECT count(*) FROM refresh_tokens WHERE user_id = $1 AND revoked_at IS NULL),
			       (SELECT count(*) FROM api_tokens WHERE created_by = $1 AND revoked_at IS NULL)`,
			target.ID).Scan(&refreshLive, &tokensLive); err != nil {
			t.Fatalf("read credential state: %v", err)
		}
		if refreshLive != 0 {
			t.Errorf("refresh tokens live after disable = %d, want 0", refreshLive)
		}
		if tokensLive != 1 {
			t.Errorf("service-account tokens live after disable = %d, want 1 untouched", tokensLive)
		}
	})

	t.Run("api-users/AC-17", func(t *testing.T) {
		// Credentials that exist while the account is disabled and that no
		// revocation reached. Without these the criterion passes whether or
		// not enable revokes anything, because disable already revoked the
		// login's own session.
		stray := writeStrayCredentials(t, pool, target.ID)

		// enable -> clears disabled_at; the user can authenticate again
		er := doReq(t, asRole(t, "POST", url+"/api/v1/users/"+target.ID.String()+":enable", auth.RoleAdmin, nil))
		er.Body.Close()
		if er.StatusCode != http.StatusOK {
			t.Fatalf("enable = %d, want 200", er.StatusCode)
		}
		// ... but only through a fresh sign-in (C-07, 1.4.0).
		if code := authMe(t, url, stray.sessionCookie); code != http.StatusUnauthorized {
			t.Errorf("pre-enable session cookie after enable = %d, want 401", code)
		}
		if code := authMeBearer(t, url, stray.accessToken); code != http.StatusUnauthorized {
			t.Errorf("pre-enable access token after enable = %d, want 401", code)
		}
		if code, _ := refreshBody(t, url, stray.bodyRefresh); code == http.StatusOK {
			t.Error("pre-enable refresh token rotated after enable")
		}
		reLogin := login(t, url, map[string]string{"username": target.Username, "password": target.Password})
		reLogin.Body.Close()
		if reLogin.StatusCode != http.StatusOK {
			t.Errorf("login after enable = %d, want 200", reLogin.StatusCode)
		}
	})

	t.Run("api-users/AC-18", func(t *testing.T) {
		// admin cannot disable their own account -> 409 cannot_disable_self
		self := doReq(t, asRole(t, "POST", url+"/api/v1/users/"+roleUserIDs[auth.RoleAdmin].String()+":disable", auth.RoleAdmin, nil))
		self.Body.Close()
		if self.StatusCode != http.StatusConflict {
			t.Errorf("self-disable = %d, want 409", self.StatusCode)
		}
	})
}

// @ac AC-19
func TestAPI_AdminUserMgmt_NotFoundAndRBAC(t *testing.T) {
	t.Run("api-users/AC-19", func(t *testing.T) {
		url, _ := freshAPIServer(t)
		ghost := uuid.Must(uuid.NewV7()).String()

		// unknown user -> 404 on all three
		for _, action := range []string{":reset-password", ":disable", ":enable"} {
			body := map[string]any(nil)
			if action == ":reset-password" {
				body = map[string]any{"new_password": "some-strong-pass-9Z"}
			}
			r := doReq(t, asRole(t, "POST", url+"/api/v1/users/"+ghost+action, auth.RoleAdmin, body))
			r.Body.Close()
			if r.StatusCode != http.StatusNotFound {
				t.Errorf("%s unknown user = %d, want 404", action, r.StatusCode)
			}
		}

		// non-admin (security_admin has user:write but NOT admin:user_manage) -> 403
		for _, action := range []string{":reset-password", ":disable", ":enable"} {
			body := map[string]any(nil)
			if action == ":reset-password" {
				body = map[string]any{"new_password": "some-strong-pass-9Z"}
			}
			r := doReq(t, asRole(t, "POST", url+"/api/v1/users/"+ghost+action, auth.RoleSecurityAdmin, body))
			r.Body.Close()
			if r.StatusCode != http.StatusForbidden {
				t.Errorf("%s as security_admin = %d, want 403 (lacks admin:user_manage)", action, r.StatusCode)
			}
		}
	})
}

// auditDetailFor returns the detail of the ONE row with this action that
// the request carrying this correlation id produced. It waits, bounded,
// because the audit writer batches, and fails rather than fall back to
// another request's row.
func auditDetailFor(t *testing.T, pool *pgxpool.Pool, action, correlationID string) map[string]any {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		rows, err := pool.Query(context.Background(),
			`SELECT COALESCE(detail::text, '{}') FROM audit_events WHERE action = $1 AND correlation_id = $2`,
			action, correlationID)
		if err != nil {
			t.Fatalf("read audit: %v", err)
		}
		var details []string
		for rows.Next() {
			var d string
			if err := rows.Scan(&d); err != nil {
				t.Fatalf("scan audit: %v", err)
			}
			details = append(details, d)
		}
		rows.Close()
		if len(details) > 1 {
			t.Fatalf("request %s recorded %d %s rows, want 1", correlationID, len(details), action)
		}
		if len(details) == 1 {
			var m map[string]any
			if err := json.Unmarshal([]byte(details[0]), &m); err != nil {
				t.Fatalf("audit detail did not decode as a JSON object")
			}
			return m
		}
		if time.Now().After(deadline) {
			t.Fatalf("request %s recorded no %s within 10s", correlationID, action)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// @ac AC-20
// AC-20: admin.user.enabled records whether the request changed the
// account, read from the request's own audit row.
func TestAPI_AdminEnable_AuditRecordsTheTransition(t *testing.T) {
	t.Run("api-users/AC-20", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		ctx := context.Background()
		svc := users.NewService(pool, nil)
		for _, tc := range []struct {
			name       string
			disable    bool
			transition bool
			scope      string
		}{
			{"transition", true, true, "interactive"},
			{"already enabled", false, false, "none"},
		} {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				li := loginFresh(t, url, pool, "ac20"+strings.ReplaceAll(tc.name, " ", ""))
				if tc.disable {
					if err := svc.Disable(ctx, li.u.ID); err != nil {
						t.Fatalf("disable: %v", err)
					}
				}
				req := asRole(t, "POST", url+"/api/v1/users/"+li.u.ID.String()+":enable", auth.RoleAdmin, nil)
				cid := "ac20-" + strings.ReplaceAll(uuid.NewString(), "-", "")
				req.Header.Set("X-Correlation-Id", cid)
				resp := doReq(t, req)
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("enable = %d, want 200", resp.StatusCode)
				}
				for _, c := range resp.Cookies() {
					if c.Name == identity.SessionCookieName || c.Name == identity.RefreshCookieName {
						t.Errorf("enable set a credential cookie %q", c.Name)
					}
				}
				d := auditDetailFor(t, pool, "admin.user.enabled", cid)
				if d["transition"] != tc.transition || d["revocation_scope"] != tc.scope {
					t.Errorf("audit detail: transition matches %t, revocation_scope matches %t; want %v, %q",
						d["transition"] == tc.transition, d["revocation_scope"] == tc.scope, tc.transition, tc.scope)
				}
				if d["target_user_id"] != li.u.ID.String() {
					t.Errorf("audit target_user_id is not the account's id %s", li.u.ID)
				}
				if !tc.disable && authMe(t, url, li.sessionCookie) != http.StatusOK {
					t.Error("a no-op enable signed the user out")
				}
			})
		}
	})
}
