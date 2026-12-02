// @spec api-auth
//
// Auth HTTP integration tests against an httptest server with the
// full middleware chain (correlation → identity binder → idempotency →
// handler). Skipped without OPENWATCH_TEST_DSN.

package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/auth"
	"github.com/Hanalyx/openwatch/internal/identity"
	"github.com/Hanalyx/openwatch/internal/server/api"
	"github.com/Hanalyx/openwatch/internal/users"
	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"
)

// authTestUser seeds a fresh user via the users service and returns
// the user + plaintext password (so login tests can present it).
type authTestUser struct {
	ID       uuid.UUID
	Username string
	Email    string
	Password string
}

// seedAuthUser creates a user. The adminPolicy flag selects which
// password-strength policy is applied at creation; pass true when the
// caller's test will assign the admin role to mirror production.
func seedAuthUser(t *testing.T, svc *users.Service, username string, adminPolicy bool) authTestUser {
	t.Helper()
	return seedAuthUserEmail(t, svc, username, username+"@example.com", adminPolicy)
}

// seedAuthUserEmail is seedAuthUser with an explicit email, for a test that
// must tell the stored email apart from one derived from the username.
func seedAuthUserEmail(t *testing.T, svc *users.Service, username, email string, adminPolicy bool) authTestUser {
	t.Helper()
	pw := "test-passphrase-strong-zZ-" + username
	u, err := svc.CreateUser(context.Background(), users.CreateParams{
		Username:    username,
		Email:       email,
		Password:    pw,
		AdminPolicy: adminPolicy,
	})
	if err != nil {
		t.Fatalf("seedAuthUser %s: %v", username, err)
	}
	return authTestUser{
		ID:       u.ID,
		Username: u.Username,
		Email:    u.Email,
		Password: pw,
	}
}

// login posts to /auth/login with the supplied body and returns the
// raw response. Tests check status + body shape.
func login(t *testing.T, url string, body any) *http.Response {
	t.Helper()
	bs, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", url+"/api/v1/auth/login", bytes.NewReader(bs))
	req.Header.Set("Content-Type", "application/json")
	return doReq(t, req)
}

// @ac AC-01
// AC-01: Valid login (no MFA) returns 200 + access + refresh + cookie + audit.
func TestAuthLogin_HappyPath(t *testing.T) {
	t.Run("api-auth/AC-01", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		usrSvc := users.NewService(pool, nil)
		u := seedAuthUser(t, usrSvc, "ac01", false)
		_ = usrSvc.AssignRole(context.Background(), u.ID, "viewer", nil)

		resp := login(t, url, map[string]string{
			"username": u.Username, "password": u.Password,
		})
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("status = %d, want 200; got %s", resp.StatusCode, bodySummary(b))
		}
		var got struct {
			AccessToken  string `json:"access_token"`
			RefreshToken string `json:"refresh_token"`
			User         struct {
				Username string `json:"username"`
			} `json:"user"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&got)
		if got.AccessToken == "" || got.RefreshToken == "" {
			t.Errorf("tokens missing")
		}
		if got.User.Username != u.Username {
			t.Errorf("user.username is not the signed-in account's username %q", u.Username)
		}
		// Cookie set.
		var found bool
		for _, c := range resp.Cookies() {
			if c.Name == identity.SessionCookieName {
				found = true
				if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode {
					t.Errorf("cookie attrs HttpOnly=%v Secure=%v SameSite=%v", c.HttpOnly, c.Secure, c.SameSite)
				}
			}
		}
		if !found {
			t.Error("openwatch_session cookie not set")
		}
	})
}

// @ac AC-02
// AC-02: a wrong password for an existing, active user without MFA returns
// 401 with error.code auth.invalid_credentials, and records exactly one
// auth.login.failure with detail.reason wrong_password.
func TestAuthLogin_WrongPassword(t *testing.T) {
	t.Run("api-auth/AC-02", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		usrSvc := users.NewService(pool, nil)
		u := seedAuthUser(t, usrSvc, "ac02", false)
		const sent = "not-the-ac02-password" // pragma: allowlist secret
		if sent == u.Password {
			t.Fatal("fixture: the sent password must differ from the stored one")
		}

		corr := "ac02-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:24]
		bs, _ := json.Marshal(map[string]string{"username": u.Username, "password": sent})
		req, _ := http.NewRequest("POST", url+"/api/v1/auth/login", bytes.NewReader(bs))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Correlation-Id", corr)
		resp := doReq(t, req)
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		// Failure messages give the status, the field and the JSON type
		// found, never a value: a login that wrongly succeeds returns
		// tokens, and a wrong value can nest one.
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401; got %s", resp.StatusCode, bodySummary(raw))
		}
		// Exact key lookup: a struct would match "Error" as well as "error".
		top := jsonObject(t, "body", raw)
		if _, ok := top["error"]; !ok {
			t.Fatalf("body has no \"error\" key; got %s", bodySummary(raw))
		}
		e := jsonObject(t, "body.error", top["error"])
		jsonString(t, "error", e, "human_message")
		wantValue(t, "error", e, "code", "auth.invalid_credentials")
		wantValue(t, "error", e, "fault", "client")
		wantValue(t, "error", e, "retryable", false)

		// auditRowsFor waits until the row count for this request settles.
		if rows := auditRowsFor(t, pool, corr, "auth.login.failure"); len(rows) != 1 {
			t.Fatalf("auth.login.failure rows = %d, want 1", len(rows))
		}
		var reason string
		if err := pool.QueryRow(context.Background(),
			`SELECT COALESCE(detail->>'reason', '') FROM audit_events
			 WHERE correlation_id = $1 AND action = 'auth.login.failure'`, corr).Scan(&reason); err != nil {
			t.Fatalf("read audit detail: %v", err)
		}
		if reason != "wrong_password" {
			t.Errorf("auth.login.failure detail.reason is not wrong_password")
		}
	})
}

// @ac AC-03
// AC-03: Unknown username → same response shape as wrong password (no oracle).
func TestAuthLogin_UnknownUsername(t *testing.T) {
	t.Run("api-auth/AC-03", func(t *testing.T) {
		url, _ := freshAPIServer(t)
		resp := login(t, url, map[string]string{
			"username": "does-not-exist", "password": "anything",
		})
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("status = %d", resp.StatusCode)
		}
		b, _ := io.ReadAll(resp.Body)
		if !strings.Contains(string(b), "auth.invalid_credentials") {
			t.Errorf("body lacks auth.invalid_credentials; got %s", bodySummary(b))
		}
	})
}

// @ac AC-04
// AC-04: MFA enrolled + missing otp → 401 auth.mfa_required.
func TestAuthLogin_MFARequired(t *testing.T) {
	t.Run("api-auth/AC-04", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		usrSvc := users.NewService(pool, nil)
		u := seedAuthUser(t, usrSvc, "ac04", false)
		_, err := identity.EnrollMFA(context.Background(), pool, u.ID, u.Username)
		if err != nil {
			t.Fatalf("EnrollMFA: %v", err)
		}
		// Mark the enrollment verified — only a verified secret gates login.
		// EnrollMFA alone leaves last_verified_at NULL (see AC-13).
		if _, err := pool.Exec(context.Background(),
			`UPDATE auth_mfa_secrets SET last_verified_at = now() WHERE user_id = $1`, u.ID); err != nil {
			t.Fatalf("mark verified: %v", err)
		}
		resp := login(t, url, map[string]string{
			"username": u.Username, "password": u.Password,
		})
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("status = %d", resp.StatusCode)
		}
		b, _ := io.ReadAll(resp.Body)
		if !strings.Contains(string(b), "auth.mfa_required") {
			t.Errorf("body lacks auth.mfa_required; got %s", bodySummary(b))
		}
	})
}

// @ac AC-13
// AC-13: an unverified MFA enrollment (secret written by EnrollMFA but never
// confirmed via VerifyMFA, so last_verified_at IS NULL) must NOT require an OTP
// at sign-in — the user logs in normally (200) and can re-attempt enrollment.
// Regression guard for the lockout where a begun-but-abandoned enrollment
// stranded the user behind an OTP they could not produce.
func TestAuthLogin_UnverifiedMFA_DoesNotGate(t *testing.T) {
	t.Run("api-auth/AC-13", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		usrSvc := users.NewService(pool, nil)
		u := seedAuthUser(t, usrSvc, "ac12", false)
		// Begin enrollment only — no VerifyMFA, so last_verified_at stays NULL.
		if _, err := identity.EnrollMFA(context.Background(), pool, u.ID, u.Username); err != nil {
			t.Fatalf("EnrollMFA: %v", err)
		}
		resp := login(t, url, map[string]string{
			"username": u.Username, "password": u.Password,
		})
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("status = %d (want 200; unverified enrollment must not gate login); got %s", resp.StatusCode, bodySummary(b))
		}
	})
}

// @ac AC-05
// AC-05: Valid creds + valid otp → 200.
func TestAuthLogin_MFASucceeds(t *testing.T) {
	t.Run("api-auth/AC-05", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		usrSvc := users.NewService(pool, nil)
		u := seedAuthUser(t, usrSvc, "ac05", false)
		// EnrollMFA returns the otpauth URI; pull the secret out so we
		// can generate a current OTP without needing a real authenticator app.
		uri, err := identity.EnrollMFA(context.Background(), pool, u.ID, u.Username)
		if err != nil {
			t.Fatalf("EnrollMFA: %v", err)
		}
		// Mark verified so the secret gates login (only verified MFA does; AC-13).
		if _, err := pool.Exec(context.Background(),
			`UPDATE auth_mfa_secrets SET last_verified_at = now() WHERE user_id = $1`, u.ID); err != nil {
			t.Fatalf("mark verified: %v", err)
		}
		secret := otpSecretFromURI(t, uri)
		otp, _ := totp.GenerateCode(secret, time.Now().UTC())
		resp := login(t, url, map[string]any{
			"username": u.Username, "password": u.Password, "otp": otp,
		})
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("status = %d, want 200; got %s", resp.StatusCode, bodySummary(b))
		}
	})
}

// @ac AC-06
// AC-06: Valid creds + WRONG otp → 401 auth.mfa_invalid.
func TestAuthLogin_MFAInvalid(t *testing.T) {
	t.Run("api-auth/AC-06", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		usrSvc := users.NewService(pool, nil)
		u := seedAuthUser(t, usrSvc, "ac06", false)
		_, _ = identity.EnrollMFA(context.Background(), pool, u.ID, u.Username)
		// Mark verified so the secret gates login (only verified MFA does; AC-13).
		if _, err := pool.Exec(context.Background(),
			`UPDATE auth_mfa_secrets SET last_verified_at = now() WHERE user_id = $1`, u.ID); err != nil {
			t.Fatalf("mark verified: %v", err)
		}
		resp := login(t, url, map[string]any{
			"username": u.Username, "password": u.Password, "otp": "000000",
		})
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("status = %d", resp.StatusCode)
		}
		b, _ := io.ReadAll(resp.Body)
		if !strings.Contains(string(b), "auth.mfa_invalid") {
			t.Errorf("body lacks auth.mfa_invalid; got %s", bodySummary(b))
		}
	})
}

// @ac AC-07
// AC-07: Logout revokes the session; subsequent /auth/me returns 401.
func TestAuthLogout_RevokesSession(t *testing.T) {
	t.Run("api-auth/AC-07", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		usrSvc := users.NewService(pool, nil)
		u := seedAuthUser(t, usrSvc, "ac07", false)
		_ = usrSvc.AssignRole(context.Background(), u.ID, "viewer", nil)

		// Login → get cookie.
		resp := login(t, url, map[string]string{"username": u.Username, "password": u.Password})
		cookie := pickSessionCookie(resp)
		resp.Body.Close()
		if cookie == nil {
			t.Fatal("no session cookie")
		}

		// /auth/me with cookie → 200.
		req, _ := http.NewRequest("GET", url+"/api/v1/auth/me", nil)
		req.AddCookie(cookie)
		resp = doReq(t, req)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("pre-logout me status = %d", resp.StatusCode)
		}

		// Logout with cookie.
		req, _ = http.NewRequest("POST", url+"/api/v1/auth/logout", nil)
		req.AddCookie(cookie)
		resp = doReq(t, req)
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("logout status = %d", resp.StatusCode)
		}

		// /auth/me with same cookie now → 401 (session revoked).
		req, _ = http.NewRequest("GET", url+"/api/v1/auth/me", nil)
		req.AddCookie(cookie)
		resp = doReq(t, req)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("post-logout me status = %d, want 401", resp.StatusCode)
		}
	})
}

// @ac AC-14
// AC-14: PATCH /auth/me applies a partial self-profile update and returns
// the updated identity; changing email to one another active user already
// holds returns 409. /auth/* is CSRF-exempt, so the cookie alone authorizes.
func TestAuthPatchMe_UpdatesProfileAndEmailConflict(t *testing.T) {
	t.Run("api-auth/AC-14", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		usrSvc := users.NewService(pool, nil)
		u := seedAuthUser(t, usrSvc, "ac14", false)
		_ = usrSvc.AssignRole(context.Background(), u.ID, "viewer", nil)
		other := seedAuthUser(t, usrSvc, "ac14other", false)

		resp := login(t, url, map[string]string{"username": u.Username, "password": u.Password})
		cookie := pickSessionCookie(resp)
		resp.Body.Close()
		if cookie == nil {
			t.Fatal("no session cookie")
		}

		// Partial profile update → 200 with the new fields echoed, email intact.
		body, _ := json.Marshal(map[string]any{"full_name": "AC Fourteen", "job_title": "SecOps", "timezone": "UTC"})
		req, _ := http.NewRequest("PATCH", url+"/api/v1/auth/me", bytes.NewReader(body))
		req.AddCookie(cookie)
		req.Header.Set("Content-Type", "application/json")
		resp = doReq(t, req)
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			t.Fatalf("patch status = %d, want 200", resp.StatusCode)
		}
		var me struct {
			FullName string `json:"full_name"`
			JobTitle string `json:"job_title"`
			Email    string `json:"email"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&me)
		resp.Body.Close()
		if me.FullName != "AC Fourteen" || me.JobTitle != "SecOps" {
			t.Errorf("profile not updated: full_name or job_title is not the value sent")
		}
		if me.Email != u.Email {
			t.Errorf("email is not the account's stored email %q; it changed or is missing", u.Email)
		}

		// Email collision with the other active user → 409.
		body, _ = json.Marshal(map[string]any{"email": other.Email})
		req, _ = http.NewRequest("PATCH", url+"/api/v1/auth/me", bytes.NewReader(body))
		req.AddCookie(cookie)
		req.Header.Set("Content-Type", "application/json")
		resp = doReq(t, req)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusConflict {
			t.Errorf("email-conflict status = %d, want 409", resp.StatusCode)
		}
	})
}

// postRefresh sends POST /auth/refresh with the given refresh token and
// returns the status and raw body.
func postRefresh(t *testing.T, url, token string) (int, []byte) {
	t.Helper()
	bs, _ := json.Marshal(map[string]string{"refresh_token": token})
	req, _ := http.NewRequest("POST", url+"/api/v1/auth/refresh", bytes.NewReader(bs))
	req.Header.Set("Content-Type", "application/json")
	resp := doReq(t, req)
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

// The helpers below never print a value the server sent: an auth
// response can hold access and refresh tokens, a wrong value can nest
// one, and a failure message is saved in logs. They print the field name
// and the JSON type found instead.

// jsonKind names the JSON type of a decoded value.
func jsonKind(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case string:
		return "a string"
	case bool:
		return "a boolean"
	case float64:
		return "a number"
	case map[string]any:
		return "an object"
	case []any:
		return "an array"
	}
	return "an unknown type"
}

// wantValue fails unless obj[key] is exactly want, a string or a boolean.
func wantValue(t *testing.T, what string, obj map[string]json.RawMessage, key string, want any) {
	t.Helper()
	var v any
	raw, ok := obj[key]
	if !ok || json.Unmarshal(raw, &v) != nil {
		t.Errorf("%s.%s is missing", what, key)
		return
	}
	if v == want {
		return
	}
	if jsonKind(v) == jsonKind(want) {
		t.Errorf("%s.%s is %s other than the promised %v", what, key, jsonKind(v), want)
		return
	}
	t.Errorf("%s.%s is %s, want %s (%v)", what, key, jsonKind(v), jsonKind(want), want)
}

// jsonObject decodes raw as a JSON object, keyed exactly. A struct would
// match keys without regard to case.
func jsonObject(t *testing.T, what string, raw []byte) map[string]json.RawMessage {
	t.Helper()
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		t.Fatalf("%s is not a JSON object", what)
	}
	return obj
}

// jsonString returns obj[key] when it is a JSON string. Decoding into a
// plain Go string would accept JSON null as "", so the type is checked.
func jsonString(t *testing.T, what string, obj map[string]json.RawMessage, key string) string {
	t.Helper()
	var v any
	if raw, ok := obj[key]; !ok || json.Unmarshal(raw, &v) != nil {
		t.Fatalf("%s.%s is missing", what, key)
	}
	s, ok := v.(string)
	if !ok {
		t.Fatalf("%s.%s is %s, want a string", what, key, jsonKind(v))
	}
	return s
}

// stringFields decodes a JSON object with exact key matching and returns
// the named fields, failing the test if any is missing or not a string.
func stringFields(t *testing.T, what string, raw []byte, keys ...string) map[string]string {
	t.Helper()
	obj := jsonObject(t, what, raw)
	out := map[string]string{}
	for _, k := range keys {
		out[k] = jsonString(t, what, obj, k)
	}
	return out
}

// checkErrorEnvelope checks raw against ErrorEnvelope: an "error" object
// whose code and human_message are strings, whose fault is a declared
// value, and whose retryable is a boolean. It returns error.code.
func checkErrorEnvelope(t *testing.T, what string, raw []byte) string {
	t.Helper()
	top := jsonObject(t, what, raw)
	if _, ok := top["error"]; !ok {
		t.Fatalf("%s has no \"error\" key", what)
	}
	e := jsonObject(t, what+".error", top["error"])
	code := jsonString(t, what+".error", e, "code")
	jsonString(t, what+".error", e, "human_message")
	if f := jsonString(t, what+".error", e, "fault"); !api.ErrorEnvelopeErrorFault(f).Valid() {
		t.Errorf("%s.error.fault is a string ErrorEnvelope does not declare", what)
	}
	var r any
	_ = json.Unmarshal(e["retryable"], &r)
	if _, ok := r.(bool); !ok {
		t.Errorf("%s.error.retryable is %s, want a boolean", what, jsonKind(r))
	}
	return code
}

// bodySummary describes a body for a failure message by its shape only:
// whether it is a JSON object, and whether it has an "error" key.
func bodySummary(raw []byte) string {
	var top map[string]json.RawMessage
	if json.Unmarshal(raw, &top) != nil || top == nil {
		return "a body that is not a JSON object"
	}
	if _, ok := top["error"]; ok {
		return "an object with an \"error\" key"
	}
	return "an object without an \"error\" key"
}

// @ac AC-08
// AC-08: a refresh with the login's refresh token returns a new access and
// refresh token and the profile of the account that supplied the token,
// marks the presented token as rotated to the new one, and leaves the
// presented token unusable for a later refresh.
func TestAuthRefresh_Rotates(t *testing.T) {
	t.Run("api-auth/AC-08", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		usrSvc := users.NewService(pool, nil)
		// inputs.cases: two accounts with different roles. Each email is
		// unrelated to its username, so a handler that derives one from the
		// other fails. Both accounts sign in before either refreshes, so a
		// handler that answers with a fixed profile or role, or with the
		// latest sign-in, fails at least one case.
		cases := []struct{ name, username, email, role string }{
			{"viewer", "ac08", "rotation.owner@example.org", "viewer"},
			{"ops_lead", "ac08lead", "night.shift@example.net", "ops_lead"},
		}
		accounts := make([]authTestUser, len(cases))
		logins := make([]map[string]string, len(cases))
		for i, tc := range cases {
			u := seedAuthUserEmail(t, usrSvc, tc.username, tc.email, false)
			if err := usrSvc.AssignRole(context.Background(), u.ID, auth.RoleID(tc.role), nil); err != nil {
				t.Fatalf("assign role %s: %v", tc.role, err)
			}
			resp := login(t, url, map[string]string{"username": u.Username, "password": u.Password})
			raw, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("%s login status = %d, want 200; got %s", tc.name, resp.StatusCode, bodySummary(raw))
			}
			accounts[i] = u
			logins[i] = stringFields(t, tc.name+" login", raw, "access_token", "refresh_token")
		}
		for i, tc := range cases {
			u, lg := accounts[i], logins[i]
			t.Run(tc.name, func(t *testing.T) {
				status, raw := postRefresh(t, url, lg["refresh_token"])
				if status != http.StatusOK {
					t.Fatalf("refresh status = %d, want 200; got %s", status, bodySummary(raw))
				}
				// AuthLoginResponse requires access_token, refresh_token and
				// user, and user (AuthMeResponse) requires id (a UUID),
				// username, email and role. Each must be a JSON string; null
				// is not one.
				got := stringFields(t, "body", raw, "access_token", "refresh_token")
				top := jsonObject(t, "body", raw)
				if _, ok := top["user"]; !ok {
					t.Fatal("body has no \"user\" key")
				}
				// body.user identifies the account that supplied the token:
				// id ({generated: users.id}, bound at seeding), username,
				// email and role, each referenced from the case's account.
				user := stringFields(t, "body.user", top["user"], "id", "username", "email", "role")
				for field, want := range map[string]string{
					"id":       u.ID.String(),
					"username": tc.username,
					"email":    tc.email,
					"role":     tc.role,
				} {
					if user[field] != want {
						t.Errorf("body.user.%s is not the rotated account's %s", field, field)
					}
				}
				for _, k := range []string{"access_token", "refresh_token"} {
					if got[k] == "" {
						t.Errorf("%s is empty", k)
					}
					if got[k] == lg[k] {
						t.Errorf("%s is the login's %s, want a new one", k, k)
					}
				}
				// The new access token must be one the server would accept
				// for this account: signed by the server's key, for this user
				// and role. The verifier's error can quote a token header, so
				// only its kind is reported.
				claims, err := identity.VerifyJWT(got["access_token"])
				if errors.Is(err, identity.ErrJWTExpired) {
					t.Fatal("new access_token does not verify: expired")
				} else if err != nil {
					t.Fatal("new access_token does not verify: invalid")
				}
				if claims.Subject != u.ID.String() {
					t.Error("new access_token subject is not the rotated account")
				}
				if claims.Role != tc.role {
					t.Errorf("new access_token role is not %s", tc.role)
				}

				// State of the presented token, read before the follow-up
				// call, which marks reuse and revokes the user's credentials
				// (AC-09).
				var (
					rotatedTo     *uuid.UUID
					newRow        uuid.UUID
					revoked, reus bool
				)
				oldHash := sha256.Sum256([]byte(lg["refresh_token"]))
				newHash := sha256.Sum256([]byte(got["refresh_token"]))
				if err := pool.QueryRow(context.Background(),
					`SELECT rotated_to_id, revoked_at IS NOT NULL, reuse_detected_at IS NOT NULL
					 FROM refresh_tokens WHERE token_hash = $1`, oldHash[:]).Scan(&rotatedTo, &revoked, &reus); err != nil {
					t.Fatalf("read presented token: %v", err)
				}
				if err := pool.QueryRow(context.Background(),
					`SELECT id FROM refresh_tokens WHERE token_hash = $1`, newHash[:]).Scan(&newRow); err != nil {
					t.Fatalf("read new token row: %v", err)
				}
				if rotatedTo == nil || *rotatedTo != newRow {
					t.Errorf("presented token rotated_to = %v, want the new token's row %s", rotatedTo, newRow)
				}
				if revoked {
					t.Error("presented token is revoked, want rotated only")
				}
				if reus {
					t.Error("presented token is marked reused after one refresh")
				}

				// Then: the presented token no longer refreshes.
				status, raw = postRefresh(t, url, lg["refresh_token"])
				if status != http.StatusUnauthorized {
					t.Fatalf("second refresh with the presented token: status = %d, want 401; got %s", status, bodySummary(raw))
				}
				checkErrorEnvelope(t, "second refresh body", raw)
			})
		}
	})
}

// @ac AC-09
// AC-09: Reused refresh token → 401 auth.refresh_reused; cascade revoke.
func TestAuthRefresh_ReuseCascadeRevokes(t *testing.T) {
	t.Run("api-auth/AC-09", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		usrSvc := users.NewService(pool, nil)
		u := seedAuthUser(t, usrSvc, "ac09", false)
		_ = usrSvc.AssignRole(context.Background(), u.ID, "viewer", nil)

		resp := login(t, url, map[string]string{"username": u.Username, "password": u.Password})
		var loginResp struct {
			RefreshToken string `json:"refresh_token"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&loginResp)
		resp.Body.Close()

		// Consume once.
		bs, _ := json.Marshal(map[string]string{"refresh_token": loginResp.RefreshToken})
		req, _ := http.NewRequest("POST", url+"/api/v1/auth/refresh", bytes.NewReader(bs))
		req.Header.Set("Content-Type", "application/json")
		resp = doReq(t, req)
		resp.Body.Close()

		// Consume again — reuse.
		bs, _ = json.Marshal(map[string]string{"refresh_token": loginResp.RefreshToken})
		req, _ = http.NewRequest("POST", url+"/api/v1/auth/refresh", bytes.NewReader(bs))
		req.Header.Set("Content-Type", "application/json")
		resp = doReq(t, req)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("reuse status = %d, want 401", resp.StatusCode)
		}
		b, _ := io.ReadAll(resp.Body)
		if !strings.Contains(string(b), "auth.refresh_reused") {
			t.Errorf("body lacks auth.refresh_reused; got %s", bodySummary(b))
		}
		// Cascade: every active session for the user is revoked.
		var active int64
		_ = pool.QueryRow(context.Background(),
			`SELECT count(*) FROM sessions WHERE user_id = $1 AND revoked_at IS NULL`,
			u.ID,
		).Scan(&active)
		if active != 0 {
			t.Errorf("active sessions after reuse = %d, want 0", active)
		}
	})
}

// @ac AC-10
// AC-10: GET /auth/me with the caller's session cookie returns 200 with the
// caller's own id, username, email and role, and no is_admin field. The admin
// case matters most for is_admin: admin status must come from the role.
func TestAuthMe_ReturnsCallerIdentity(t *testing.T) {
	t.Run("api-auth/AC-10", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		usrSvc := users.NewService(pool, nil)
		// Each email is unrelated to its username, so a handler that
		// derives the email from the username fails.
		cases := []struct {
			name, username, email, role string
			adminPolicy                 bool
		}{
			{"auditor", "ac10", "audit.desk@example.net", "auditor", false},
			{"admin", "ac10admin", "admin.contact@example.org", "admin", true},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				u := seedAuthUserEmail(t, usrSvc, tc.username, tc.email, tc.adminPolicy)
				if err := usrSvc.AssignRole(context.Background(), u.ID, auth.RoleID(tc.role), nil); err != nil {
					t.Fatalf("assign role %s: %v", tc.role, err)
				}
				resp := login(t, url, map[string]string{"username": u.Username, "password": u.Password})
				cookie := pickSessionCookie(resp)
				resp.Body.Close()
				if cookie == nil {
					t.Fatal("login set no session cookie")
				}
				req, _ := http.NewRequest("GET", url+"/api/v1/auth/me", nil)
				req.AddCookie(cookie)
				resp = doReq(t, req)
				defer resp.Body.Close()
				raw, _ := io.ReadAll(resp.Body)
				// The profile holds the email, and a wrong value can nest
				// anything, so failures give the field and the JSON type
				// found, never a value the server sent.
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("status = %d, want 200; got %s", resp.StatusCode, bodySummary(raw))
				}
				// Exact key lookup: a struct would match keys without regard
				// to case.
				got := jsonObject(t, "body", raw)
				// id is {generated: users.id} in the spec: bound here from
				// the user the seed created.
				want := map[string]string{
					"id":       u.ID.String(),
					"username": tc.username,
					"email":    tc.email,
					"role":     tc.role,
				}
				for field, v := range want {
					wantValue(t, "body", got, field, v)
				}
				if _, ok := got["is_admin"]; ok {
					t.Error("body has an is_admin field; admin status must come from role")
				}
			})
		}
	})
}

// @ac AC-16
// AC-16: GET /auth/me with no session cookie and no Authorization header
// returns 401 with the canonical error envelope and error.code auth.required.
func TestAuthMe_AnonymousIsRefused(t *testing.T) {
	t.Run("api-auth/AC-16", func(t *testing.T) {
		url, _ := freshAPIServer(t)
		resp := doGet(t, url+"/api/v1/auth/me")
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		// Failures give the status, the field and the JSON type found,
		// never a value the server sent: a wrong value can nest anything.
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401; got %s", resp.StatusCode, bodySummary(raw))
		}
		// The canonical envelope (ErrorEnvelope): an "error" object holding
		// every field the schema requires, each of its declared type. The
		// schema allows other keys and an empty human_message, and AC-16
		// promises neither, so this test does not reject them.
		// Exact key lookup: encoding/json matches struct field names without
		// regard to case, so a struct would accept a body keyed "Error" and
		// let a later "Error": null replace "error".
		top := jsonObject(t, "body", raw)
		if _, ok := top["error"]; !ok {
			t.Fatalf("body has no \"error\" key; got %s", bodySummary(raw))
		}
		e := jsonObject(t, "body.error", top["error"])
		jsonString(t, "error", e, "human_message")
		wantValue(t, "error", e, "code", "auth.required")
		wantValue(t, "error", e, "fault", "client")
		wantValue(t, "error", e, "retryable", false)
	})
}

// @ac AC-11
// AC-11: POST /auth/mfa:enroll returns a provisioning URI.
func TestAuthMFA_Enroll(t *testing.T) {
	t.Run("api-auth/AC-11", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		usrSvc := users.NewService(pool, nil)
		u := seedAuthUser(t, usrSvc, "ac11", false)
		_ = usrSvc.AssignRole(context.Background(), u.ID, "viewer", nil)

		resp := login(t, url, map[string]string{"username": u.Username, "password": u.Password})
		cookie := pickSessionCookie(resp)
		resp.Body.Close()

		req, _ := http.NewRequest("POST", url+"/api/v1/auth/mfa:enroll", nil)
		req.AddCookie(cookie)
		resp = doReq(t, req)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("enroll status = %d, want 200; got %s", resp.StatusCode, bodySummary(b))
		}
		var got struct {
			ProvisioningURI string `json:"provisioning_uri"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&got)
		if !strings.HasPrefix(got.ProvisioningURI, "otpauth://totp/") {
			t.Errorf("provisioning_uri does not start with otpauth://totp/")
		}
	})
}

// @ac AC-12
// AC-12: Password change validates current pw, applies new pw, emits audit;
// wrong current pw → 401.
func TestAuthPasswordChange(t *testing.T) {
	t.Run("api-auth/AC-12", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		usrSvc := users.NewService(pool, nil)
		u := seedAuthUser(t, usrSvc, "ac12", false)
		_ = usrSvc.AssignRole(context.Background(), u.ID, "viewer", nil)

		resp := login(t, url, map[string]string{"username": u.Username, "password": u.Password})
		cookie := pickSessionCookie(resp)
		resp.Body.Close()

		// Wrong current_password → 401.
		bs, _ := json.Marshal(map[string]string{
			"current_password": "wrong-pw",
			"new_password":     "new-passphrase-strong-zZ",
		})
		req, _ := http.NewRequest("POST", url+"/api/v1/auth/password:change", bytes.NewReader(bs))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookie)
		resp = doReq(t, req)
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("wrong-cur status = %d, want 401", resp.StatusCode)
		}

		// Right current_password → 204 + new password works.
		newPW := "new-passphrase-strong-zZ"
		bs, _ = json.Marshal(map[string]string{
			"current_password": u.Password,
			"new_password":     newPW,
		})
		req, _ = http.NewRequest("POST", url+"/api/v1/auth/password:change", bytes.NewReader(bs))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookie)
		resp = doReq(t, req)
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("change status = %d, want 204", resp.StatusCode)
		}
		// Verify new password works for fresh login.
		resp = login(t, url, map[string]string{"username": u.Username, "password": newPW})
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("login with new pw status = %d", resp.StatusCode)
		}
	})
}

// pickSessionCookie returns the openwatch_session cookie from a response,
// or nil if not present.
func pickSessionCookie(resp *http.Response) *http.Cookie {
	for _, c := range resp.Cookies() {
		if c.Name == identity.SessionCookieName {
			return c
		}
	}
	return nil
}

// pickRefreshCookie returns the openwatch_refresh cookie from a
// response, or nil if not present.
func pickRefreshCookie(resp *http.Response) *http.Cookie {
	for _, c := range resp.Cookies() {
		if c.Name == identity.RefreshCookieName {
			return c
		}
	}
	return nil
}

// @spec system-auth-identity
// @ac AC-22
// AC-22: Login Set-Cookies openwatch_refresh (HttpOnly + Secure +
// SameSite=Lax + Path=/ + MaxAge ≈ 7d) carrying the same refresh
// presentation token returned in the response body.
func TestAuthLogin_SetsRefreshCookie(t *testing.T) {
	t.Run("system-auth-identity/AC-22", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		usrSvc := users.NewService(pool, nil)
		u := seedAuthUser(t, usrSvc, "ac22", false)
		_ = usrSvc.AssignRole(context.Background(), u.ID, "viewer", nil)

		resp := login(t, url, map[string]string{"username": u.Username, "password": u.Password})
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("login status = %d, want 200; got %s", resp.StatusCode, bodySummary(b))
		}
		var body struct {
			RefreshToken string `json:"refresh_token"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&body)

		rc := pickRefreshCookie(resp)
		if rc == nil {
			t.Fatal("openwatch_refresh cookie not set on login")
		}
		if !rc.HttpOnly {
			t.Error("refresh cookie HttpOnly = false")
		}
		if !rc.Secure {
			t.Error("refresh cookie Secure = false")
		}
		if rc.SameSite != http.SameSiteLaxMode {
			t.Errorf("refresh cookie SameSite = %v, want Lax", rc.SameSite)
		}
		if rc.Path != "/" {
			t.Errorf("refresh cookie Path is not /")
		}
		// ~7 days; allow ±5s clock skew. Browsers floor sub-second values so an
		// exact match isn't required, just being in the right ballpark.
		want := int(identity.RefreshTokenWindow.Seconds())
		if rc.MaxAge < want-5 || rc.MaxAge > want+5 {
			t.Errorf("refresh cookie MaxAge = %d, want ~%d (7d)", rc.MaxAge, want)
		}
		if rc.Value != body.RefreshToken {
			t.Errorf("refresh cookie value differs from body.refresh_token (empty cookie: %t, empty body token: %t)", rc.Value == "", body.RefreshToken == "")
		}
	})
}

// @spec system-auth-identity
// @ac AC-23
// AC-23: POST /auth/refresh-cookie consumes the refresh cookie, rotates
// the refresh token, mints a new session, Set-Cookies both, and returns
// 200 with the identity body.
func TestAuthRefreshCookie_Rotates(t *testing.T) {
	t.Run("system-auth-identity/AC-23", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		usrSvc := users.NewService(pool, nil)
		u := seedAuthUser(t, usrSvc, "ac23", false)
		_ = usrSvc.AssignRole(context.Background(), u.ID, "viewer", nil)

		// Login.
		resp := login(t, url, map[string]string{"username": u.Username, "password": u.Password})
		sessCookie := pickSessionCookie(resp)
		refrCookie := pickRefreshCookie(resp)
		resp.Body.Close()
		if sessCookie == nil || refrCookie == nil {
			t.Fatal("login did not set both cookies")
		}

		// Call refresh-cookie with the refresh cookie present.
		req, _ := http.NewRequest("POST", url+"/api/v1/auth/refresh-cookie", nil)
		req.AddCookie(refrCookie)
		// Include the (possibly stale) session cookie too — production
		// browsers present whatever they hold.
		req.AddCookie(sessCookie)
		resp = doReq(t, req)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("refresh-cookie status = %d, want 200; got %s", resp.StatusCode, bodySummary(b))
		}

		newSess := pickSessionCookie(resp)
		newRefr := pickRefreshCookie(resp)
		if newSess == nil {
			t.Error("refresh-cookie did not Set-Cookie a new openwatch_session")
		}
		if newRefr == nil {
			t.Error("refresh-cookie did not Set-Cookie a new openwatch_refresh")
		}
		if newSess != nil && newSess.Value == sessCookie.Value {
			t.Error("session cookie value unchanged after refresh")
		}
		if newRefr != nil && newRefr.Value == refrCookie.Value {
			t.Error("refresh cookie value unchanged after refresh — rotation broken")
		}

		// Identity body shape — username present.
		var me struct {
			Username string `json:"username"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&me)
		if me.Username != u.Username {
			t.Errorf("identity body username is not the signed-in account's username %q", u.Username)
		}
	})
}

// @spec system-auth-identity
// @ac AC-23
// AC-23 reject path: no refresh cookie → 401 auth.refresh_invalid +
// both cookies cleared (MaxAge=-1). Browser strips them so a known-bad
// state doesn't keep re-presenting.
func TestAuthRefreshCookie_MissingCookie_Clears(t *testing.T) {
	t.Run("system-auth-identity/AC-23", func(t *testing.T) {
		url, _ := freshAPIServer(t)
		req, _ := http.NewRequest("POST", url+"/api/v1/auth/refresh-cookie", nil)
		resp := doReq(t, req)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("status = %d, want 401", resp.StatusCode)
		}
		b, _ := io.ReadAll(resp.Body)
		if !strings.Contains(string(b), "auth.refresh_invalid") {
			t.Errorf("body lacks auth.refresh_invalid; got %s", bodySummary(b))
		}
		// Both cookies cleared (MaxAge < 0).
		gotSession, gotRefresh := false, false
		for _, c := range resp.Cookies() {
			if c.Name == identity.SessionCookieName && c.MaxAge < 0 {
				gotSession = true
			}
			if c.Name == identity.RefreshCookieName && c.MaxAge < 0 {
				gotRefresh = true
			}
		}
		if !gotSession {
			t.Error("openwatch_session cookie not cleared on rejection")
		}
		if !gotRefresh {
			t.Error("openwatch_refresh cookie not cleared on rejection")
		}
	})
}

// @spec system-auth-identity
// @ac AC-24
// AC-24: Logout clears BOTH cookies (MaxAge=-1) and revokes the
// refresh token row so the value can't be redeemed afterwards.
func TestAuthLogout_ClearsBothCookiesAndRevokesRefresh(t *testing.T) {
	t.Run("system-auth-identity/AC-24", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		usrSvc := users.NewService(pool, nil)
		u := seedAuthUser(t, usrSvc, "ac24", false)
		_ = usrSvc.AssignRole(context.Background(), u.ID, "viewer", nil)

		resp := login(t, url, map[string]string{"username": u.Username, "password": u.Password})
		sessCookie := pickSessionCookie(resp)
		refrCookie := pickRefreshCookie(resp)
		resp.Body.Close()
		if sessCookie == nil || refrCookie == nil {
			t.Fatal("login did not set both cookies")
		}

		// Logout with both cookies.
		req, _ := http.NewRequest("POST", url+"/api/v1/auth/logout", nil)
		req.AddCookie(sessCookie)
		req.AddCookie(refrCookie)
		resp = doReq(t, req)
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("logout status = %d", resp.StatusCode)
		}

		// Both cookies cleared.
		gotSession, gotRefresh := false, false
		for _, c := range resp.Cookies() {
			if c.Name == identity.SessionCookieName && c.MaxAge < 0 {
				gotSession = true
			}
			if c.Name == identity.RefreshCookieName && c.MaxAge < 0 {
				gotRefresh = true
			}
		}
		if !gotSession {
			t.Error("logout did not clear openwatch_session cookie")
		}
		if !gotRefresh {
			t.Error("logout did not clear openwatch_refresh cookie")
		}

		// Calling refresh-cookie with the now-revoked refresh token → 401.
		req, _ = http.NewRequest("POST", url+"/api/v1/auth/refresh-cookie", nil)
		req.AddCookie(refrCookie)
		resp = doReq(t, req)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("refresh-cookie after logout: status = %d, want 401", resp.StatusCode)
		}
	})
}

// otpSecretFromURI parses an otpauth:// provisioning URI and returns
// the embedded shared secret. The authenticator app would do this off
// a QR code; tests do it inline.
func otpSecretFromURI(t *testing.T, uri string) string {
	t.Helper()
	u, err := url.Parse(uri)
	if err != nil {
		t.Fatalf("provisioning URI does not parse")
	}
	s := u.Query().Get("secret")
	if s == "" {
		t.Fatalf("provisioning URI has no secret parameter")
	}
	return s
}
