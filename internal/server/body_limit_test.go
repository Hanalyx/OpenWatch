// @spec system-http-server

package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/Hanalyx/openwatch/internal/auth"
	"github.com/Hanalyx/openwatch/internal/users"
	"github.com/jackc/pgx/v5/pgxpool"
	"gopkg.in/yaml.v3"
)

// bodyLimitBytes is C-17's limit as the criteria state it. The tests use
// their own constant, not the implementation's, so changing the limit in
// the code alone fails them.
const bodyLimitBytes = 1048576

// bodyLimitCase is one named case from inputs.cases: how the body is sent
// and how long it is.
type bodyLimitCase struct {
	name      string
	chunked   bool
	bodyBytes int
	corr      string
	key       string
	message   string
}

// lengthHidingReader hides the reader's length from net/http, so a request
// built on it has no Content-Length and is sent chunked.
type lengthHidingReader struct{ io.Reader }

// sendBody posts body to url+path. A chunked case sends it with
// Transfer-Encoding chunked and no Content-Length; any other declares its
// length. It returns the response and up to 64 KiB of its body.
func sendBody(t *testing.T, url, path string, body []byte, chunked bool, header http.Header) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url+path, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	if chunked {
		req.Body = io.NopCloser(lengthHidingReader{bytes.NewReader(body)})
		req.ContentLength = -1
		req.TransferEncoding = []string{"chunked"}
	} else if req.ContentLength != int64(len(body)) {
		t.Fatalf("fixture: Content-Length %d, want %d", req.ContentLength, len(body))
	}
	req.Header.Set("Content-Type", "application/json")
	for k, vs := range header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	resp := doReq(t, req)
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return resp, raw
}

// paddedLoginBody is a login request of exactly size bytes: the account's
// credentials and a padding field filled to size.
func paddedLoginBody(t *testing.T, username, password string, size int) []byte {
	t.Helper()
	u, _ := json.Marshal(username)
	p, _ := json.Marshal(password)
	head := `{"username":` + string(u) + `,"password":` + string(p) + `,"padding":"`
	tail := `"}`
	fill := size - len(head) - len(tail)
	if fill < 0 {
		t.Fatalf("fixture: size %d is shorter than the login fields", size)
	}
	b := append([]byte(head), bytes.Repeat([]byte("a"), fill)...)
	b = append(b, tail...)
	if len(b) != size || !json.Valid(b) {
		t.Fatalf("fixture: login body is %d bytes (want %d), valid JSON %v", len(b), size, json.Valid(b))
	}
	return b
}

// paddedEchoBody is an echo request of exactly size bytes: leading JSON
// white space, then {"message":...}. The message is last, so a body cut
// short anywhere no longer decodes to it.
func paddedEchoBody(t *testing.T, message string, size int) []byte {
	t.Helper()
	obj, _ := json.Marshal(map[string]string{"message": message})
	fill := size - len(obj)
	if fill < 0 {
		t.Fatalf("fixture: size %d is shorter than the echo object", size)
	}
	b := append(bytes.Repeat([]byte(" "), fill), obj...)
	if len(b) != size || !json.Valid(b) {
		t.Fatalf("fixture: echo body is %d bytes (want %d), valid JSON %v", len(b), size, json.Valid(b))
	}
	return b
}

// wantBodyTooLarge checks AC-22's and AC-23's response: status 413 and the
// envelope with every value C-17 names. Failure messages give the field
// and the JSON type found, never a value the server sent.
func wantBodyTooLarge(t *testing.T, resp *http.Response, raw []byte) {
	t.Helper()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413; got %s", resp.StatusCode, bodySummary(raw))
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type is not application/json")
	}
	checkErrorEnvelope(t, "body", raw)
	e := jsonObject(t, "body.error", jsonObject(t, "body", raw)["error"])
	wantValue(t, "error", e, "code", "validation.body_too_large")
	wantValue(t, "error", e, "fault", "client")
	wantValue(t, "error", e, "retryable", false)
	// C-15: error.correlation_id is the response's X-Correlation-Id.
	corr := resp.Header.Get("X-Correlation-Id")
	if corr == "" {
		t.Fatalf("the 413 has no X-Correlation-Id header")
	}
	wantValue(t, "error", e, "correlation_id", corr)
	if _, ok := e["detail"]; !ok {
		t.Fatalf("error.detail is missing")
	}
	d := jsonObject(t, "error.detail", e["detail"])
	wantValue(t, "error.detail", d, "max_bytes", float64(bodyLimitBytes))
}

// idempotencyRows counts the idempotency_keys rows for one caller and key
// and returns the largest response_status among them (0 when none).
func idempotencyRows(t *testing.T, ctx context.Context, pool *pgxpool.Pool, actorID, key string) (int, int) {
	t.Helper()
	var n, status int
	if err := pool.QueryRow(ctx,
		`SELECT count(*), COALESCE(max(response_status), 0) FROM idempotency_keys
		 WHERE actor_id::text = $1 AND key = $2`, actorID, key).Scan(&n, &status); err != nil {
		t.Fatalf("read idempotency_keys: %v", err)
	}
	return n, status
}

// @ac AC-22
// AC-22: an anonymous login whose body is over the limit gets 413 with the
// envelope, the request's correlation id and the security headers, and the
// login handler never runs: the body carries the correct password, yet
// nothing is audited.
func TestHTTPServer_BodyLimit_AnonymousLoginOverLimit(t *testing.T) {
	t.Run("system-http-server/AC-22", func(t *testing.T) {
		url, pool, s := freshAPIServerWithHandles(t)
		u := seedAuthUser(t, users.NewService(pool, nil), "ac22-signin", false)

		// A sentinel route behind the same middleware chain counts every
		// request that reaches a handler.
		var mu sync.Mutex
		reached := 0
		s.Routes().Post("/api/v1/test-ow109-sentinel", func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			reached++
			mu.Unlock()
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusNoContent)
		})

		cases := []bodyLimitCase{
			{name: "declared_length", bodyBytes: bodyLimitBytes + 1, corr: "ac22-declared-length"},
			{name: "chunked", chunked: true, bodyBytes: 2 * bodyLimitBytes, corr: "ac22-chunked"},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				body := paddedLoginBody(t, u.Username, u.Password, c.bodyBytes)
				h := http.Header{"X-Correlation-Id": {c.corr}}
				resp, raw := sendBody(t, url, "/api/v1/auth/login", body, c.chunked, h)
				wantBodyTooLarge(t, resp, raw)
				if got := resp.Header.Get("X-Correlation-Id"); got != c.corr {
					t.Errorf("X-Correlation-Id is not the request's")
				}
				if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
					t.Errorf("X-Content-Type-Options is not nosniff: the 413 skipped the security headers")
				}
				for _, action := range []string{"auth.login.success", "auth.login.failure"} {
					if rows := auditRowsFor(t, pool, c.corr, action); len(rows) != 0 {
						t.Errorf("%s rows = %d, want 0: the login handler ran", action, len(rows))
					}
				}
				for _, ck := range resp.Cookies() {
					if ck.Name == "openwatch_session" {
						t.Errorf("an over-limit login set a session cookie")
					}
				}

				sent := paddedEchoBody(t, "sentinel", c.bodyBytes)
				sresp, sraw := sendBody(t, url, "/api/v1/test-ow109-sentinel", sent, c.chunked, nil)
				wantBodyTooLarge(t, sresp, sraw)
				mu.Lock()
				n := reached
				mu.Unlock()
				if n != 0 {
					t.Errorf("an over-limit body reached a handler %d time(s)", n)
				}
			})
		}

		// Control: the same account's small login succeeds and is audited,
		// so the zero counts above are not an audit writer that records
		// nothing.
		const corr = "ac22-control"
		bs, _ := json.Marshal(map[string]string{"username": u.Username, "password": u.Password})
		resp, _ := sendBody(t, url, "/api/v1/auth/login", bs, false, http.Header{"X-Correlation-Id": {corr}})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("control login status = %d, want 200", resp.StatusCode)
		}
		if rows := auditRowsFor(t, pool, corr, "auth.login.success"); len(rows) != 1 {
			t.Fatalf("control auth.login.success rows = %d, want 1", len(rows))
		}
	})
}

// @ac AC-23
// AC-23: a signed-in request with an Idempotency-Key and a body over the
// limit gets 413 with the envelope, stores no idempotency row for the
// caller and key, and records no echo audit event.
func TestHTTPServer_BodyLimit_IdempotentRequestOverLimit(t *testing.T) {
	t.Run("system-http-server/AC-23", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		ctx := context.Background()
		viewer := roleUserIDs[auth.RoleViewer].String()

		cases := []bodyLimitCase{
			{name: "declared_length", bodyBytes: bodyLimitBytes + 1, key: "ac23-declared-length",
				message: "ac23 declared length", corr: "ac23-declared-length"},
			{name: "chunked", chunked: true, bodyBytes: 2 * bodyLimitBytes, key: "ac23-chunked",
				message: "ac23 chunked", corr: "ac23-chunked"},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				body := paddedEchoBody(t, c.message, c.bodyBytes)
				h := http.Header{
					"Idempotency-Key":  {c.key},
					"X-Correlation-Id": {c.corr},
				}
				req := cookieHeader(h, roleCookies[auth.RoleViewer])
				resp, raw := sendBody(t, url, "/api/v1/diagnostics:echo", body, c.chunked, req)
				wantBodyTooLarge(t, resp, raw)
				if n, _ := idempotencyRows(t, ctx, pool, viewer, c.key); n != 0 {
					t.Errorf("idempotency_keys rows for the caller and key = %d, want 0", n)
				}
				if rows := auditRowsFor(t, pool, c.corr, "integration.plugin.executed"); len(rows) != 0 {
					t.Errorf("integration.plugin.executed rows = %d, want 0: the echo handler ran", len(rows))
				}
			})
		}

		// Control: a small echo with a key stores its row and its audit
		// event, so the zero counts above can fail.
		const key, corr = "ac23-control", "ac23-control"
		h := cookieHeader(http.Header{"Idempotency-Key": {key}, "X-Correlation-Id": {corr}}, roleCookies[auth.RoleViewer])
		resp, _ := sendBody(t, url, "/api/v1/diagnostics:echo", []byte(`{"message":"ac23 control"}`), false, h)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("control echo status = %d, want 200", resp.StatusCode)
		}
		if n, _ := idempotencyRows(t, ctx, pool, viewer, key); n != 1 {
			t.Fatalf("control idempotency_keys rows = %d, want 1", n)
		}
		if rows := auditRowsFor(t, pool, corr, "integration.plugin.executed"); len(rows) != 1 {
			t.Fatalf("control integration.plugin.executed rows = %d, want 1", len(rows))
		}
	})
}

// @ac AC-24
// AC-24: a body of exactly the limit reaches the handler whole: the echo
// returns the message at the end of the body and stores one idempotency
// row with response_status 200.
func TestHTTPServer_BodyLimit_BodyAtLimitPasses(t *testing.T) {
	t.Run("system-http-server/AC-24", func(t *testing.T) {
		url, pool, s := freshAPIServerWithHandles(t)
		ctx := context.Background()
		viewer := roleUserIDs[auth.RoleViewer].String()

		// A sentinel route records what reached the handler, to show the
		// bytes are unchanged and that the chunked case really was chunked.
		type seen struct {
			sum     [32]byte
			length  int64
			chunked bool
		}
		var mu sync.Mutex
		var got []seen
		s.Routes().Post("/api/v1/test-ow109-sentinel", func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			got = append(got, seen{sha256.Sum256(b), r.ContentLength, len(r.TransferEncoding) == 1 && r.TransferEncoding[0] == "chunked"})
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		})

		cases := []bodyLimitCase{
			{name: "declared_length", bodyBytes: bodyLimitBytes, key: "ac24-declared-length",
				message: "ac24 at the limit, declared"},
			{name: "chunked", chunked: true, bodyBytes: bodyLimitBytes, key: "ac24-chunked",
				message: "ac24 at the limit, chunked"},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				body := paddedEchoBody(t, c.message, c.bodyBytes)
				h := cookieHeader(http.Header{"Idempotency-Key": {c.key}}, roleCookies[auth.RoleViewer])
				resp, raw := sendBody(t, url, "/api/v1/diagnostics:echo", body, c.chunked, h)
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("status = %d, want 200; got %s", resp.StatusCode, bodySummary(raw))
				}
				f := stringFields(t, "body", raw, "echoed", "correlation_id")
				if f["echoed"] != c.message {
					t.Errorf("echoed is not the message at the end of the body")
				}
				n, status := idempotencyRows(t, ctx, pool, viewer, c.key)
				if n != 1 || status != http.StatusOK {
					t.Errorf("idempotency_keys rows = %d with response_status %d, want 1 with 200", n, status)
				}

				mu.Lock()
				got = got[:0]
				mu.Unlock()
				sresp, _ := sendBody(t, url, "/api/v1/test-ow109-sentinel", body, c.chunked, nil)
				if sresp.StatusCode != http.StatusNoContent {
					t.Fatalf("sentinel status = %d, want 204", sresp.StatusCode)
				}
				mu.Lock()
				defer mu.Unlock()
				if len(got) != 1 {
					t.Fatalf("sentinel saw %d requests, want 1", len(got))
				}
				if got[0].sum != sha256.Sum256(body) {
					t.Errorf("the handler did not receive the body unchanged")
				}
				if c.chunked && (!got[0].chunked || got[0].length != -1) {
					t.Errorf("fixture: the chunked case arrived with Content-Length %d, chunked %v", got[0].length, got[0].chunked)
				}
				if !c.chunked && got[0].length != int64(c.bodyBytes) {
					t.Errorf("fixture: the declared case arrived with Content-Length %d", got[0].length)
				}
			})
		}
	})
}

// @ac AC-25
// AC-25: every requestBody in api/openapi.yaml declares application/json as
// its only content type, so no route takes an upload C-17's single limit
// was not sized for.
func TestHTTPServer_BodyLimit_ContractBodiesAreJSON(t *testing.T) {
	t.Run("system-http-server/AC-25", func(t *testing.T) {
		_, here, _, _ := runtime.Caller(0)
		raw, err := os.ReadFile(filepath.Join(filepath.Dir(here), "..", "..", "api", "openapi.yaml"))
		if err != nil {
			t.Fatalf("read api/openapi.yaml: %v", err)
		}
		other, withBody := contractNonJSONBodies(t, raw)
		if withBody < 1 {
			t.Fatalf("found %d operations with a requestBody, want at least 1: the walk read nothing", withBody)
		}
		if len(other) != 0 {
			t.Errorf("operations with a body type other than application/json: %s", strings.Join(other, ", "))
		}
	})
}

// contractNonJSONBodies walks every operation's requestBody, following a
// $ref into components.requestBodies, and returns the operations whose
// content types are not exactly [application/json], with the number of
// operations that declare a body.
func contractNonJSONBodies(t *testing.T, raw []byte) ([]string, int) {
	t.Helper()
	type body struct {
		Ref     string               `yaml:"$ref"`
		Content map[string]yaml.Node `yaml:"content"`
	}
	type op struct {
		OperationID string `yaml:"operationId"`
		RequestBody *body  `yaml:"requestBody"`
	}
	var doc struct {
		Paths      map[string]map[string]yaml.Node `yaml:"paths"`
		Components struct {
			RequestBodies map[string]body `yaml:"requestBodies"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse api/openapi.yaml: %v", err)
	}
	methods := map[string]bool{"get": true, "put": true, "post": true, "delete": true, "options": true, "head": true, "patch": true, "trace": true}
	var other []string
	withBody := 0
	for path, item := range doc.Paths {
		for method, node := range item {
			if !methods[method] {
				continue
			}
			var o op
			if err := node.Decode(&o); err != nil {
				t.Fatalf("decode %s %s: %v", method, path, err)
			}
			if o.RequestBody == nil {
				continue
			}
			withBody++
			b := *o.RequestBody
			if b.Ref != "" {
				name := b.Ref[strings.LastIndex(b.Ref, "/")+1:]
				ref, ok := doc.Components.RequestBodies[name]
				if !ok {
					t.Fatalf("%s %s: requestBody $ref %s does not resolve", method, path, b.Ref)
				}
				b = ref
			}
			var types []string
			for ct := range b.Content {
				types = append(types, ct)
			}
			sort.Strings(types)
			if len(types) != 1 || types[0] != "application/json" {
				other = append(other, o.OperationID+" "+strings.Join(types, "+"))
			}
		}
	}
	sort.Strings(other)
	return other, withBody
}

// cookieHeader adds the session cookie to h, so doReq's double-submit
// helper treats the request as a browser's.
func cookieHeader(h http.Header, c *http.Cookie) http.Header {
	h.Add("Cookie", c.String())
	return h
}

// @ac AC-26
// AC-26: every operation with a requestBody declares 413 as a $ref to
// components.responses.BodyTooLarge, whose application/json schema is
// ErrorEnvelope, and no operation without a body declares 413.
func TestHTTPServer_BodyLimit_ContractDeclares413(t *testing.T) {
	t.Run("system-http-server/AC-26", func(t *testing.T) {
		_, here, _, _ := runtime.Caller(0)
		raw, err := os.ReadFile(filepath.Join(filepath.Dir(here), "..", "..", "api", "openapi.yaml"))
		if err != nil {
			t.Fatalf("read api/openapi.yaml: %v", err)
		}
		missing, extra, withBody, schemaRef := contract413(t, raw)
		if withBody < 1 {
			t.Fatalf("found %d operations with a requestBody, want at least 1: the walk read nothing", withBody)
		}
		if len(missing) != 0 {
			t.Errorf("operations with a body and no 413 $ref to BodyTooLarge: %s", strings.Join(missing, ", "))
		}
		if len(extra) != 0 {
			t.Errorf("operations without a body that declare 413: %s", strings.Join(extra, ", "))
		}
		if schemaRef != "#/components/schemas/ErrorEnvelope" {
			t.Errorf("components.responses.BodyTooLarge application/json schema is %q, want ErrorEnvelope", schemaRef)
		}
	})
}

// contract413 returns the operations with a body that lack the 413 $ref,
// the operations without a body that declare 413, the number of operations
// with a body, and the $ref of BodyTooLarge's application/json schema
// ("" when the component or its schema is missing).
func contract413(t *testing.T, raw []byte) (missing, extra []string, withBody int, schemaRef string) {
	t.Helper()
	const want = "#/components/responses/BodyTooLarge"
	type ref struct {
		Ref string `yaml:"$ref"`
	}
	type op struct {
		OperationID string         `yaml:"operationId"`
		RequestBody any            `yaml:"requestBody"`
		Responses   map[string]ref `yaml:"responses"`
	}
	var doc struct {
		Paths      map[string]map[string]yaml.Node `yaml:"paths"`
		Components struct {
			Responses map[string]struct {
				Content map[string]struct {
					Schema ref `yaml:"schema"`
				} `yaml:"content"`
			} `yaml:"responses"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse api/openapi.yaml: %v", err)
	}
	methods := map[string]bool{"get": true, "put": true, "post": true, "delete": true, "options": true, "head": true, "patch": true, "trace": true}
	for path, item := range doc.Paths {
		for method, node := range item {
			if !methods[method] {
				continue
			}
			var o op
			if err := node.Decode(&o); err != nil {
				t.Fatalf("decode %s %s: %v", method, path, err)
			}
			r413, has := o.Responses["413"]
			if o.RequestBody != nil {
				withBody++
				if !has || r413.Ref != want {
					missing = append(missing, o.OperationID)
				}
			} else if has {
				extra = append(extra, o.OperationID)
			}
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	if c, ok := doc.Components.Responses["BodyTooLarge"]; ok {
		schemaRef = c.Content["application/json"].Schema.Ref
	}
	return missing, extra, withBody, schemaRef
}

// countingBody records how many body bytes the middleware read.
type countingBody struct {
	r io.Reader
	n int
}

func (c *countingBody) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

// @ac AC-33
// AC-33: a request whose declared Content-Length exceeds the limit is
// refused from that number alone: 413, no body byte read, no buffer sized
// from the declared length, and the next handler never runs. Two named
// cases: one byte over, and a 64 MiB declaration that sends ten bytes.
func TestHTTPServer_BodyLimit_DeclaredLengthRefusedUnread(t *testing.T) {
	t.Run("system-http-server/AC-33", func(t *testing.T) {
		for _, c := range []struct {
			name     string
			declared int64
			sent     int
		}{
			{name: "one_byte_over", declared: bodyLimitBytes + 1, sent: bodyLimitBytes + 1},
			{name: "declared_64_MiB_sends_ten_bytes", declared: 64 << 20, sent: 10},
		} {
			t.Run(c.name, func(t *testing.T) {
				body := &countingBody{r: bytes.NewReader(bytes.Repeat([]byte(" "), c.sent))}
				req, err := http.NewRequest(http.MethodPost, "http://openwatch.test/api/v1/auth/login", body)
				if err != nil {
					t.Fatal(err)
				}
				req.ContentLength = c.declared
				rec := &recordingWriter{header: http.Header{}}
				ran := false
				limitRequestBody(maxRequestBodyBytes)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
					ran = true
				})).ServeHTTP(rec, req)
				if rec.status != http.StatusRequestEntityTooLarge {
					t.Errorf("status = %d, want 413", rec.status)
				}
				if body.n != 0 {
					t.Errorf("read %d body bytes before refusing, want 0", body.n)
				}
				if ran {
					t.Error("the next handler ran")
				}
				e := jsonObject(t, "body.error", jsonObject(t, "body", rec.body.Bytes())["error"])
				wantValue(t, "error", e, "code", "validation.body_too_large")
			})
		}
	})
}

// recordingWriter is a minimal ResponseWriter for a middleware unit test.
type recordingWriter struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (w *recordingWriter) Header() http.Header { return w.header }
func (w *recordingWriter) WriteHeader(s int) {
	if w.status == 0 {
		w.status = s
	}
}
func (w *recordingWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.body.Write(b)
}
