// @spec system-remediation-evidence
//
// Signed evidence storage and the verification reader. Fixtures are Kensa's
// published numeric vectors (evidencecheck/testdata); signatures are checked
// with evidencecheck, which matches Kensa's v1 and v2 contract byte for byte.
// Failure messages give lengths, forms and error kinds, never envelope bytes.

package remediation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/Hanalyx/openwatch/internal/db/migrations"
	"github.com/Hanalyx/openwatch/internal/remediation/evidencecheck"
)

// evidenceRawColumnComment is the COMMENT migration 0069 installs on
// evidence_envelope_raw (system-remediation-evidence AC-03).
const evidenceRawColumnComment = "Exact serialized Kensa evidence envelope as the adapter produced it. Auditors verify the signature over these bytes when present. When NULL, a signed v1 envelope in the evidence JSONB projection can be submitted to the Kensa v1 verifier and may fail verification; a v2 projection cannot substitute for the original. NULL when there is no envelope or the row predates migration 0069."

// fixtureTxnID is the transaction id every published Kensa vector signs.
var fixtureTxnID = uuid.MustParse("11111111-2222-3333-4444-555555555555")

func vectors(t *testing.T) map[string]evidencecheck.Vector {
	t.Helper()
	v, err := evidencecheck.NumericVectors()
	if err != nil {
		t.Fatalf("load vectors: %v", err)
	}
	return v
}

// executingRequest creates a request on a new host and moves it to
// executing, ready for RecordExecution.
func executingRequest(t *testing.T, pool *pgxpool.Pool, svc *Service, ruleID string) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	requester := seedUser(t, pool, "ev-requester-"+suffix)
	reviewer := seedUser(t, pool, "ev-reviewer-"+suffix)
	hostID := seedHost(t, pool, requester)
	rq, err := svc.Request(ctx, hostID, ruleID, nil, requester, true)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if _, err := svc.Approve(ctx, rq.ID, reviewer, "ok"); err != nil {
		t.Fatalf("approve: %v", err)
	}
	if _, err := svc.MarkExecuting(ctx, rq.ID); err != nil {
		t.Fatalf("mark executing: %v", err)
	}
	return rq.ID
}

func shortHash(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:4])
}

// wantSameBytes reports a byte mismatch by length and hash prefix only.
func wantSameBytes(t *testing.T, what string, got, want []byte) {
	t.Helper()
	if !bytes.Equal(got, want) {
		t.Errorf("%s: %d bytes (sha256 %s), want the %d input bytes (sha256 %s)",
			what, len(got), shortHash(got), len(want), shortHash(want))
	}
}

// wantVerifies checks the signature and, when hash is set, the canonical hash.
func wantVerifies(t *testing.T, what string, b []byte, v evidencecheck.Vector, schema string) {
	t.Helper()
	res, err := evidencecheck.Verify(b, v.PublicKey)
	if err != nil {
		t.Errorf("%s: signature verification failed: %v", what, err)
		return
	}
	if res.SchemaVersion != schema {
		t.Errorf("%s: schema_version %q, want %q", what, res.SchemaVersion, schema)
	}
	if v.Hash != "" && hex.EncodeToString(res.Hash[:]) != v.Hash {
		t.Errorf("%s: canonical hash differs from the vector's", what)
	}
}

func readOne(t *testing.T, svc *Service, reqID uuid.UUID) TransactionEvidence {
	t.Helper()
	got, err := svc.TransactionEvidence(context.Background(), reqID)
	if err != nil {
		t.Fatalf("reader: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("reader returned %d records, want 1", len(got))
	}
	return got[0]
}

// rawColumn reads evidence_envelope_raw for a request's only row.
func rawColumn(t *testing.T, pool *pgxpool.Pool, reqID uuid.UUID) ([]byte, bool) {
	t.Helper()
	var raw []byte
	if err := pool.QueryRow(context.Background(),
		`SELECT evidence_envelope_raw FROM remediation_transactions WHERE request_id = $1`, reqID).Scan(&raw); err != nil {
		t.Fatalf("read evidence_envelope_raw: %v", err)
	}
	return raw, raw != nil
}

// numberToken returns the spelling of Data.number in a stored envelope.
func numberToken(b []byte) string {
	i := bytes.Index(b, []byte(`"number":`))
	if i < 0 {
		return ""
	}
	rest := bytes.TrimLeft(b[i+len(`"number":`):], " ")
	end := bytes.IndexAny(rest, ",}")
	if end < 0 {
		return ""
	}
	return string(bytes.TrimSpace(rest[:end]))
}

// @ac AC-01
// A signed v2 envelope comes back from the reader as the same bytes and
// verifies, for every numeric spelling, exponents included.
func TestEvidence_SignedV2RoundTrip(t *testing.T) {
	t.Run("system-remediation-evidence/AC-01", func(t *testing.T) {
		pool := freshPool(t)
		svc := NewService(pool, fakeEmitter(&[]emitCall{}))
		vs := vectors(t)
		cases := []struct{ name, vector, token string }{
			{"exponent_negative", "v2/float-tiny", "1e-7"},
			{"exponent_positive_sign", "v2/float-exponent", "1e+21"},
			{"exponent_plain", "v2/number-exponent", "1e20"},
			{"fraction", "v2/precise-decimal", "0.123456789012345678901"},
			{"trailing_zero_decimal", "v2/decimal", "1.0"},
			{"above_2_53", "v2/inexact-large-integer", "9007199254740993"},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				v := vs[c.vector]
				if got := numberToken(v.Envelope); got != c.token {
					t.Fatalf("fixture %s spells the number %q, want %q", c.vector, got, c.token)
				}
				reqID := executingRequest(t, pool, svc, "ev-ac01-"+c.name)
				txn := ExecTxn{TxnID: fixtureTxnID, Status: "committed", Evidence: v.Envelope, EnvelopeRaw: v.Envelope}
				if _, err := svc.RecordExecution(context.Background(), reqID, "ev-ac01-"+c.name, []ExecTxn{txn}); err != nil {
					t.Fatalf("RecordExecution: %v", err)
				}
				got := readOne(t, svc, reqID)
				wantVerifies(t, "reader bytes", got.Bytes, v, "v2")
				wantSameBytes(t, "reader bytes", got.Bytes, v.Envelope)
				if got.Form != EvidenceSignedOriginal {
					t.Errorf("form %q, want %q", got.Form, EvidenceSignedOriginal)
				}
			})
		}
	})
}

// @ac AC-02
// A signed v1 envelope comes back as the same bytes and verifies under v1.
func TestEvidence_SignedV1RoundTrip(t *testing.T) {
	t.Run("system-remediation-evidence/AC-02", func(t *testing.T) {
		pool := freshPool(t)
		svc := NewService(pool, fakeEmitter(&[]emitCall{}))
		v := vectors(t)["v1/integer"]
		reqID := executingRequest(t, pool, svc, "ev-ac02")
		txn := ExecTxn{TxnID: fixtureTxnID, Status: "committed", Evidence: v.Envelope, EnvelopeRaw: v.Envelope}
		if _, err := svc.RecordExecution(context.Background(), reqID, "ev-ac02", []ExecTxn{txn}); err != nil {
			t.Fatalf("RecordExecution: %v", err)
		}
		got := readOne(t, svc, reqID)
		wantVerifies(t, "reader bytes", got.Bytes, v, "v1")
		wantSameBytes(t, "reader bytes", got.Bytes, v.Envelope)
		if got.Form != EvidenceSignedOriginal {
			t.Errorf("form %q, want %q", got.Form, EvidenceSignedOriginal)
		}
	})
}

// freshDBAt creates a new database migrated to version and returns a pool
// and a database/sql handle for further migration.
func freshDBAt(t *testing.T, version int64) (*pgxpool.Pool, *sql.DB) {
	t.Helper()
	admin := dbtest.DSN(t)
	u, err := url.Parse(admin)
	if err != nil {
		t.Fatalf("parse dsn: %v", err)
	}
	name := "ow_ev_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	ctx := context.Background()
	adminPool, err := pgxpool.New(ctx, admin)
	if err != nil {
		t.Fatalf("admin pool: %v", err)
	}
	defer adminPool.Close()
	if _, err := adminPool.Exec(ctx, fmt.Sprintf(`CREATE DATABASE %q`, name)); err != nil {
		t.Fatalf("create database: %v", err)
	}
	t.Cleanup(func() {
		p, err := pgxpool.New(context.Background(), admin)
		if err != nil {
			return
		}
		defer p.Close()
		_, _ = p.Exec(context.Background(), fmt.Sprintf(`DROP DATABASE IF EXISTS %q WITH (FORCE)`, name))
	})
	u.Path = "/" + name
	pool, err := pgxpool.New(ctx, u.String())
	if err != nil {
		t.Fatalf("target pool: %v", err)
	}
	t.Cleanup(pool.Close)
	sqlDB, err := sql.Open("pgx", u.String())
	if err != nil {
		t.Fatalf("sql open: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	goose.SetBaseFS(migrations.FS())
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatalf("dialect: %v", err)
	}
	if err := goose.UpToContext(ctx, sqlDB, ".", version); err != nil {
		t.Fatalf("migrate to %d: %v", version, err)
	}
	return pool, sqlDB
}

// @ac AC-03
// A signed v1 row written before migration 0069 keeps no original bytes after
// it, and the reader offers its projection as legacy v1 bytes that verify.
func TestEvidence_HistoricalV1Row(t *testing.T) {
	t.Run("system-remediation-evidence/AC-03", func(t *testing.T) {
		ctx := context.Background()
		pool, sqlDB := freshDBAt(t, 68)
		svc := NewService(pool, fakeEmitter(&[]emitCall{}))
		v := vectors(t)["v1/integer"]
		// The service's request columns include later migrations, so seed
		// the request with SQL that schema 68 accepts.
		reqID := executingRequestAtSchema(t, pool, "ev-ac03")
		// The journal INSERT as RecordExecution issued it at migration 0068.
		if _, err := pool.Exec(ctx, `
			INSERT INTO remediation_transactions
				(id, request_id, ordinal, rule_id, kensa_txn_id,
				 mechanism, phase_result, evidence, steps, pre_state,
				 kensa_version, dry_run, applied_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9::jsonb,$10::jsonb,$11,false,now())`,
			uuid.Must(uuid.NewV7()), reqID, 0, "ev-ac03", fixtureTxnID.String(), nil,
			"committed", v.Envelope, []byte("[]"), []byte("[]"), "v0.12.0"); err != nil {
			t.Fatalf("0068-era insert: %v", err)
		}
		if err := goose.UpToContext(ctx, sqlDB, ".", 69); err != nil {
			t.Fatalf("migrate to 69: %v", err)
		}
		var dataType, nullable string
		var def sql.NullString
		if err := pool.QueryRow(ctx, `
			SELECT data_type, is_nullable, column_default
			  FROM information_schema.columns
			 WHERE table_name = 'remediation_transactions' AND column_name = 'evidence_envelope_raw'`).
			Scan(&dataType, &nullable, &def); err != nil {
			t.Fatalf("evidence_envelope_raw column after migrating to 69: %v", err)
		}
		if dataType != "bytea" || nullable != "YES" || def.Valid {
			t.Errorf("column is (%s, nullable %s, default set %v), want (bytea, YES, false)", dataType, nullable, def.Valid)
		}
		var comment sql.NullString
		if err := pool.QueryRow(ctx,
			`SELECT col_description('remediation_transactions'::regclass, attnum)
			   FROM pg_attribute
			  WHERE attrelid = 'remediation_transactions'::regclass AND attname = 'evidence_envelope_raw'`).
			Scan(&comment); err != nil {
			t.Fatalf("read column comment: %v", err)
		}
		if comment.String != evidenceRawColumnComment {
			t.Errorf("installed column comment is not the documented text (%d bytes, sha256 %s)",
				len(comment.String), shortHash([]byte(comment.String)))
		}
		if _, has := rawColumn(t, pool, reqID); has {
			t.Error("evidence_envelope_raw was filled for a row written before the column existed")
		}
		got := readOne(t, svc, reqID)
		if got.Form != EvidenceLegacyV1Projection {
			t.Errorf("form %q, want %q", got.Form, EvidenceLegacyV1Projection)
		}
		wantSameBytes(t, "reader bytes vs stored projection", got.Bytes, got.Projection)
		wantVerifies(t, "legacy v1 bytes", got.Bytes, evidencecheck.Vector{PublicKey: v.PublicKey}, "v1")
	})
}

// @ac AC-04
// A signed v2 envelope stored without original bytes is not offered for
// verification.
func TestEvidence_V2WithoutOriginalBytes(t *testing.T) {
	t.Run("system-remediation-evidence/AC-04", func(t *testing.T) {
		pool := freshPool(t)
		svc := NewService(pool, fakeEmitter(&[]emitCall{}))
		v := vectors(t)["v2/number-exponent"]
		reqID := executingRequest(t, pool, svc, "ev-ac04")
		txn := ExecTxn{TxnID: fixtureTxnID, Status: "committed", Evidence: v.Envelope}
		if _, err := svc.RecordExecution(context.Background(), reqID, "ev-ac04", []ExecTxn{txn}); err != nil {
			t.Fatalf("RecordExecution: %v", err)
		}
		if _, has := rawColumn(t, pool, reqID); has {
			t.Error("evidence_envelope_raw is set, want NULL when no envelope bytes were given")
		}
		got := readOne(t, svc, reqID)
		if got.Form != EvidenceOriginalUnavailable {
			t.Errorf("form %q, want %q", got.Form, EvidenceOriginalUnavailable)
		}
		if got.Bytes != nil {
			t.Errorf("reader offered %d verification bytes, want none", len(got.Bytes))
		}
		if len(got.Projection) == 0 {
			t.Error("projection missing")
		}
	})
}

// @ac AC-05
// The JSONB projection of a stored exponent-spelled v2 envelope respells the
// number and fails verification.
func TestEvidence_ProjectionFailsForExponents(t *testing.T) {
	t.Run("system-remediation-evidence/AC-05", func(t *testing.T) {
		pool := freshPool(t)
		svc := NewService(pool, fakeEmitter(&[]emitCall{}))
		vs := vectors(t)
		cases := []struct{ name, vector, stored string }{
			{"exponent_negative", "v2/float-tiny", "0.0000001"},
			{"exponent_positive_sign", "v2/float-exponent", "1000000000000000000000"},
			{"exponent_plain", "v2/number-exponent", "100000000000000000000"},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				v := vs[c.vector]
				reqID := executingRequest(t, pool, svc, "ev-ac05-"+c.name)
				txn := ExecTxn{TxnID: fixtureTxnID, Status: "committed", Evidence: v.Envelope, EnvelopeRaw: v.Envelope}
				if _, err := svc.RecordExecution(context.Background(), reqID, "ev-ac05-"+c.name, []ExecTxn{txn}); err != nil {
					t.Fatalf("RecordExecution: %v", err)
				}
				var projection []byte
				if err := pool.QueryRow(context.Background(),
					`SELECT evidence FROM remediation_transactions WHERE request_id = $1`, reqID).Scan(&projection); err != nil {
					t.Fatalf("read projection: %v", err)
				}
				if got := numberToken(projection); got != c.stored {
					t.Errorf("projection spells the number %q, want %q", got, c.stored)
				}
				if _, err := evidencecheck.Verify(projection, v.PublicKey); !errors.Is(err, evidencecheck.ErrSignature) {
					t.Errorf("projection verification: %v, want ErrSignature", err)
				}
			})
		}
	})
}

// summaryTxnID is the transaction the AC-06 summary names and is journaled
// under.
var summaryTxnID = uuid.MustParse("7b0d4a52-6f1e-4c3a-9d8b-2e5f6a7c8d90")

// @ac AC-06
// Evidence without a signature is reported as unsigned: the adapter's
// summary, an envelope Kensa leaves unsigned, and the empty object the writer
// stores when it is given no evidence at all.
func TestEvidence_Unsigned(t *testing.T) {
	t.Run("system-remediation-evidence/AC-06", func(t *testing.T) {
		pool := freshPool(t)
		svc := NewService(pool, fakeEmitter(&[]emitCall{}))
		summary := []byte(`{"transaction_id":"` + summaryTxnID.String() + `","status":"errored","steps":0}`)
		unsigned := unsignedEnvelope(t, vectors(t)["v2/number-exponent"].Envelope)
		cases := []struct {
			name      string
			txn       ExecTxn
			wantRaw   []byte
			wantBytes func(TransactionEvidence) []byte
		}{
			{"summary", ExecTxn{TxnID: summaryTxnID, Status: "errored", Evidence: summary}, nil,
				func(e TransactionEvidence) []byte { return e.Projection }},
			{"unsigned_envelope", ExecTxn{TxnID: fixtureTxnID, Status: "errored", Evidence: unsigned, EnvelopeRaw: unsigned}, unsigned,
				func(TransactionEvidence) []byte { return unsigned }},
			{"empty_object_projection", ExecTxn{TxnID: summaryTxnID, Status: "errored"}, nil,
				func(TransactionEvidence) []byte { return []byte("{}") }},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				reqID := executingRequest(t, pool, svc, "ev-ac06-"+c.name)
				if _, err := svc.RecordExecution(context.Background(), reqID, "ev-ac06-"+c.name, []ExecTxn{c.txn}); err != nil {
					t.Fatalf("RecordExecution: %v", err)
				}
				raw, has := rawColumn(t, pool, reqID)
				if c.wantRaw == nil && has {
					t.Error("evidence_envelope_raw is set, want NULL")
				}
				if c.wantRaw != nil {
					wantSameBytes(t, "evidence_envelope_raw", raw, c.wantRaw)
				}
				got := readOne(t, svc, reqID)
				if got.Form != EvidenceUnsigned {
					t.Errorf("form %q, want %q", got.Form, EvidenceUnsigned)
				}
				wantSameBytes(t, "reader bytes", got.Bytes, c.wantBytes(got))
			})
		}
	})
}

// unsignedEnvelope turns a signed vector into an envelope Kensa leaves
// unsigned: decision errored, no signature, no signing key id. Numbers keep
// their spelling.
func unsignedEnvelope(t *testing.T, signed []byte) []byte {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(signed))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	m["decision"] = "errored"
	delete(m, "signature")
	delete(m, "signing_key_id")
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("encode unsigned envelope: %v", err)
	}
	return b
}

func distinctVectors(t *testing.T) (a, b evidencecheck.Vector) {
	t.Helper()
	vs, err := evidencecheck.DistinctTransactionVectors()
	if err != nil {
		t.Fatalf("load distinct vectors: %v", err)
	}
	return vs["v2/distinct-a-number-exponent"], vs["v2/distinct-b-inexact-large-integer"]
}

var (
	distinctIDA = uuid.MustParse("0b7e2f10-5c4d-4e3a-8f21-6d9c0a1b2c3d")
	distinctIDB = uuid.MustParse("5d1c9e8a-2b3f-4a6d-9c7e-1f0a2b3c4d5e")
)

// journalSnapshot is every column the evidence tests promise about a
// request's journal, for before-and-after comparison.
func journalSnapshot(t *testing.T, pool *pgxpool.Pool, reqID uuid.UUID) string {
	t.Helper()
	rows, err := pool.Query(context.Background(), `
		SELECT id, ordinal, COALESCE(kensa_txn_id, ''), evidence::text, COALESCE(encode(evidence_envelope_raw, 'hex'), '')
		  FROM remediation_transactions WHERE request_id = $1 ORDER BY ordinal`, reqID)
	if err != nil {
		t.Fatalf("journal snapshot: %v", err)
	}
	defer rows.Close()
	var b strings.Builder
	for rows.Next() {
		var id uuid.UUID
		var ord int
		var k, ev, raw string
		if err := rows.Scan(&id, &ord, &k, &ev, &raw); err != nil {
			t.Fatalf("journal snapshot scan: %v", err)
		}
		fmt.Fprintf(&b, "%s|%d|%s|%s|%s\n", id, ord, k, shortHash([]byte(ev)), shortHash([]byte(raw)))
	}
	return b.String()
}

// @ac AC-07
// Two transactions written together each keep the envelope that signs their
// own Kensa transaction id.
func TestEvidence_PairedPerTransaction(t *testing.T) {
	t.Run("system-remediation-evidence/AC-07", func(t *testing.T) {
		ctx := context.Background()
		pool := freshPool(t)
		svc := NewService(pool, fakeEmitter(&[]emitCall{}))
		a, b := distinctVectors(t)
		reqID := executingRequest(t, pool, svc, "ev-ac07")
		txns := []ExecTxn{
			{TxnID: distinctIDA, Status: "committed", Evidence: a.Envelope, EnvelopeRaw: a.Envelope},
			{TxnID: distinctIDB, Status: "committed", Evidence: b.Envelope, EnvelopeRaw: b.Envelope},
		}
		if _, err := svc.RecordExecution(ctx, reqID, "ev-ac07", txns); err != nil {
			t.Fatalf("RecordExecution: %v", err)
		}
		got, err := svc.TransactionEvidence(ctx, reqID)
		if err != nil {
			t.Fatalf("reader: %v", err)
		}
		if len(got) != 2 {
			t.Fatalf("reader returned %d records, want 2", len(got))
		}
		for i, want := range []struct {
			id uuid.UUID
			v  evidencecheck.Vector
		}{{distinctIDA, a}, {distinctIDB, b}} {
			rec := got[i]
			if rec.Ordinal != i {
				t.Errorf("record %d has ordinal %d", i, rec.Ordinal)
			}
			if rec.KensaTxnID != want.id.String() {
				t.Errorf("record %d: journal Kensa transaction id is not the one written", i)
			}
			signed, err := evidencecheck.SignedTransactionID(rec.Bytes)
			if err != nil {
				t.Errorf("record %d: read signed transaction id: %v", i, err)
			} else if signed != rec.KensaTxnID {
				t.Errorf("record %d: envelope signs another transaction than its journal row", i)
			}
			wantVerifies(t, fmt.Sprintf("record %d", i), rec.Bytes, want.v, "v2")
			wantSameBytes(t, fmt.Sprintf("record %d bytes", i), rec.Bytes, want.v.Envelope)
			if rec.Form != EvidenceSignedOriginal {
				t.Errorf("record %d: form %q, want %q", i, rec.Form, EvidenceSignedOriginal)
			}
		}
	})
}

// @ac AC-10
// A repeated RecordExecution is refused and changes no journal row.
func TestEvidence_RepeatedWriteRefused(t *testing.T) {
	t.Run("system-remediation-evidence/AC-10", func(t *testing.T) {
		ctx := context.Background()
		pool := freshPool(t)
		svc := NewService(pool, fakeEmitter(&[]emitCall{}))
		a, b := distinctVectors(t)
		reqID := executingRequest(t, pool, svc, "ev-ac10")
		txns := []ExecTxn{
			{TxnID: distinctIDA, Status: "committed", Evidence: a.Envelope, EnvelopeRaw: a.Envelope},
			{TxnID: distinctIDB, Status: "committed", Evidence: b.Envelope, EnvelopeRaw: b.Envelope},
		}
		if _, err := svc.RecordExecution(ctx, reqID, "ev-ac10", txns); err != nil {
			t.Fatalf("first RecordExecution: %v", err)
		}
		before := journalSnapshot(t, pool, reqID)
		if strings.Count(before, "\n") != 2 {
			t.Fatalf("first write left %d journal rows, want 2", strings.Count(before, "\n"))
		}
		if _, err := svc.RecordExecution(ctx, reqID, "ev-ac10", []ExecTxn{txns[1], txns[0]}); !errors.Is(err, ErrWrongState) {
			t.Errorf("repeated RecordExecution: %v, want ErrWrongState", err)
		}
		if after := journalSnapshot(t, pool, reqID); after != before {
			t.Error("the refused retry changed the journal")
		}
	})
}

// distinctIDC is a third journal id that no fixture signs.
var distinctIDC = uuid.MustParse("9a4f3e2d-1c0b-4a98-8b76-5e4d3c2b1a09")

// requestStatusOf reads a request's status.
func requestStatusOf(t *testing.T, pool *pgxpool.Pool, reqID uuid.UUID) string {
	t.Helper()
	var status string
	if err := pool.QueryRow(context.Background(), `SELECT status FROM remediation_requests WHERE id = $1`, reqID).Scan(&status); err != nil {
		t.Fatalf("read request status: %v", err)
	}
	return status
}

// @ac AC-12
// Envelope bytes that sign another transaction than the journaled one are
// refused, and the journal is left unchanged. The two journal ids differ, so
// only the mismatch can explain the refusal, and the corrected pairing then
// succeeds on the same request.
func TestEvidence_MismatchedSignedIDRefused(t *testing.T) {
	t.Run("system-remediation-evidence/AC-12", func(t *testing.T) {
		ctx := context.Background()
		pool := freshPool(t)
		svc := NewService(pool, fakeEmitter(&[]emitCall{}))
		a, b := distinctVectors(t)
		reqID := executingRequest(t, pool, svc, "ev-ac12")
		txns := []ExecTxn{
			{TxnID: distinctIDA, Status: "committed", Evidence: a.Envelope, EnvelopeRaw: a.Envelope},
			// b signs distinctIDB, but is journaled under distinctIDC.
			{TxnID: distinctIDC, Status: "committed", Evidence: b.Envelope, EnvelopeRaw: b.Envelope},
		}
		if txns[0].TxnID == txns[1].TxnID {
			t.Fatal("the two journal ids must differ")
		}
		_, err := svc.RecordExecution(ctx, reqID, "ev-ac12", txns)
		if !errors.Is(err, ErrEvidenceMismatch) {
			t.Errorf("RecordExecution: %v, want ErrEvidenceMismatch", err)
		}
		if snap := journalSnapshot(t, pool, reqID); snap != "" {
			t.Errorf("journal has %d rows after the refused write, want 0", strings.Count(snap, "\n"))
		}
		if st := requestStatusOf(t, pool, reqID); st != string(StatusExecuting) {
			t.Errorf("request status %q after the refused write, want executing", st)
		}
		// Control: the same request accepts the envelopes on their own rows.
		txns[1].TxnID = distinctIDB
		if _, err := svc.RecordExecution(ctx, reqID, "ev-ac12", txns); err != nil {
			t.Fatalf("corrected RecordExecution: %v", err)
		}
		if snap := journalSnapshot(t, pool, reqID); strings.Count(snap, "\n") != 2 {
			t.Errorf("corrected write left %d journal rows, want 2", strings.Count(snap, "\n"))
		}
	})
}

// @ac AC-13
// With envelope bytes and a different projection in one input, both stored
// forms come from the envelope bytes.
func TestEvidence_ProjectionComesFromEnvelopeBytes(t *testing.T) {
	t.Run("system-remediation-evidence/AC-13", func(t *testing.T) {
		ctx := context.Background()
		pool := freshPool(t)
		svc := NewService(pool, fakeEmitter(&[]emitCall{}))
		vs := vectors(t)
		raw, other := vs["v2/float-tiny"], vs["v2/number-exponent"]
		reqID := executingRequest(t, pool, svc, "ev-ac13")
		txn := ExecTxn{TxnID: fixtureTxnID, Status: "committed", EnvelopeRaw: raw.Envelope, Evidence: other.Envelope}
		if _, err := svc.RecordExecution(ctx, reqID, "ev-ac13", []ExecTxn{txn}); err != nil {
			t.Fatalf("RecordExecution: %v", err)
		}
		stored, _ := rawColumn(t, pool, reqID)
		wantSameBytes(t, "evidence_envelope_raw", stored, raw.Envelope)
		var fromRaw bool
		var projection []byte
		if err := pool.QueryRow(ctx,
			`SELECT evidence = $2::jsonb, evidence FROM remediation_transactions WHERE request_id = $1`,
			reqID, string(raw.Envelope)).Scan(&fromRaw, &projection); err != nil {
			t.Fatalf("compare projection: %v", err)
		}
		if !fromRaw {
			t.Error("evidence projection is not the JSONB of the stored envelope bytes")
		}
		if got := numberToken(projection); got != "0.0000001" {
			t.Errorf("projection spells the number %q, want 0.0000001 (the stored envelope's 1e-7)", got)
		}
		got := readOne(t, svc, reqID)
		wantVerifies(t, "reader bytes", got.Bytes, raw, "v2")
	})
}

// envelopeEdit returns a fixture envelope with numbers kept as tokens and
// edit applied to its top-level fields.
func envelopeEdit(t *testing.T, signed []byte, edit func(map[string]any)) []byte {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(signed))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	edit(m)
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("encode edited envelope: %v", err)
	}
	return b
}

// @ac AC-14
// Damaged evidence on a stored row is invalid, with no verification bytes.
func TestEvidence_DamagedIsInvalid(t *testing.T) {
	t.Run("system-remediation-evidence/AC-14", func(t *testing.T) {
		ctx := context.Background()
		pool := freshPool(t)
		svc := NewService(pool, fakeEmitter(&[]emitCall{}))
		base := vectors(t)["v2/number-exponent"].Envelope
		a, _ := distinctVectors(t)
		row := fixtureTxnID.String()
		cases := []struct {
			name, problem string
			raw           []byte
			// projectionOnly stores raw as the JSONB projection with a NULL
			// evidence_envelope_raw, as summaries and older writers are stored.
			projectionOnly bool
		}{
			{"malformed_signature", "malformed signature",
				envelopeEdit(t, base, func(m map[string]any) { m["signature"] = "not-base64!" }), false},
			{"signature_without_schema_version", "missing schema_version",
				envelopeEdit(t, base, func(m map[string]any) { delete(m, "schema_version") }), false},
			{"malformed_original_bytes", "not a JSON object",
				[]byte(`{"schema_version":"v2","transaction_id":`), false},
			{"signature_missing_on_committed", "signature missing",
				envelopeEdit(t, base, func(m map[string]any) { delete(m, "signature"); delete(m, "signing_key_id") }), false},
			{"signed_id_differs_from_row", "transaction id differs from the row", a.Envelope, false},
			{"unsigned_envelope_names_other_transaction", "transaction id differs from the row",
				unsignedEnvelope(t, a.Envelope), false},
			{"signing_key_id_missing", "malformed signing_key_id",
				envelopeEdit(t, base, func(m map[string]any) { delete(m, "signing_key_id") }), false},
			{"signing_key_id_not_lower_hex", "malformed signing_key_id",
				envelopeEdit(t, base, func(m map[string]any) { m["signing_key_id"] = strings.ToUpper(m["signing_key_id"].(string)) }), false},
			{"original_is_empty_object", "transaction_id missing or not a UUID string", []byte("{}"), false},
			{"partial_summary", "malformed summary",
				[]byte(`{"transaction_id":"` + row + `","status":"errored"}`), true},
			{"summary_steps_is_a_string", "malformed summary",
				[]byte(`{"transaction_id":"` + row + `","status":"errored","steps":"0"}`), true},
			{"summary_names_other_transaction", "transaction id differs from the row",
				[]byte(`{"transaction_id":"` + distinctIDA.String() + `","status":"errored","steps":0}`), true},
			{"summary_in_original_bytes", "missing schema_version",
				[]byte(`{"transaction_id":"` + row + `","status":"errored","steps":0}`), false},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				reqID := executingRequest(t, pool, svc, "ev-ac14-"+c.name)
				projection, raw := c.raw, c.raw
				if !json.Valid(projection) {
					projection = []byte("{}")
				}
				if c.projectionOnly {
					raw = nil
				}
				// Inserted directly: the writer refuses some of these, and the
				// reader must still classify a row that storage damage or
				// another writer left behind.
				if _, err := pool.Exec(ctx, `
					INSERT INTO remediation_transactions
						(id, request_id, ordinal, rule_id, kensa_txn_id, phase_result, evidence,
						 steps, pre_state, dry_run, applied_at, evidence_envelope_raw)
					VALUES ($1,$2,0,$3,$4,'committed',$5::jsonb,'[]'::jsonb,'[]'::jsonb,false,now(),$6::bytea)`,
					uuid.Must(uuid.NewV7()), reqID, "ev-ac14-"+c.name, row, string(projection), raw); err != nil {
					t.Fatalf("insert damaged row: %v", err)
				}
				got := readOne(t, svc, reqID)
				if got.Form != EvidenceInvalid {
					t.Errorf("form %q, want %q", got.Form, EvidenceInvalid)
				}
				if got.Bytes != nil {
					t.Errorf("reader offered %d verification bytes, want none", len(got.Bytes))
				}
				if got.Problem != c.problem {
					t.Errorf("problem %q, want %q", got.Problem, c.problem)
				}
			})
		}
	})
}

// insertRawRow journals one row directly, as storage damage or another writer
// would leave it. raw nil stores SQL NULL.
func insertRawRow(t *testing.T, pool *pgxpool.Pool, reqID uuid.UUID, rowTxnID string, projection, raw []byte) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), `
		INSERT INTO remediation_transactions
			(id, request_id, ordinal, rule_id, kensa_txn_id, phase_result, evidence,
			 steps, pre_state, dry_run, applied_at, evidence_envelope_raw)
		VALUES ($1,$2,0,'ev-direct',$3,'committed',$4::jsonb,'[]'::jsonb,'[]'::jsonb,false,now(),$5::bytea)`,
		uuid.Must(uuid.NewV7()), reqID, rowTxnID, string(projection), raw); err != nil {
		t.Fatalf("insert row: %v", err)
	}
}

// txnIDKey matches the envelope's one top-level transaction_id key.
var txnIDKey = regexp.MustCompile(`"transaction_id"\s*:`)

// withTopLevelField appends `,"key":value` as the envelope's last field, so
// a later duplicate wins in decoders that keep the last value.
func withTopLevelField(t *testing.T, env []byte, key, value string) []byte {
	t.Helper()
	end := bytes.LastIndexByte(env, '}')
	if end < 0 {
		t.Fatal("fixture envelope is not an object")
	}
	out := append([]byte{}, env[:end]...)
	out = append(out, []byte(`,"`+key+`":`+value)...)
	return append(out, env[end:]...)
}

// idValueA matches the envelope's transaction_id value for distinctIDA.
var idValueA = regexp.MustCompile(`("transaction_id"\s*:\s*)"0b7e2f10-5c4d-4e3a-8f21-6d9c0a1b2c3d"`)

// withIDSpelling returns a's envelope with its transaction_id value spelled s.
func withIDSpelling(t *testing.T, env []byte, s string) []byte {
	t.Helper()
	if n := len(idValueA.FindAllIndex(env, -1)); n != 1 {
		t.Fatalf("fixture has %d transaction_id values for %s, want 1", n, distinctIDA)
	}
	return idValueA.ReplaceAll(env, []byte(`${1}"`+s+`"`))
}

// writeOne journals one transaction under distinctIDA through the writer.
func writeOne(t *testing.T, svc *Service, reqID uuid.UUID, raw []byte) error {
	t.Helper()
	txn := ExecTxn{TxnID: distinctIDA, Status: "committed", Evidence: raw, EnvelopeRaw: raw}
	_, err := svc.RecordExecution(context.Background(), reqID, "ev-write", []ExecTxn{txn})
	return err
}

// wantRefusedAtomically checks a refused write: ErrEvidenceMismatch naming
// problem, no journal rows, request still executing.
func wantRefusedAtomically(t *testing.T, pool *pgxpool.Pool, reqID uuid.UUID, err error, problem string) {
	t.Helper()
	if !errors.Is(err, ErrEvidenceMismatch) {
		t.Errorf("RecordExecution: %v, want ErrEvidenceMismatch", err)
	} else if !strings.Contains(err.Error(), problem) {
		t.Errorf("RecordExecution refused for another reason than %q", problem)
	}
	if snap := journalSnapshot(t, pool, reqID); snap != "" {
		t.Errorf("journal has %d rows after the refused write, want 0", strings.Count(snap, "\n"))
	}
	if st := requestStatusOf(t, pool, reqID); st != string(StatusExecuting) {
		t.Errorf("request status %q after the refused write, want executing", st)
	}
}

// @ac AC-15
// Envelope bytes that spell transaction_id as the contract does, as a
// canonical UUID string in lowercase or uppercase hex digits, are written and
// read back as the signed original, and the signature still verifies.
func TestEvidence_ContractTransactionIDAccepted(t *testing.T) {
	t.Run("system-remediation-evidence/AC-15", func(t *testing.T) {
		pool := freshPool(t)
		svc := NewService(pool, fakeEmitter(&[]emitCall{}))
		a, _ := distinctVectors(t)
		cases := []struct {
			name string
			raw  []byte
		}{
			{"exact_spelling", a.Envelope},
			{"uppercase_hex_digits", withIDSpelling(t, a.Envelope, strings.ToUpper(distinctIDA.String()))},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				reqID := executingRequest(t, pool, svc, "ev-ac15-"+c.name)
				if err := writeOne(t, svc, reqID, c.raw); err != nil {
					t.Fatalf("RecordExecution: %v, want success", err)
				}
				got := readOne(t, svc, reqID)
				if got.Form != EvidenceSignedOriginal {
					t.Errorf("form %q problem %q, want %q", got.Form, got.Problem, EvidenceSignedOriginal)
				}
				wantSameBytes(t, "reader bytes", got.Bytes, c.raw)
				wantVerifies(t, "reader bytes", got.Bytes, evidencecheck.Vector{PublicKey: a.PublicKey}, "v2")
			})
		}
	})
}

// @ac AC-17
// Envelope bytes whose transaction_id fails the shared check are refused by
// the writer, storing nothing, and read back as invalid with the same problem
// when stored directly. A paired control writes the contract spelling.
func TestEvidence_MalformedTransactionIDRefused(t *testing.T) {
	t.Run("system-remediation-evidence/AC-17", func(t *testing.T) {
		pool := freshPool(t)
		svc := NewService(pool, fakeEmitter(&[]emitCall{}))
		a, _ := distinctVectors(t)
		if n := len(txnIDKey.FindAllIndex(a.Envelope, -1)); n != 1 {
			t.Fatalf("fixture has %d transaction_id keys, want 1", n)
		}
		const notUUID = "transaction_id missing or not a UUID string"
		const collision = "duplicate or case-variant key"
		quotedB := `"` + distinctIDB.String() + `"`
		id := distinctIDA.String()
		cases := []struct {
			name, problem string
			raw           []byte
		}{
			{"uppercase_key_only", notUUID, txnIDKey.ReplaceAll(a.Envelope, []byte(`"TRANSACTION_ID":`))},
			{"both_spellings", collision, withTopLevelField(t, a.Envelope, "TRANSACTION_ID", quotedB)},
			{"repeated_key", collision, withTopLevelField(t, a.Envelope, "transaction_id", quotedB)},
			{"not_a_string", notUUID, envelopeEdit(t, a.Envelope, func(m map[string]any) { m["transaction_id"] = 12345 })},
			{"parenthesized_uuid", notUUID, withIDSpelling(t, a.Envelope, "("+id+")")},
			{"braced_uuid", notUUID, withIDSpelling(t, a.Envelope, "{"+id+"}")},
			{"urn_uuid", notUUID, withIDSpelling(t, a.Envelope, "urn:uuid:"+id)},
			{"unhyphenated_uuid", notUUID, withIDSpelling(t, a.Envelope, strings.ReplaceAll(id, "-", ""))},
		}
		t.Run("control_exact_spelling", func(t *testing.T) {
			reqID := executingRequest(t, pool, svc, "ev-ac17-control")
			if err := writeOne(t, svc, reqID, a.Envelope); err != nil {
				t.Fatalf("control RecordExecution: %v, want success", err)
			}
		})
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				reqW := executingRequest(t, pool, svc, "ev-ac17-w-"+c.name)
				wantRefusedAtomically(t, pool, reqW, writeOne(t, svc, reqW, c.raw), c.problem)
				reqR := executingRequest(t, pool, svc, "ev-ac17-r-"+c.name)
				insertRawRow(t, pool, reqR, id, c.raw, c.raw)
				got := readOne(t, svc, reqR)
				if got.Form != EvidenceInvalid || got.Problem != c.problem {
					t.Errorf("stored row: form %q problem %q, want %q with %q", got.Form, got.Problem, EvidenceInvalid, c.problem)
				}
				if got.Bytes != nil {
					t.Errorf("reader offered %d verification bytes, want none", len(got.Bytes))
				}
			})
		}
	})
}

// insertV1Row journals the v1/integer projection directly with the given SQL
// for evidence_envelope_raw.
func insertV1Row(t *testing.T, pool *pgxpool.Pool, reqID uuid.UUID, projection []byte, sqlRaw string) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), `
		INSERT INTO remediation_transactions
			(id, request_id, ordinal, rule_id, kensa_txn_id, phase_result, evidence,
			 steps, pre_state, dry_run, applied_at, evidence_envelope_raw)
		VALUES ($1,$2,0,'ev-v1',$3,'committed',$4::jsonb,'[]'::jsonb,'[]'::jsonb,false,now(),`+sqlRaw+`)`,
		uuid.Must(uuid.NewV7()), reqID, fixtureTxnID.String(), string(projection)); err != nil {
		t.Fatalf("insert: %v", err)
	}
}

// rawState reports whether a request's only row has a NULL original, and its
// length otherwise.
func rawState(t *testing.T, pool *pgxpool.Pool, reqID uuid.UUID) (isNull bool, n int) {
	t.Helper()
	if err := pool.QueryRow(context.Background(), `
		SELECT evidence_envelope_raw IS NULL, COALESCE(octet_length(evidence_envelope_raw), -1)
		  FROM remediation_transactions WHERE request_id = $1`, reqID).Scan(&isNull, &n); err != nil {
		t.Fatalf("read column: %v", err)
	}
	return isNull, n
}

// @ac AC-16
// A NULL evidence_envelope_raw falls back to the signed v1 projection, whether
// the row was inserted with NULL or written by a writer that supplied no
// original (nil). A paired control stores zero bytes against the same
// projection and must not fall back.
func TestEvidence_NullOriginalFallsBack(t *testing.T) {
	t.Run("system-remediation-evidence/AC-16", func(t *testing.T) {
		ctx := context.Background()
		pool := freshPool(t)
		svc := NewService(pool, fakeEmitter(&[]emitCall{}))
		v := vectors(t)["v1/integer"]
		check := func(t *testing.T, reqID uuid.UUID) {
			t.Helper()
			if isNull, _ := rawState(t, pool, reqID); !isNull {
				t.Fatal("stored original is not NULL")
			}
			got := readOne(t, svc, reqID)
			if got.Form != EvidenceLegacyV1Projection || got.Problem != "" {
				t.Errorf("form %q problem %q, want %q", got.Form, got.Problem, EvidenceLegacyV1Projection)
			}
			wantSameBytes(t, "reader bytes vs stored projection", got.Bytes, got.Projection)
			wantVerifies(t, "legacy v1 bytes", got.Bytes, evidencecheck.Vector{PublicKey: v.PublicKey}, "v1")
		}
		t.Run("inserted_null", func(t *testing.T) {
			reqID := executingRequest(t, pool, svc, "ev-ac16-inserted")
			insertV1Row(t, pool, reqID, v.Envelope, "NULL")
			check(t, reqID)
		})
		t.Run("writer_nil_original", func(t *testing.T) {
			reqID := executingRequest(t, pool, svc, "ev-ac16-writer")
			txn := ExecTxn{TxnID: fixtureTxnID, Status: "committed", Evidence: v.Envelope, EnvelopeRaw: nil}
			if _, err := svc.RecordExecution(ctx, reqID, "ev-ac16-writer", []ExecTxn{txn}); err != nil {
				t.Fatalf("RecordExecution: %v", err)
			}
			check(t, reqID)
		})
		t.Run("control_zero_bytes", func(t *testing.T) {
			reqID := executingRequest(t, pool, svc, "ev-ac16-control")
			insertV1Row(t, pool, reqID, v.Envelope, `'\x'::bytea`)
			if got := readOne(t, svc, reqID); got.Form == EvidenceLegacyV1Projection {
				t.Error("a zero-byte original fell back to the projection")
			}
		})
	})
}

// @ac AC-18
// An original of zero bytes is invalid. Stored directly, the reader reports it
// with no verification bytes; supplied to the writer, the whole write is
// refused with the same problem. A paired control writes nil and succeeds.
func TestEvidence_EmptyOriginalIsInvalid(t *testing.T) {
	t.Run("system-remediation-evidence/AC-18", func(t *testing.T) {
		ctx := context.Background()
		pool := freshPool(t)
		svc := NewService(pool, fakeEmitter(&[]emitCall{}))
		v := vectors(t)["v1/integer"]
		const problem = "stored original is empty"
		t.Run("inserted_zero_bytes", func(t *testing.T) {
			reqID := executingRequest(t, pool, svc, "ev-ac18-inserted")
			insertV1Row(t, pool, reqID, v.Envelope, `'\x'::bytea`)
			if isNull, n := rawState(t, pool, reqID); isNull || n != 0 {
				t.Fatalf("stored column is null=%v length=%d, want zero bytes", isNull, n)
			}
			got := readOne(t, svc, reqID)
			if got.Form != EvidenceInvalid || got.Problem != problem {
				t.Errorf("form %q problem %q, want %q with %q", got.Form, got.Problem, EvidenceInvalid, problem)
			}
			if got.Bytes != nil {
				t.Errorf("reader offered %d verification bytes, want none", len(got.Bytes))
			}
		})
		t.Run("writer_empty_original", func(t *testing.T) {
			reqID := executingRequest(t, pool, svc, "ev-ac18-writer")
			txn := ExecTxn{TxnID: fixtureTxnID, Status: "committed", Evidence: v.Envelope, EnvelopeRaw: []byte{}}
			_, err := svc.RecordExecution(ctx, reqID, "ev-ac18-writer", []ExecTxn{txn})
			wantRefusedAtomically(t, pool, reqID, err, problem)
		})
		t.Run("control_writer_nil_original", func(t *testing.T) {
			reqID := executingRequest(t, pool, svc, "ev-ac18-control")
			txn := ExecTxn{TxnID: fixtureTxnID, Status: "committed", Evidence: v.Envelope, EnvelopeRaw: nil}
			if _, err := svc.RecordExecution(ctx, reqID, "ev-ac18-control", []ExecTxn{txn}); err != nil {
				t.Fatalf("control RecordExecution: %v, want success", err)
			}
		})
	})
}

// signatureField returns the decoded signature of an envelope.
func signatureField(t *testing.T, b []byte) []byte {
	t.Helper()
	var head struct {
		Signature []byte `json:"signature"`
	}
	if err := json.Unmarshal(b, &head); err != nil {
		t.Fatalf("read signature: %v", err)
	}
	return head.Signature
}

// @ac AC-19
// A historical v1 row signed over negative zero is returned as
// legacy_v1_projection: the JSONB projection, carrying the original signature
// unchanged, for an auditor to submit to Kensa. JSONB stores -0 as 0, so the
// verifier rejects those bytes. The original envelope verifies.
func TestEvidence_LegacyV1NegativeZeroFailsVerification(t *testing.T) {
	t.Run("system-remediation-evidence/AC-19", func(t *testing.T) {
		ctx := context.Background()
		pool, sqlDB := freshDBAt(t, 68)
		svc := NewService(pool, fakeEmitter(&[]emitCall{}))
		v, err := evidencecheck.NegativeZeroV1Vector()
		if err != nil {
			t.Fatalf("load vector: %v", err)
		}
		if got := numberToken(v.Envelope); got != "-0" {
			t.Fatalf("fixture spells the number %q, want -0", got)
		}
		wantVerifies(t, "original envelope", v.Envelope, v, "v1")
		// Seed with SQL that schema 68 accepts (see TestEvidence_HistoricalV1Row).
		reqID := executingRequestAtSchema(t, pool, "ev-ac19")
		if _, err := pool.Exec(ctx, `
			INSERT INTO remediation_transactions
				(id, request_id, ordinal, rule_id, kensa_txn_id,
				 mechanism, phase_result, evidence, steps, pre_state,
				 kensa_version, dry_run, applied_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9::jsonb,$10::jsonb,$11,false,now())`,
			uuid.Must(uuid.NewV7()), reqID, 0, "ev-ac19", fixtureTxnID.String(), nil,
			"committed", v.Envelope, []byte("[]"), []byte("[]"), "v0.12.0"); err != nil {
			t.Fatalf("0068-era insert: %v", err)
		}
		if err := goose.UpToContext(ctx, sqlDB, ".", 69); err != nil {
			t.Fatalf("migrate to 69: %v", err)
		}
		got := readOne(t, svc, reqID)
		if got.Form != EvidenceLegacyV1Projection {
			t.Errorf("form %q problem %q, want %q", got.Form, got.Problem, EvidenceLegacyV1Projection)
		}
		wantSameBytes(t, "reader bytes vs stored projection", got.Bytes, got.Projection)
		if tok := numberToken(got.Bytes); tok != "0" {
			t.Errorf("projection spells the number %q, want 0", tok)
		}
		if !bytes.Equal(signatureField(t, got.Bytes), signatureField(t, v.Envelope)) {
			t.Error("legacy bytes do not carry the original signature")
		}
		_, verr := evidencecheck.Verify(got.Bytes, v.PublicKey)
		t.Logf("verifier result for the legacy v1 bytes: %v", verr)
		if !errors.Is(verr, evidencecheck.ErrSignature) {
			t.Errorf("legacy bytes verification: %v, want ErrSignature", verr)
		}
	})
}

// @ac AC-20
// A row whose stored journal transaction id is not a canonical UUID is
// invalid, with no verification bytes, even beside a valid signed envelope.
// The envelope is unchanged; only the stored id varies. A paired control
// stores the canonical id.
func TestEvidence_MalformedJournalIDIsInvalid(t *testing.T) {
	t.Run("system-remediation-evidence/AC-20", func(t *testing.T) {
		pool := freshPool(t)
		svc := NewService(pool, fakeEmitter(&[]emitCall{}))
		a, _ := distinctVectors(t)
		id := distinctIDA.String()
		const problem = "journal transaction id is not a UUID string"
		cases := []struct{ name, stored string }{
			{"parenthesized_journal_id", "(" + id + ")"},
			{"braced_journal_id", "{" + id + "}"},
		}
		t.Run("control_canonical_journal_id", func(t *testing.T) {
			reqID := executingRequest(t, pool, svc, "ev-ac20-control")
			insertRawRow(t, pool, reqID, id, a.Envelope, a.Envelope)
			if got := readOne(t, svc, reqID); got.Form != EvidenceSignedOriginal {
				t.Fatalf("control: form %q problem %q, want %q", got.Form, got.Problem, EvidenceSignedOriginal)
			}
		})
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				reqID := executingRequest(t, pool, svc, "ev-ac20-"+c.name)
				insertRawRow(t, pool, reqID, c.stored, a.Envelope, a.Envelope)
				got := readOne(t, svc, reqID)
				if got.Form != EvidenceInvalid || got.Problem != problem {
					t.Errorf("form %q problem %q, want %q with %q", got.Form, got.Problem, EvidenceInvalid, problem)
				}
				if got.Bytes != nil {
					t.Errorf("reader offered %d verification bytes, want none", len(got.Bytes))
				}
			})
		}
	})
}

// @ac AC-21
// A stored journal transaction id in canonical hyphenated form matches the
// envelope that signs it in either hex letter case, and the reader returns
// the signed original. The envelope is unchanged; only the stored id varies.
func TestEvidence_CanonicalJournalIDMatches(t *testing.T) {
	t.Run("system-remediation-evidence/AC-21", func(t *testing.T) {
		pool := freshPool(t)
		svc := NewService(pool, fakeEmitter(&[]emitCall{}))
		a, _ := distinctVectors(t)
		id := distinctIDA.String()
		for _, c := range []struct{ name, stored string }{
			{"lowercase_journal_id", id},
			{"uppercase_journal_id", strings.ToUpper(id)},
		} {
			t.Run(c.name, func(t *testing.T) {
				reqID := executingRequest(t, pool, svc, "ev-ac21-"+c.name)
				insertRawRow(t, pool, reqID, c.stored, a.Envelope, a.Envelope)
				got := readOne(t, svc, reqID)
				if got.Form != EvidenceSignedOriginal || got.Problem != "" {
					t.Errorf("form %q problem %q, want %q", got.Form, got.Problem, EvidenceSignedOriginal)
				}
				wantSameBytes(t, "reader bytes", got.Bytes, a.Envelope)
				wantVerifies(t, "reader bytes", got.Bytes, a, "v2")
			})
		}
	})
}
