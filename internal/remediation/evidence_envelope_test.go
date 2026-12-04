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
		reqID := executingRequest(t, pool, svc, "ev-ac03")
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

// @ac AC-06
// Evidence without a signature is reported as unsigned.
func TestEvidence_Unsigned(t *testing.T) {
	t.Run("system-remediation-evidence/AC-06", func(t *testing.T) {
		pool := freshPool(t)
		svc := NewService(pool, fakeEmitter(&[]emitCall{}))
		summary := []byte(`{"transaction_id":"7b0d4a52-6f1e-4c3a-9d8b-2e5f6a7c8d90","status":"errored","steps":0}`)
		unsigned := unsignedEnvelope(t, vectors(t)["v2/number-exponent"].Envelope)
		cases := []struct {
			name      string
			txn       ExecTxn
			wantRaw   []byte
			wantBytes func(TransactionEvidence) []byte
		}{
			{"summary", ExecTxn{Status: "errored", Evidence: summary}, nil,
				func(e TransactionEvidence) []byte { return e.Projection }},
			{"unsigned_envelope", ExecTxn{TxnID: fixtureTxnID, Status: "errored", Evidence: unsigned, EnvelopeRaw: unsigned}, unsigned,
				func(TransactionEvidence) []byte { return unsigned }},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				reqID := executingRequest(t, pool, svc, "ev-ac06-"+c.name)
				if c.txn.TxnID == uuid.Nil {
					c.txn.TxnID = uuid.Must(uuid.NewV7())
				}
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

// @ac AC-12
// Envelope bytes that sign another transaction than the journaled one are
// refused, and the journal is left unchanged.
func TestEvidence_MismatchedSignedIDRefused(t *testing.T) {
	t.Run("system-remediation-evidence/AC-12", func(t *testing.T) {
		ctx := context.Background()
		pool := freshPool(t)
		svc := NewService(pool, fakeEmitter(&[]emitCall{}))
		a, b := distinctVectors(t)
		reqID := executingRequest(t, pool, svc, "ev-ac12")
		txns := []ExecTxn{
			{TxnID: distinctIDA, Status: "committed", Evidence: a.Envelope, EnvelopeRaw: a.Envelope},
			// b signs distinctIDB, but is journaled under distinctIDA.
			{TxnID: distinctIDA, Status: "committed", Evidence: b.Envelope, EnvelopeRaw: b.Envelope},
		}
		if _, err := svc.RecordExecution(ctx, reqID, "ev-ac12", txns); !errors.Is(err, ErrEvidenceMismatch) {
			t.Errorf("RecordExecution: %v, want ErrEvidenceMismatch", err)
		}
		if snap := journalSnapshot(t, pool, reqID); snap != "" {
			t.Errorf("journal has %d rows after the refused write, want 0", strings.Count(snap, "\n"))
		}
		var status string
		if err := pool.QueryRow(ctx, `SELECT status FROM remediation_requests WHERE id = $1`, reqID).Scan(&status); err != nil {
			t.Fatalf("read request status: %v", err)
		}
		if status != string(StatusExecuting) {
			t.Errorf("request status %q after the refused write, want executing", status)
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
		cases := []struct {
			name, problem string
			raw           []byte
		}{
			{"malformed_signature", "malformed signature",
				envelopeEdit(t, base, func(m map[string]any) { m["signature"] = "not-base64!" })},
			{"signature_without_schema_version", "missing schema_version",
				envelopeEdit(t, base, func(m map[string]any) { delete(m, "schema_version") })},
			{"malformed_original_bytes", "not a JSON object",
				[]byte(`{"schema_version":"v2","transaction_id":`)},
			{"signature_missing_on_committed", "signature missing",
				envelopeEdit(t, base, func(m map[string]any) { delete(m, "signature"); delete(m, "signing_key_id") })},
			{"signed_id_differs_from_row", "signed transaction id differs from the row", a.Envelope},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				reqID := executingRequest(t, pool, svc, "ev-ac14-"+c.name)
				projection := c.raw
				if !json.Valid(projection) {
					projection = []byte("{}")
				}
				// Inserted directly: the writer refuses some of these, and the
				// reader must still classify a row that storage damage or
				// another writer left behind.
				if _, err := pool.Exec(ctx, `
					INSERT INTO remediation_transactions
						(id, request_id, ordinal, rule_id, kensa_txn_id, phase_result, evidence,
						 steps, pre_state, dry_run, applied_at, evidence_envelope_raw)
					VALUES ($1,$2,0,$3,$4,'committed',$5::jsonb,'[]'::jsonb,'[]'::jsonb,false,now(),$6::bytea)`,
					uuid.Must(uuid.NewV7()), reqID, "ev-ac14-"+c.name, fixtureTxnID.String(), string(projection), c.raw); err != nil {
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
