package protectedmutation

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/db/migrations"
	"github.com/Hanalyx/openwatch/internal/mutationjob"
	"github.com/Hanalyx/openwatch/internal/mutationresult"
	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/google/uuid"
)

const missingKeyMessage = "the Kensa evidence signing key /etc/openwatch/keys/kensa-evidence.key does not exist"

// recordNotStarted records one apply that did not start, through the real
// recorder and PostgreSQL. With a refusal it is the version 2 refused apply;
// without one, the reviewed catalog is closed after the claim, which gives a
// not_started receipt with no refusal. version is what the store writes.
func recordNotStarted(t *testing.T, f *storeFixture, refused *mutationresult.Refusal, version int) FinalizeResult {
	t.Helper()
	c := fixtureCoordinator(t, f)
	c.state.deps.Signing.Refused = refused
	f.store.state.documentVersion = version
	claim, budget := f.claim(t)
	if refused == nil {
		f.store.state.catalogReady = false
	}
	op, e := c.Prepare(f.ctx, claim, budget)
	if op == nil || e == nil {
		t.Fatal("the operation started", e)
	}
	out, _ := op.Finish(nil)
	frozen, e := f.store.FreezeTerminal(claim, out)
	if e != nil {
		t.Fatal(e)
	}
	result, e := f.store.Finalize(f.ctx, claim, frozen)
	if e != nil {
		t.Fatal("recording failed:", e)
	}
	f.store.state.catalogReady = true
	return result
}

type storedTerminal struct {
	action       uuid.UUID
	input        map[string]any
	decision     map[string]any
	inputBytes   []byte
	decisionHash []byte
}

func storedTerminalOf(t *testing.T, f *storeFixture) storedTerminal {
	t.Helper()
	var s storedTerminal
	var i, d []byte
	if e := f.pool.QueryRow(f.ctx, `SELECT action_id,input_bytes,decision_sha256,openwatch_mutation_document(input_bytes,'OW-MUTATION-INPUT/v1'),openwatch_mutation_document(decision_bytes,'OW-MUTATION-DECISION/v1') FROM mutation_receipts`).Scan(&s.action, &s.inputBytes, &s.decisionHash, &i, &d); e != nil {
		t.Fatal(e)
	}
	if decodeExact(i, &s.input) != nil || decodeExact(d, &s.decision) != nil {
		t.Fatal("stored documents are not JSON objects")
	}
	return s
}

// validate runs the stored receipt through the receipt validator with the
// given documents in place of its own.
func validate(f *storeFixture, action uuid.UUID, input, decision map[string]any) error {
	i, _ := json.Marshal(input)
	d, _ := json.Marshal(decision)
	_, e := f.pool.Exec(f.ctx, `SELECT openwatch_mutation_validate_input(r,$2::jsonb,$3::jsonb,a) FROM mutation_receipts r JOIN mutation_actions a ON a.id=r.action_id WHERE r.action_id=$1`, action, string(i), string(d))
	return e
}

func cloneDocument(t *testing.T, v map[string]any) map[string]any {
	t.Helper()
	raw, _ := json.Marshal(v)
	var out map[string]any
	if decodeExact(raw, &out) != nil {
		t.Fatal("clone")
	}
	return out
}

// decodeExact keeps JSON numbers exact: the documents hold nanosecond times.
func decodeExact(raw []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	return d.Decode(v)
}

func failureFacts(v map[string]any) map[string]any {
	return v["execution"].(map[string]any)["failure"].(map[string]any)
}

// @spec system-kensa-evidence-key
// @ac AC-06
// The closed refusal code set in PostgreSQL equals the Go set.
func TestRefusalCodeSetMatchesDatabase(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-06", func(t *testing.T) {
		f := newStoreFixture(t, true)
		var stored []string
		if e := f.pool.QueryRow(f.ctx, "SELECT openwatch_mutation_refusal_codes()").Scan(&stored); e != nil {
			t.Fatal(e)
		}
		want := slices.Clone(mutationresult.RefusalCodes)
		slices.Sort(stored)
		slices.Sort(want)
		if !slices.Equal(stored, want) || len(slices.Compact(slices.Clone(want))) != len(want) {
			t.Fatalf("database refusal codes %v differ from mutationresult.RefusalCodes %v", stored, want)
		}
	})
}

// @spec system-kensa-evidence-key
// @ac AC-06
// The receipt validator binds a version 2 refusal to its decision: the code
// and the refusal travel together, the code is from the closed set and equals
// the decision's, the message is one bounded line, and the decision says the
// operation did not start and was unavailable. Version 1 keeps 0078's closed
// key sets.
func TestReceiptRefusalClauses(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-06", func(t *testing.T) {
		f := newStoreFixture(t, true)
		recordNotStarted(t, f, &mutationresult.Refusal{Code: mutationresult.RefusalEvidenceKeyMissing, Message: missingKeyMessage}, documentVersion)
		s := storedTerminalOf(t, f)
		if s.decision["version"] != json.Number("2") || s.decision["code"] != mutationresult.RefusalEvidenceKeyMissing || failureFacts(s.input)["refusal"] == nil {
			t.Fatalf("stored refused receipt is not version 2 with its code: %v", s.decision)
		}
		if e := validate(f, s.action, s.input, s.decision); e != nil {
			t.Fatal("stored refused receipt does not validate:", e)
		}
		cases := []struct {
			name   string
			accept bool
			edit   func(i, d map[string]any)
		}{
			{"decision without code", false, func(i, d map[string]any) { delete(d, "code") }},
			{"refusal without code", false, func(i, d map[string]any) { delete(failureFacts(i), "refusal") }},
			{"unknown code", false, func(i, d map[string]any) {
				d["code"] = "made_up"
				failureFacts(i)["refusal"].(map[string]any)["code"] = "made_up"
			}},
			{"code differs from refusal", false, func(i, d map[string]any) { d["code"] = mutationresult.RefusalEngineUnavailable }},
			{"non-string code", false, func(i, d map[string]any) {
				d["code"] = 7
				failureFacts(i)["refusal"].(map[string]any)["code"] = 7
			}},
			{"extra refusal key", false, func(i, d map[string]any) { failureFacts(i)["refusal"].(map[string]any)["detail"] = "x" }},
			{"empty message", false, func(i, d map[string]any) { failureFacts(i)["refusal"].(map[string]any)["message"] = "" }},
			{"message of 513 bytes", false, func(i, d map[string]any) {
				failureFacts(i)["refusal"].(map[string]any)["message"] = strings.Repeat("m", mutationresult.MaxRefusalMessage+1)
			}},
			{"message of 512 bytes", true, func(i, d map[string]any) {
				failureFacts(i)["refusal"].(map[string]any)["message"] = strings.Repeat("m", mutationresult.MaxRefusalMessage)
			}},
			{"message with a newline", false, func(i, d map[string]any) {
				failureFacts(i)["refusal"].(map[string]any)["message"] = "line one\nline two"
			}},
			{"message with a replacement character", false, func(i, d map[string]any) {
				failureFacts(i)["refusal"].(map[string]any)["message"] = "bad � byte"
			}},
			{"decision not not_started", false, func(i, d map[string]any) { d["disposition"] = "failed" }},
			{"decision reason not unavailable", false, func(i, d map[string]any) { d["reason"] = "not_started" }},
			{"failure reason not unavailable", false, func(i, d map[string]any) { failureFacts(i)["primary_reason"] = "timeout" }},
			{"version 1 with a refusal", false, func(i, d map[string]any) { i["version"], d["version"] = 1, 1 }},
			{"versions differ", false, func(i, d map[string]any) { d["version"] = 1 }},
			{"version 3", false, func(i, d map[string]any) { i["version"], d["version"] = 3, 3 }},
		}
		for _, c := range cases {
			i, d := cloneDocument(t, s.input), cloneDocument(t, s.decision)
			c.edit(i, d)
			if e := validate(f, s.action, i, d); (e == nil) != c.accept {
				t.Errorf("%s: accepted=%v, want %v (%v)", c.name, e == nil, c.accept, e)
			}
		}
		// A version 1 terminal is 0078's: no refusal, no code, same validator.
		i, d := cloneDocument(t, s.input), cloneDocument(t, s.decision)
		delete(failureFacts(i), "refusal")
		delete(d, "code")
		i["version"], d["version"] = 1, 1
		if e := validate(f, s.action, i, d); e != nil {
			t.Fatal("a version 1 terminal without a refusal no longer validates:", e)
		}
		d["code"] = mutationresult.RefusalEvidenceKeyMissing
		if e := validate(f, s.action, i, d); e == nil {
			t.Fatal("a version 1 decision accepted a code")
		}
	})
}

// sameReceipt reports whether the one stored receipt still has the bytes it
// was written with.
func sameReceipt(t *testing.T, f *storeFixture, s storedTerminal) bool {
	t.Helper()
	now := storedTerminalOf(t, f)
	return now.action == s.action && bytes.Equal(now.inputBytes, s.inputBytes) && bytes.Equal(now.decisionHash, s.decisionHash)
}

// touchJob updates the receipt's job row and checks the deferred guards at
// once, which re-parse the stored input.
func touchJob(t *testing.T, f *storeFixture, action uuid.UUID) error {
	t.Helper()
	tx, e := f.pool.Begin(f.ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	if _, e = tx.Exec(f.ctx, "UPDATE job_queue SET last_error=last_error WHERE id=(SELECT job_id FROM mutation_actions WHERE id=$1)", action); e != nil {
		return e
	}
	_, e = tx.Exec(f.ctx, "SET CONSTRAINTS ALL IMMEDIATE")
	return e
}

func migration0079(t *testing.T) (up, down string) {
	t.Helper()
	raw, e := fs.ReadFile(migrations.FS(), "0079_mutation_refusal.sql")
	if e != nil {
		t.Fatal(e)
	}
	up, down, ok := strings.Cut(string(raw), "-- +goose Down")
	if !ok {
		t.Fatal("0079 has no down migration")
	}
	return up, down
}

// @spec system-kensa-evidence-key
// @ac AC-06
// Receipts the version 1 recorder stored stay valid under 0079: a signal
// claim and a job update, which re-parses the input, both succeed. So do
// they for a version 2 refused receipt. On a database holding only version 1
// receipts, 0079 goes down and up again.
func TestRefusalMigrationKeepsVersion1Receipts(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-06", func(t *testing.T) {
		f := newStoreFixture(t, true)
		result := recordNotStarted(t, f, nil, 1)
		s := storedTerminalOf(t, f)
		if s.decision["version"] != json.Number("1") || s.input["version"] != json.Number("1") {
			t.Fatalf("fixture receipt is not version 1: %v", s.decision["version"])
		}
		if _, claimed, e := f.store.ClaimSignals(f.ctx, result.Receipt); e != nil || !claimed {
			t.Fatal("version 1 receipt refused its signal claim:", claimed, e)
		}
		if e := touchJob(t, f, s.action); e != nil {
			t.Fatal("version 1 receipt no longer re-validates:", e)
		}
		up, down := migration0079(t)
		tx, e := f.pool.Begin(f.ctx)
		if e != nil {
			t.Fatal(e)
		}
		defer func() { _ = tx.Rollback(f.ctx) }()
		if _, e = tx.Exec(f.ctx, down); e != nil {
			t.Fatal("down refused on version 1 receipts:", e)
		}
		var present bool
		if e = tx.QueryRow(f.ctx, "SELECT to_regprocedure('openwatch_mutation_refusal_codes()') IS NOT NULL").Scan(&present); e != nil || present {
			t.Fatal("down left the refusal code set", e)
		}
		if _, e = tx.Exec(f.ctx, "UPDATE job_queue SET last_error=last_error WHERE id=(SELECT job_id FROM mutation_actions WHERE id=$1)", s.action); e != nil {
			t.Fatal(e)
		}
		if _, e = tx.Exec(f.ctx, "SET CONSTRAINTS ALL IMMEDIATE"); e != nil {
			t.Fatal("0078 no longer reads the version 1 receipt:", e)
		}
		if _, e = tx.Exec(f.ctx, up); e != nil {
			t.Fatal("up again failed:", e)
		}
		if e = tx.QueryRow(f.ctx, "SELECT to_regprocedure('openwatch_mutation_refusal_codes()') IS NOT NULL").Scan(&present); e != nil || !present {
			t.Fatal("up again did not restore the refusal code set", e)
		}
		if e = tx.Commit(f.ctx); e != nil {
			t.Fatal(e)
		}
		if !sameReceipt(t, f, s) {
			t.Fatal("the version 1 receipt changed")
		}

		g := newStoreFixture(t, true)
		refused := recordNotStarted(t, g, &mutationresult.Refusal{Code: mutationresult.RefusalEvidenceKeyMissing, Message: missingKeyMessage}, documentVersion)
		if _, claimed, e := g.store.ClaimSignals(g.ctx, refused.Receipt); e != nil || !claimed {
			t.Fatal("version 2 receipt refused its signal claim:", claimed, e)
		}
		if e := touchJob(t, g, storedTerminalOf(t, g).action); e != nil {
			t.Fatal("version 2 receipt does not re-validate:", e)
		}
	})
}

// @spec system-kensa-evidence-key
// @ac AC-06
// 0078 cannot read a version 2 receipt, and the deferred guard re-parses a
// receipt whenever its job row changes. So 0079 down refuses while any
// version 2 receipt exists, and leaves it as it was.
func TestRefusalMigrationDownRefusesVersion2(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-06", func(t *testing.T) {
		f := newStoreFixture(t, true)
		recordNotStarted(t, f, &mutationresult.Refusal{Code: mutationresult.RefusalEvidenceKeyMissing, Message: missingKeyMessage}, documentVersion)
		s := storedTerminalOf(t, f)
		_, down := migration0079(t)
		tx, e := f.pool.Begin(f.ctx)
		if e != nil {
			t.Fatal(e)
		}
		_, e = tx.Exec(f.ctx, down)
		_ = tx.Rollback(f.ctx)
		if e == nil || !strings.Contains(e.Error(), "version 2 mutation receipts exist") {
			t.Fatal("down did not refuse with a version 2 receipt stored:", e)
		}
		if !sameReceipt(t, f, s) {
			t.Fatal("refused down changed the version 2 receipt")
		}
		var present bool
		if e = f.pool.QueryRow(f.ctx, "SELECT to_regprocedure('openwatch_mutation_refusal_codes()') IS NOT NULL").Scan(&present); e != nil || !present {
			t.Fatal("refused down removed 0079", e)
		}
		if e = touchJob(t, f, s.action); e != nil {
			t.Fatal("the version 2 receipt no longer re-validates after the refused down:", e)
		}
	})
}

// @spec system-kensa-evidence-key
// @ac AC-06
// A refused apply is not attempted again: no job remains to run, and a
// repeated enqueue reports the finished outcome instead of creating a second
// apply, which the database would refuse in any case.
func TestRefusedApplyIsNotAttemptedAgain(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-06", func(t *testing.T) {
		f := newStoreFixture(t, true)
		recordNotStarted(t, f, &mutationresult.Refusal{Code: mutationresult.RefusalEvidenceKeyMissing, Message: missingKeyMessage}, documentVersion)
		s := storedTerminalOf(t, f)
		if _, _, e := queue.Dequeue(f.ctx, f.pool); !errors.Is(e, queue.ErrNoJob) {
			t.Fatal("a job remains after the refused apply:", e)
		}
		again, e := f.store.Enqueue(f.ctx, EnqueueRequest{RequestID: f.request, Kind: mutationjob.Apply, Actor: audit.SystemActor()})
		if e != nil || !again.Existing || again.Finished != "not_started" || again.ActionID != s.action || again.Attempt != 1 {
			t.Fatal("a refused apply must replay its outcome", again, e)
		}
		var applies int
		if e = f.pool.QueryRow(f.ctx, "SELECT count(*) FROM mutation_actions WHERE request_id=$1 AND kind='apply'", f.request).Scan(&applies); e != nil || applies != 1 {
			t.Fatal("apply actions", applies, e)
		}
		if _, _, e := queue.Dequeue(f.ctx, f.pool); !errors.Is(e, queue.ErrNoJob) {
			t.Fatal("the repeated enqueue queued a job:", e)
		}
	})
}

// @spec system-kensa-evidence-key
// @ac AC-06
// The stored-document reader admits versions 1 and 2 only. TestReceiptRefusalClauses
// calls the validator with parsed documents, so this bound is checked here, on
// the bytes a receipt stores.
func TestTerminalDocumentVersionBound(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-06", func(t *testing.T) {
		f := newStoreFixture(t, true)
		for _, c := range []struct {
			version string
			accept  bool
		}{{"1", true}, {"2", true}, {"3", false}, {"0", false}, {`"2"`, false}, {"null", false}} {
			raw := append([]byte("OW-MUTATION-INPUT/v1\x00"), []byte(`{"version":`+c.version+`}`)...)
			var version string
			e := f.pool.QueryRow(f.ctx, `SELECT openwatch_mutation_document($1,'OW-MUTATION-INPUT/v1')->>'version'`, raw).Scan(&version)
			if (e == nil) != c.accept {
				t.Errorf("version %s: accepted=%v, want %v (%v)", c.version, e == nil, c.accept, e)
			}
		}
	})
}
