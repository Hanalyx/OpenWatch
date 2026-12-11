//go:build openwatch_adapter_fixture

package credprotect

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/connprofile"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

var sudoSchemaTables = []string{"credprotect_sudo_host_policy", "credprotect_sudo_account_gates",
	"credprotect_sudo_challenges", "credprotect_sudo_evidence", "credprotect_sudo_profiles",
	"credprotect_sudo_submission_bindings", "credprotect_sudo_revocations", "credprotect_sudo_policy_events"}

func sudoSchemaObject(t *testing.T, data []byte) map[string]any {
	t.Helper()
	var row map[string]any
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(&row); err != nil {
		t.Fatal(err)
	}
	return row
}

func sudoSchemaClone(t *testing.T, row map[string]any, patch map[string]any) map[string]any {
	t.Helper()
	out := sudoSchemaObject(t, jsonBytes(row))
	for key, value := range patch {
		out[key] = value
	}
	return out
}

func sudoSchemaRow(t *testing.T, sf *sudoFixture, table, key string, id any) map[string]any {
	t.Helper()
	var data []byte
	if err := sf.f.pool.QueryRow(boundedCtx(t), `SELECT to_jsonb(r) FROM `+pgx.Identifier{table}.Sanitize()+
		` r WHERE `+pgx.Identifier{key}.Sanitize()+`=$1`, id).Scan(&data); err != nil {
		t.Fatal(err)
	}
	return sudoSchemaObject(t, data)
}

func sudoSchemaInsert(ctx context.Context, tx pgx.Tx, table string, row map[string]any) error {
	name := pgx.Identifier{table}.Sanitize()
	_, err := tx.Exec(ctx, `INSERT INTO `+name+` SELECT * FROM jsonb_populate_record(NULL::`+name+`,$1::jsonb)`, jsonBytes(row))
	return err
}

func sudoSchemaSetupInsert(t *testing.T, tx pgx.Tx, table string, row map[string]any) {
	t.Helper()
	if err := sudoSchemaInsert(boundedCtx(t), tx, table, row); err != nil {
		t.Fatalf("schema positive setup failed for %s: %v", table, err)
	}
}

// Each rejected write is isolated in a real transaction. Valid controls also
// force deferred constraints, then roll back without changing the fixture.
func sudoSchemaAttempt(t *testing.T, sf *sudoFixture, rejection string, fn func(pgx.Tx) error) {
	t.Helper()
	before := sudoAcceptanceSnapshot(t, sf.f)
	ctx := boundedCtx(t)
	tx, err := sf.f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	err = fn(tx)
	if err == nil {
		_, err = tx.Exec(ctx, `SET CONSTRAINTS ALL IMMEDIATE`)
	}
	_ = tx.Rollback(ctx)
	if rejection == "" {
		if err != nil {
			t.Fatalf("valid schema control refused: %v", err)
		}
	} else {
		var pgerr *pgconn.PgError
		if !errors.As(err, &pgerr) || !strings.Contains(pgerr.Code+" "+pgerr.Message, rejection) {
			t.Fatalf("schema accepted malformed write or refused for another reason: want %q got %v", rejection, err)
		}
	}
	wantSudoAcceptanceSnapshot(t, sf.f, before)
}

func sudoSchemaBytea(data []byte) string { return `\x` + hex.EncodeToString(data) }

// These are actual authenticated fixture receipt values, inserted separately
// so malformed profile INSERTs cannot hide behind evidence uniqueness errors.
func sudoSchemaReceiptRows(t *testing.T, sf *sudoFixture, c SudoValidationChallenge) (map[string]any, map[string]any) {
	t.Helper()
	raw := sf.artifact(c)
	var envelope struct{ Receipt sudoReceipt }
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	r := envelope.Receipt
	artifact, proof := sha256.Sum256(raw), sha256.Sum256(r.Proof)
	eid := newID()
	e := map[string]any{"id": eid, "challenge_id": c.id, "source_id": c.context.SourceID,
		"source_version": c.context.SourceVersion, "source_manifest_digest": sudoSchemaBytea(c.context.SourceManifestDigest[:]),
		"artifact_digest": sudoSchemaBytea(artifact[:]), "proof_digest": sudoSchemaBytea(proof[:]), "verified_proof": sudoSchemaBytea(r.Proof),
		"claims": r, "validated_at": r.ValidatedAt, "expires_at": r.ExpiresAt}
	revision := int64(1)
	if c.context.PriorProfileID != uuid.Nil {
		if err := sf.f.pool.QueryRow(boundedCtx(t), `SELECT revision+1 FROM credprotect_sudo_profiles WHERE id=$1`, c.context.PriorProfileID).Scan(&revision); err != nil {
			t.Fatal(err)
		}
	}
	d := c.context.Descriptor
	p := map[string]any{"id": newID(), "family_id": c.context.FamilyID, "revision": revision, "prior_profile_id": nullableID(c.context.PriorProfileID),
		"evidence_id": eid, "gate_id": c.context.GateID, "policy_id": c.context.PolicyID, "account_epoch": c.context.AccountEpoch,
		"policy_epoch": c.context.PolicyEpoch, "host_revision": c.context.HostRevision, "exact_login": c.context.ExactLogin,
		"format": d.FormatVersion, "invocation_digest": sudoSchemaBytea(d.Digest[:]), "purpose": d.Purpose,
		"target": d.Target, "mode": d.Mode, "expires_at": r.ExpiresAt, "created_at": r.ValidatedAt}
	return e, p
}

// Build a real retained graph, plus a row in each table with no incoming FK.
// Missing deletion guards must not be masked by a referenced child's FK.
func sudoSchemaRetainedGraph(t *testing.T) (*sudoFixture, map[string]map[string]any) {
	t.Helper()
	sf := newSudoFixture(t)
	ctx := boundedCtx(t)
	ref := sf.issue(t)
	sub := sf.reserve(t, ref)
	if _, err := sf.f.StoreBase().Settle(ctx, sub.ID, OutcomeUnsupportedProfile); err != nil {
		t.Fatal(err)
	}
	if err := NewSudoProfileAdministrator(sf.f.StoreBase()).Revoke(ctx, ref.id,
		SudoEvidenceActor{sf.f.user, newID(), "second retained revocation"}); err != nil {
		t.Fatal(err)
	}
	hints := connprofile.NewStore(sf.f.pool)
	for _, mode := range []connprofile.SudoMode{connprofile.SudoPassword, connprofile.SudoNopasswd} {
		if err := hints.RecordSudoMode(ctx, sf.host, mode); err != nil {
			t.Fatal(err)
		}
	}
	unusedProfile := sf.issue(t)
	c := sf.begin(t)
	e, _ := sudoSchemaReceiptRows(t, sf, c)
	tx, err := sf.f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	sudoSchemaSetupInsert(t, tx, "credprotect_sudo_evidence", e)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	unusedChallenge := sf.begin(t)
	host := sf.f.host()
	if _, err := sf.f.pool.Exec(ctx, `SELECT openwatch_sudo_begin_policy_write($1)`, host); err != nil {
		t.Fatal(err)
	}
	var policy, root uuid.UUID
	if err := sf.f.pool.QueryRow(ctx, `SELECT id FROM credprotect_sudo_host_policy WHERE host_id=$1`, host).Scan(&policy); err != nil {
		t.Fatal(err)
	}
	if err := sf.f.StoreBase().inTx(ctx, func(tx pgx.Tx) error {
		var err error
		root, err = ensureRoot(ctx, tx, "unreferenced-gate", sf.f.clock.Now())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	gate := newID()
	if _, err := sf.f.pool.Exec(ctx, `INSERT INTO credprotect_sudo_account_gates(id,host_policy_id,root_id,epoch,created_at)
		SELECT $1,id,$2,1,clock_timestamp() FROM credprotect_sudo_host_policy WHERE host_id=$3`, gate, root, sf.host); err != nil {
		t.Fatal(err)
	}
	ids := map[string]any{"credprotect_sudo_host_policy": policy, "credprotect_sudo_account_gates": gate,
		"credprotect_sudo_challenges": unusedChallenge.id, "credprotect_sudo_evidence": e["id"],
		"credprotect_sudo_profiles": unusedProfile.id, "credprotect_sudo_submission_bindings": sub.ID}
	for _, table := range []string{"credprotect_sudo_revocations", "credprotect_sudo_policy_events"} {
		var id uuid.UUID
		if err := sf.f.pool.QueryRow(ctx, `SELECT id FROM `+pgx.Identifier{table}.Sanitize()+` WHERE to_epoch=2`).Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids[table] = id
	}
	rows := make(map[string]map[string]any)
	for _, table := range sudoSchemaTables {
		key := "id"
		if table == "credprotect_sudo_submission_bindings" {
			key = "submission_id"
		}
		rows[table] = sudoSchemaRow(t, sf, table, key, ids[table])
		children, err := sf.f.pool.Query(ctx, `SELECT c.conrelid::regclass::text,a.attname FROM pg_constraint c
			JOIN pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=c.conkey[1]
			WHERE c.contype='f' AND c.confrelid=$1::regclass`, table)
		if err != nil {
			t.Fatal(err)
		}
		var refs [][2]string
		for children.Next() {
			var child, col string
			if err := children.Scan(&child, &col); err != nil {
				t.Fatal(err)
			}
			refs = append(refs, [2]string{child, col})
		}
		children.Close()
		if err := children.Err(); err != nil {
			t.Fatal(err)
		}
		for _, ref := range refs {
			var n int
			if err := sf.f.pool.QueryRow(ctx, `SELECT count(*) FROM `+pgx.Identifier{ref[0]}.Sanitize()+` WHERE `+
				pgx.Identifier{ref[1]}.Sanitize()+`=$1`, ids[table]).Scan(&n); err != nil || n != 0 {
				t.Fatalf("unreferenced row control failed: %s referenced by %s: %v", table, ref[0], err)
			}
		}
	}
	return sf, rows
}

func sudoSchemaChanged(value any) any {
	switch v := value.(type) {
	case nil:
		return newID()
	case json.Number:
		return json.Number("9")
	case string:
		if _, err := uuid.Parse(v); err == nil {
			return newID()
		}
		if when, err := time.Parse(time.RFC3339Nano, v); err == nil {
			return when.Add(time.Second)
		}
		if strings.HasPrefix(v, `\x`) {
			return v + "01"
		}
		return v + "-changed"
	default:
		return map[string]any{"changed": true}
	}
}

// @spec system-credential-protection
// @ac AC-93
func TestSudoSchemaRetentionAndImmutableColumns(t *testing.T) {
	t.Run("system-credential-protection/AC-93", func(t *testing.T) {
		sf, rows := sudoSchemaRetainedGraph(t)
		for _, table := range sudoSchemaTables {
			t.Run(table, func(t *testing.T) {
				row := rows[table]
				key := "id"
				if table == "credprotect_sudo_submission_bindings" {
					key = "submission_id"
				}
				for _, op := range []string{"delete-unreferenced", "truncate-cascade"} {
					t.Run(op, func(t *testing.T) {
						sudoSchemaAttempt(t, sf, "retained sudo state is immutable", func(tx pgx.Tx) error {
							if op == "delete-unreferenced" {
								_, err := tx.Exec(boundedCtx(t), `DELETE FROM `+pgx.Identifier{table}.Sanitize()+
									` WHERE `+pgx.Identifier{key}.Sanitize()+`=$1`, row[key])
								return err
							}
							_, err := tx.Exec(boundedCtx(t), `TRUNCATE `+pgx.Identifier{table}.Sanitize()+` CASCADE`)
							return err
						})
					})
				}
				for col, value := range row {
					t.Run("immutable/"+col, func(t *testing.T) {
						message := "retained sudo state is immutable"
						if table == "credprotect_sudo_host_policy" {
							message = "policy changes require linked events"
						} else if table == "credprotect_sudo_account_gates" {
							message = "gate changes require linked events"
						}
						sudoSchemaAttempt(t, sf, message, func(tx pgx.Tx) error {
							name, column := pgx.Identifier{table}.Sanitize(), pgx.Identifier{col}.Sanitize()
							_, err := tx.Exec(boundedCtx(t), `UPDATE `+name+` old SET `+column+`=changed.`+column+
								` FROM jsonb_populate_record(NULL::`+name+`,$1::jsonb) changed WHERE old.`+pgx.Identifier{key}.Sanitize()+`=$2`,
								jsonBytes(map[string]any{col: sudoSchemaChanged(value)}), row[key])
							return err
						})
					})
				}
			})
		}
	})
}

type sudoSchemaMutation struct {
	name, rejection string
	patch           map[string]any
}

// @spec system-credential-protection
// @ac AC-93
func TestSudoSchemaInitialCoordinationAndCounterReset(t *testing.T) {
	t.Run("system-credential-protection/AC-93", func(t *testing.T) {
		sf, _ := sudoSchemaRetainedGraph(t)
		ctx := boundedCtx(t)
		c := sf.begin(t)
		policy := sudoSchemaRow(t, sf, "credprotect_sudo_host_policy", "id", c.context.PolicyID)
		gate := sudoSchemaRow(t, sf, "credprotect_sudo_account_gates", "id", c.context.GateID)
		if policy["epoch"] != json.Number("3") || gate["epoch"] != json.Number("3") {
			t.Fatal("counter-reset control must first advance both counters through real events")
		}
		for _, table := range []string{"credprotect_sudo_host_policy", "credprotect_sudo_account_gates"} {
			row, reason := policy, "policy changes require linked events"
			if table == "credprotect_sudo_account_gates" {
				row, reason = gate, "gate changes require linked events"
			}
			for _, operation := range []string{"reset", "skip", "upsert-reset", "delete-reinsert"} {
				t.Run(table+"/"+operation, func(t *testing.T) {
					reject := reason
					if operation == "delete-reinsert" {
						reject = "retained sudo state is immutable"
					}
					sudoSchemaAttempt(t, sf, reject, func(tx pgx.Tx) error {
						name := pgx.Identifier{table}.Sanitize()
						switch operation {
						case "reset", "skip":
							epoch := 1
							if operation == "skip" {
								epoch = 5
							}
							_, err := tx.Exec(ctx, `UPDATE `+name+` SET epoch=$1 WHERE id=$2`, epoch, row["id"])
							return err
						case "upsert-reset":
							if _, err := tx.Exec(ctx, `SELECT openwatch_sudo_policy_guard($1,true)`, sf.host); err != nil {
								t.Fatal("guard setup", err)
							}
							reset := sudoSchemaClone(t, row, map[string]any{"epoch": 1, "last_event_id": nil})
							_, err := tx.Exec(ctx, `INSERT INTO `+name+` SELECT * FROM jsonb_populate_record(NULL::`+name+`,$1::jsonb)
								ON CONFLICT(id) DO UPDATE SET epoch=excluded.epoch,last_event_id=excluded.last_event_id`, jsonBytes(reset))
							return err
						default:
							if _, err := tx.Exec(ctx, `DELETE FROM `+name+` WHERE id=$1`, row["id"]); err != nil {
								return err
							}
							return sudoSchemaInsert(ctx, tx, table, row)
						}
					})
				})
			}
		}
		sudoSchemaAttempt(t, sf, "", func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `SELECT openwatch_sudo_begin_policy_write($1)`, sf.host)
			return err
		})
		// INSERT hosts has no policy side effects. Known fields therefore exist
		// before the first policy row, as on a populated upgrade.
		host := newID()
		if _, err := sf.f.pool.Exec(ctx, `INSERT INTO hosts(id,hostname,ip_address,created_by,os_family)
			VALUES($1,$2,'192.0.2.50',$3,'rhel')`, host, "schema-"+host.String(), sf.f.user); err != nil {
			t.Fatal(err)
		}
		var canonical []byte
		if err := sf.f.pool.QueryRow(ctx, `SELECT openwatch_sudo_projection($1)`, host).Scan(&canonical); err != nil {
			t.Fatal(err)
		}
		initial := sudoSchemaClone(t, policy, map[string]any{"id": newID(), "host_id": host, "epoch": 1,
			"last_event_id": nil, "projection": sudoSchemaObject(t, canonical)})
		for _, change := range []sudoSchemaMutation{
			{"valid-policy", "", nil},
			{"zero-epoch", "invalid initial policy projection", map[string]any{"epoch": 0}},
			{"noninitial-epoch", "invalid initial policy projection", map[string]any{"epoch": 2}},
			{"max-initial-epoch", "invalid initial policy projection", map[string]any{"epoch": json.Number("9223372036854775807")}},
			{"overflow", "22003", map[string]any{"epoch": json.Number("9223372036854775808")}},
			{"last-event", "invalid initial policy projection", map[string]any{"last_event_id": policy["last_event_id"]}},
			{"empty-over-known", "invalid initial policy projection", map[string]any{"projection": map[string]any{}}},
			{"unknown-over-known", "invalid initial policy projection", map[string]any{"projection": map[string]any{"hosts": nil}}},
			{"null-projection", "invalid initial policy projection", map[string]any{"projection": nil}},
			{"missing-host", "initial policy host missing", map[string]any{"host_id": newID()}},
		} {
			t.Run("initial-policy/"+change.name, func(t *testing.T) {
				sudoSchemaAttempt(t, sf, change.rejection, func(tx pgx.Tx) error {
					if _, err := tx.Exec(ctx, `SELECT openwatch_sudo_policy_guard($1,true)`, host); err != nil {
						t.Fatal(err)
					}
					return sudoSchemaInsert(ctx, tx, "credprotect_sudo_host_policy", sudoSchemaClone(t, initial, change.patch))
				})
			})
		}
		for _, shared := range []bool{false, true} {
			t.Run(fmt.Sprintf("initial-policy/exclusive-guard-required/shared_%v", shared), func(t *testing.T) {
				sudoSchemaAttempt(t, sf, "invalid initial policy projection", func(tx pgx.Tx) error {
					if shared {
						if _, err := tx.Exec(ctx, `SELECT openwatch_sudo_policy_guard($1,false)`, host); err != nil {
							t.Fatal(err)
						}
					}
					return sudoSchemaInsert(ctx, tx, "credprotect_sudo_host_policy", initial)
				})
			})
		}
		var root uuid.UUID
		if err := sf.f.StoreBase().inTx(ctx, func(tx pgx.Tx) error {
			var err error
			root, err = ensureRoot(ctx, tx, "initial-gate-root", sf.f.clock.Now())
			return err
		}); err != nil {
			t.Fatal(err)
		}
		directory := sf.f.directory("schema-directory", "initial-gate-root", AdmissionUsable)
		initialGate := sudoSchemaClone(t, gate, map[string]any{"id": newID(), "root_id": root, "epoch": 1, "last_event_id": nil})
		for _, change := range []sudoSchemaMutation{
			{"valid-gate", "", nil},
			{"zero-epoch", "invalid initial account gate", map[string]any{"epoch": 0}},
			{"noninitial-epoch", "invalid initial account gate", map[string]any{"epoch": 2}},
			{"max-initial-epoch", "invalid initial account gate", map[string]any{"epoch": json.Number("9223372036854775807")}},
			{"overflow", "22003", map[string]any{"epoch": json.Number("9223372036854775808")}},
			{"last-event", "invalid initial account gate", map[string]any{"last_event_id": gate["last_event_id"]}},
			{"wrong-root-scope", "invalid initial account gate", map[string]any{"root_id": directory}},
			{"missing-root", "invalid initial account gate", map[string]any{"root_id": newID()}},
			{"missing-policy", "23503", map[string]any{"host_policy_id": newID()}},
		} {
			t.Run("initial-gate/"+change.name, func(t *testing.T) {
				sudoSchemaAttempt(t, sf, change.rejection, func(tx pgx.Tx) error {
					return sudoSchemaInsert(ctx, tx, "credprotect_sudo_account_gates", sudoSchemaClone(t, initialGate, change.patch))
				})
			})
		}
	})
}

// @spec system-credential-protection
// @ac AC-93
func TestSudoSchemaChallengeAndReceiptRejections(t *testing.T) {
	t.Run("system-credential-protection/AC-93", func(t *testing.T) {
		sf := newSudoFixture(t)
		c := sf.begin(t)
		row := sudoSchemaRow(t, sf, "credprotect_sudo_challenges", "id", c.id)
		challenge := sudoSchemaClone(t, row, map[string]any{"id": newID(), "action_id": newID(), "family_id": newID()})
		changes := []sudoSchemaMutation{
			{"valid", "", nil},
			{"empty-source", "23514", map[string]any{"source_id": ""}},
			{"empty-version", "23514", map[string]any{"source_version": ""}},
			{"short-manifest", "23514", map[string]any{"source_manifest_digest": sudoSchemaBytea(make([]byte, 31))}},
			{"long-manifest", "23514", map[string]any{"source_manifest_digest": sudoSchemaBytea(make([]byte, 33))}},
			{"missing-actor", "23502", map[string]any{"actor_id": nil}},
			{"empty-basis", "23514", map[string]any{"basis": " "}},
			{"same-action", "23505", map[string]any{"action_id": row["action_id"]}},
			{"account-epoch-zero", "invalid sudo challenge binding", map[string]any{"account_epoch": 0}},
			{"account-epoch-stale", "invalid sudo challenge binding", map[string]any{"account_epoch": 2}},
			{"policy-epoch-zero", "invalid sudo challenge binding", map[string]any{"policy_epoch": 0}},
			{"policy-epoch-stale", "invalid sudo challenge binding", map[string]any{"policy_epoch": 2}},
			{"epoch-overflow", "22003", map[string]any{"account_epoch": json.Number("9223372036854775808")}},
			{"wrong-gate", "invalid sudo challenge binding", map[string]any{"gate_id": newID()}},
			{"wrong-policy", "invalid sudo challenge binding", map[string]any{"policy_id": newID()}},
			{"deadline-equality", "23514", map[string]any{"not_after": c.context.StartedAt}},
		}
		for _, field := range []string{"account_snapshot", "descriptor"} {
			for _, key := range func() []string {
				var out []string
				for key := range row[field].(map[string]any) {
					out = append(out, key)
				}
				return out
			}() {
				for _, malformed := range []string{"missing", "null", "wrong-type"} {
					value := sudoSchemaClone(t, row[field].(map[string]any), nil)
					switch malformed {
					case "missing":
						delete(value, key)
					case "null":
						value[key] = nil
					default:
						value[key] = true
					}
					changes = append(changes, sudoSchemaMutation{field + "/" + key + "/" + malformed, "invalid sudo challenge binding", map[string]any{field: value}})
				}
			}
			changes = append(changes, sudoSchemaMutation{field + "/unknown-key", "invalid sudo challenge binding",
				map[string]any{field: sudoSchemaClone(t, row[field].(map[string]any), map[string]any{"extra": "untrusted"})}})
		}
		for _, pair := range []struct {
			field, key string
			value      any
			reason     string
		}{
			{"descriptor", "digest", "ab", "invalid sudo challenge binding"},
			{"descriptor", "digest", strings.Repeat("A", 64), "invalid sudo challenge binding"},
			{"descriptor", "format_version", "v2", "invalid sudo challenge binding"},
			{"descriptor", "purpose", "other", "invalid sudo challenge binding"},
			{"descriptor", "target", "other", "invalid sudo challenge binding"},
			{"descriptor", "mode", "cached", "invalid sudo challenge binding"},
			{"descriptor", "username", "other", "invalid sudo challenge binding"},
			{"descriptor", "host_id", newID(), "invalid sudo challenge binding"},
			{"account_snapshot", "effective_login", " ", "invalid sudo challenge binding"},
			{"account_snapshot", "host_revision", 0, "invalid sudo challenge binding"},
			{"account_snapshot", "credential_revision", -1, "invalid sudo challenge binding"},
			{"account_snapshot", "host_revision", json.Number("9223372036854775808"), "22003"},
			{"account_snapshot", "port", 0, "invalid sudo challenge binding"},
			{"account_snapshot", "port", 65536, "invalid sudo challenge binding"},
			{"account_snapshot", "port", json.Number("2147483648"), "22003"},
		} {
			changes = append(changes, sudoSchemaMutation{pair.field + "/" + pair.key + fmt.Sprint(pair.value), pair.reason,
				map[string]any{pair.field: sudoSchemaClone(t, row[pair.field].(map[string]any), map[string]any{pair.key: pair.value})}})
		}
		for _, change := range changes {
			t.Run("challenge/"+change.name, func(t *testing.T) {
				sudoSchemaAttempt(t, sf, change.rejection, func(tx pgx.Tx) error {
					return sudoSchemaInsert(boundedCtx(t), tx, "credprotect_sudo_challenges", sudoSchemaClone(t, challenge, change.patch))
				})
			})
		}
		evidence, _ := sudoSchemaReceiptRows(t, sf, c)
		for _, change := range []sudoSchemaMutation{
			{"valid", "", nil},
			{"source", "invalid sudo receipt binding", map[string]any{"source_id": "other"}},
			{"version", "invalid sudo receipt binding", map[string]any{"source_version": "2"}},
			{"manifest", "invalid sudo receipt binding", map[string]any{"source_manifest_digest": sudoSchemaBytea(make([]byte, 32))}},
			{"short-artifact", "23514", map[string]any{"artifact_digest": sudoSchemaBytea(make([]byte, 31))}},
			{"long-artifact", "23514", map[string]any{"artifact_digest": sudoSchemaBytea(make([]byte, 33))}},
			{"short-proof-digest", "23514", map[string]any{"proof_digest": sudoSchemaBytea(make([]byte, 31))}},
			{"wrong-proof-digest", "23514", map[string]any{"proof_digest": sudoSchemaBytea(make([]byte, 32))}},
			{"empty-proof", "23514", map[string]any{"verified_proof": sudoSchemaBytea(nil)}},
			{"claims-shape", "23514", map[string]any{"claims": []any{}}},
			{"validated-before-start", "invalid sudo receipt binding", map[string]any{"validated_at": c.context.StartedAt.Add(-time.Microsecond)}},
			{"validated-at-deadline", "invalid sudo receipt binding", map[string]any{"validated_at": c.context.NotAfter}},
			{"expiry-equality", "23514", map[string]any{"expires_at": c.context.StartedAt}},
			{"missing-challenge", "P0002", map[string]any{"challenge_id": newID()}},
		} {
			t.Run("evidence/"+change.name, func(t *testing.T) {
				sudoSchemaAttempt(t, sf, change.rejection, func(tx pgx.Tx) error {
					return sudoSchemaInsert(boundedCtx(t), tx, "credprotect_sudo_evidence", sudoSchemaClone(t, evidence, change.patch))
				})
			})
		}
	})
}

// @spec system-credential-protection
// @ac AC-93
func TestSudoSchemaProfilePredecessorAndBinding(t *testing.T) {
	t.Run("system-credential-protection/AC-93", func(t *testing.T) {
		sf := newSudoFixture(t)
		ctx := boundedCtx(t)
		first := sf.begin(t)
		evidence, profile := sudoSchemaReceiptRows(t, sf, first)
		changes := []sudoSchemaMutation{
			{"valid", "", nil},
			{"revision-zero", "23514", map[string]any{"revision": 0}},
			{"first-revision-skips", "23514", map[string]any{"revision": 2}},
			{"max-first-revision", "23514", map[string]any{"revision": json.Number("9223372036854775807")}},
			{"revision-overflow", "22003", map[string]any{"revision": json.Number("9223372036854775808")}},
			{"evidence-missing", "P0002", map[string]any{"evidence_id": newID()}},
		}
		for _, key := range []string{"family_id", "prior_profile_id", "gate_id", "policy_id", "account_epoch", "policy_epoch",
			"host_revision", "exact_login", "format", "invocation_digest", "purpose", "target", "mode", "expires_at"} {
			// Round-trip to database JSON representation for a real distinct value.
			value := sudoSchemaObject(t, jsonBytes(profile))[key]
			changes = append(changes, sudoSchemaMutation{"receipt-binding/" + key, "profile differs from authenticated receipt",
				map[string]any{key: sudoSchemaChanged(value)}})
		}
		for _, change := range changes {
			t.Run("profile/"+change.name, func(t *testing.T) {
				sudoSchemaAttempt(t, sf, change.rejection, func(tx pgx.Tx) error {
					sudoSchemaSetupInsert(t, tx, "credprotect_sudo_evidence", evidence)
					return sudoSchemaInsert(ctx, tx, "credprotect_sudo_profiles", sudoSchemaClone(t, profile, change.patch))
				})
			})
		}
		ref, err := sf.issuer.Commit(ctx, first, sf.artifact(first))
		if err != nil {
			t.Fatal(err)
		}
		for _, duplicate := range []string{"challenge-evidence", "profile-evidence"} {
			t.Run("unique/"+duplicate, func(t *testing.T) {
				sudoSchemaAttempt(t, sf, "23505", func(tx pgx.Tx) error {
					if duplicate == "challenge-evidence" {
						return sudoSchemaInsert(ctx, tx, "credprotect_sudo_evidence", evidence)
					}
					current := sudoSchemaRow(t, sf, "credprotect_sudo_profiles", "id", ref.id)
					return sudoSchemaInsert(ctx, tx, "credprotect_sudo_profiles", sudoSchemaClone(t, current, map[string]any{"id": newID()}))
				})
			})
		}
		next, err := sf.issuer.Begin(ctx, SudoValidationRequest{Account: sf.auth.Account(), Descriptor: sf.descriptor,
			Actor: SudoEvidenceActor{sf.f.user, newID(), "schema successor"}, FamilyID: first.context.FamilyID})
		if err != nil {
			t.Fatal(err)
		}
		nextEvidence, nextProfile := sudoSchemaReceiptRows(t, sf, next)
		for _, change := range []sudoSchemaMutation{
			{"valid", "", nil},
			{"skipped-successor", "profile predecessor differs", map[string]any{"revision": 3}},
			{"successor-rolls-back", "profile predecessor differs", map[string]any{"revision": 1}},
			{"max-successor", "profile predecessor differs", map[string]any{"revision": json.Number("9223372036854775807")}},
		} {
			t.Run("predecessor/"+change.name, func(t *testing.T) {
				sudoSchemaAttempt(t, sf, change.rejection, func(tx pgx.Tx) error {
					sudoSchemaSetupInsert(t, tx, "credprotect_sudo_evidence", nextEvidence)
					return sudoSchemaInsert(ctx, tx, "credprotect_sudo_profiles", sudoSchemaClone(t, nextProfile, change.patch))
				})
			})
		}
		for _, changeFamily := range []bool{false, true} {
			t.Run(fmt.Sprintf("predecessor/changed-family_%v", changeFamily), func(t *testing.T) {
				altered := next
				altered.id = newID()
				altered.context.ChallengeID = altered.id
				altered.context.Actor.ActionID = newID()
				if changeFamily {
					altered.context.FamilyID = newID()
				} else {
					altered.context.Descriptor.Digest[0] ^= 1
				}
				challenge := sudoSchemaRow(t, sf, "credprotect_sudo_challenges", "id", next.id)
				challenge = sudoSchemaClone(t, challenge, map[string]any{"id": altered.id, "action_id": altered.context.Actor.ActionID,
					"family_id": altered.context.FamilyID, "descriptor": altered.context.Descriptor})
				e, p := sudoSchemaReceiptRows(t, sf, altered)
				sudoSchemaAttempt(t, sf, "profile predecessor differs", func(tx pgx.Tx) error {
					sudoSchemaSetupInsert(t, tx, "credprotect_sudo_challenges", challenge)
					sudoSchemaSetupInsert(t, tx, "credprotect_sudo_evidence", e)
					return sudoSchemaInsert(ctx, tx, "credprotect_sudo_profiles", p)
				})
			})
		}
		if _, err := sf.issuer.Commit(ctx, next, sf.artifact(next)); err != nil {
			t.Fatal(err)
		}
		t.Run("predecessor/no-branch", func(t *testing.T) {
			sudoSchemaAttempt(t, sf, "23505", func(tx pgx.Tx) error {
				branch := next
				branch.id = newID()
				branch.context.ChallengeID = branch.id
				branch.context.Actor.ActionID = newID()
				challenge := sudoSchemaRow(t, sf, "credprotect_sudo_challenges", "id", next.id)
				challenge = sudoSchemaClone(t, challenge, map[string]any{"id": branch.id, "action_id": branch.context.Actor.ActionID})
				e, p := sudoSchemaReceiptRows(t, sf, branch)
				sudoSchemaSetupInsert(t, tx, "credprotect_sudo_challenges", challenge)
				sudoSchemaSetupInsert(t, tx, "credprotect_sudo_evidence", e)
				return sudoSchemaInsert(ctx, tx, "credprotect_sudo_profiles", p)
			})
		})
		t.Run("predecessor/unique-family-revision-with-fresh-evidence", func(t *testing.T) {
			sudoSchemaAttempt(t, sf, "23505", func(tx pgx.Tx) error {
				duplicate := next
				duplicate.id = newID()
				duplicate.context.ChallengeID = duplicate.id
				duplicate.context.Actor.ActionID = newID()
				duplicate.context.PriorProfileID = uuid.Nil
				challenge := sudoSchemaRow(t, sf, "credprotect_sudo_challenges", "id", next.id)
				challenge = sudoSchemaClone(t, challenge, map[string]any{"id": duplicate.id,
					"action_id": duplicate.context.Actor.ActionID, "prior_profile_id": nil})
				e, p := sudoSchemaReceiptRows(t, sf, duplicate)
				sudoSchemaSetupInsert(t, tx, "credprotect_sudo_challenges", challenge)
				sudoSchemaSetupInsert(t, tx, "credprotect_sudo_evidence", e)
				return sudoSchemaInsert(ctx, tx, "credprotect_sudo_profiles", p)
			})
		})
		sub := sf.reserve(t, ref)
		if _, err := sf.f.StoreBase().Settle(ctx, sub.ID, OutcomeNotSubmitted); err != nil {
			t.Fatal(err)
		}
		subRow := sudoSchemaRow(t, sf, "credprotect_submissions", "id", sub.ID)
		binding := sudoSchemaRow(t, sf, "credprotect_sudo_submission_bindings", "submission_id", sub.ID)
		changes = []sudoSchemaMutation{{"valid", "", nil}, {"missing-profile", "P0002", map[string]any{"profile_id": newID()}},
			{"missing-submission", "P0002", map[string]any{"submission_id": newID()}}}
		for _, key := range []string{"evidence_id", "gate_id", "policy_id", "revision", "account_epoch", "policy_epoch", "host_revision",
			"exact_login", "format", "invocation_digest", "purpose", "target", "mode", "expires_at"} {
			changes = append(changes, sudoSchemaMutation{"whole-association/" + key, "submission differs from durable sudo binding",
				map[string]any{key: sudoSchemaChanged(binding[key])}})
		}
		for _, key := range []string{"revision", "account_epoch", "policy_epoch", "host_revision"} {
			changes = append(changes, sudoSchemaMutation{"positive/" + key, "submission differs from durable sudo binding", map[string]any{key: 0}},
				sudoSchemaMutation{"overflow/" + key, "22003", map[string]any{key: json.Number("9223372036854775808")}})
		}
		for _, change := range changes {
			t.Run("binding/"+change.name, func(t *testing.T) {
				sudoSchemaAttempt(t, sf, change.rejection, func(tx pgx.Tx) error {
					id := newID()
					sudoSchemaSetupInsert(t, tx, "credprotect_submissions", sudoSchemaClone(t, subRow, map[string]any{"id": id}))
					b := sudoSchemaClone(t, binding, map[string]any{"submission_id": id})
					return sudoSchemaInsert(ctx, tx, "credprotect_sudo_submission_bindings", sudoSchemaClone(t, b, change.patch))
				})
			})
		}
		otherHost := sf.f.host()
		keyIDs, keyDigests := aliasArrays(keySecret(42))
		var keyAliases []string
		for _, digest := range keyDigests {
			keyAliases = append(keyAliases, sudoSchemaBytea(digest))
		}
		legacy := map[string]any{"binding_version": nil}
		for col := range subRow {
			if strings.HasPrefix(col, "bound_") {
				legacy[col] = nil
			}
		}
		for _, change := range []sudoSchemaMutation{
			{"legacy-binding", "submission differs from durable sudo binding", legacy},
			{"account-login", "submission differs from durable sudo binding", map[string]any{"bound_login": "other"}},
			{"account-revision", "submission differs from durable sudo binding", map[string]any{"bound_host_revision": 2}},
			{"account-host", "submission differs from durable sudo binding", map[string]any{"bound_host_id": otherHost, "host_id": otherHost}},
			{"command-uses-verify", "submission differs from durable sudo binding", map[string]any{"kind": "ordinary", "verification_origin": nil}},
			{"key-uses-password-evidence", "submission differs from durable sudo binding", map[string]any{"secret_kind": "key", "alias_key_ids": keyIDs,
				"alias_ids": keyAliases, "bound_keyring_generation": nil, "bound_keyring_digest": nil}},
		} {
			t.Run("submission/"+change.name, func(t *testing.T) {
				sudoSchemaAttempt(t, sf, change.rejection, func(tx pgx.Tx) error {
					id := newID()
					s := sudoSchemaClone(t, subRow, map[string]any{"id": id})
					sudoSchemaSetupInsert(t, tx, "credprotect_submissions", sudoSchemaClone(t, s, change.patch))
					return sudoSchemaInsert(ctx, tx, "credprotect_sudo_submission_bindings", sudoSchemaClone(t, binding, map[string]any{"submission_id": id}))
				})
			})
		}
		for _, field := range []string{"stage", "kind"} {
			t.Run("submission/immutable-"+field, func(t *testing.T) {
				sudoSchemaAttempt(t, sf, "submission stage and kind are immutable", func(tx pgx.Tx) error {
					value := "ssh"
					if field == "kind" {
						value = "ordinary"
					}
					_, err := tx.Exec(ctx, `UPDATE credprotect_submissions SET `+pgx.Identifier{field}.Sanitize()+`=$1 WHERE id=$2`, value, sub.ID)
					return err
				})
			})
		}
		t.Run("submission/missing-binding-at-commit", func(t *testing.T) {
			before := sudoAcceptanceSnapshot(t, sf.f)
			tx, err := sf.f.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			sudoSchemaSetupInsert(t, tx, "credprotect_submissions", sudoSchemaClone(t, subRow, map[string]any{"id": newID()}))
			var pgerr *pgconn.PgError
			if err := tx.Commit(ctx); !errors.As(err, &pgerr) || !strings.Contains(pgerr.Message, "sudo reservation requires durable binding") {
				t.Fatalf("partial sudo reservation committed: %v", err)
			}
			wantSudoAcceptanceSnapshot(t, sf.f, before)
		})
	})
}

// Mutate a real nested event before its real guard, without replacing or
// disabling that guard. The enclosing transaction rolls back the test hook.
func sudoSchemaEventMutation(t *testing.T, tx pgx.Tx, table string, patch map[string]any) {
	t.Helper()
	sudoSchemaRewriteTrigger(t, tx, table, "INSERT", patch)
}

func sudoSchemaRewriteTrigger(t *testing.T, tx pgx.Tx, table, event string, patch map[string]any) {
	t.Helper()
	ctx := boundedCtx(t)
	literal := strings.ReplaceAll(string(jsonBytes(patch)), "'", "''")
	if _, err := tx.Exec(ctx, `CREATE FUNCTION ac93_mutate_event() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN NEW:=jsonb_populate_record(NEW,'`+literal+`'::jsonb); RETURN NEW; END $$`); err != nil {
		t.Fatal("event setup", err)
	}
	if _, err := tx.Exec(ctx, `CREATE TRIGGER aa_ac93_mutate BEFORE `+event+` ON `+pgx.Identifier{table}.Sanitize()+
		` FOR EACH ROW EXECUTE FUNCTION ac93_mutate_event()`); err != nil {
		t.Fatal("event setup", err)
	}
}

// @spec system-credential-protection
// @ac AC-93
func TestSudoSchemaEventRejections(t *testing.T) {
	t.Run("system-credential-protection/AC-93", func(t *testing.T) {
		sf := newSudoFixture(t)
		ref := sf.issue(t)
		sub := sf.reserve(t, ref)
		ctx := boundedCtx(t)
		var projection []byte
		if err := sf.f.pool.QueryRow(ctx, `SELECT projection FROM credprotect_sudo_host_policy WHERE host_id=$1`, sf.host).Scan(&projection); err != nil {
			t.Fatal(err)
		}
		for _, change := range []sudoSchemaMutation{
			{"valid", "", nil},
			{"missing-policy", "P0002", map[string]any{"policy_id": newID()}},
			{"source-key", "invalid policy event", map[string]any{"source_key": newID()}},
			{"source-table", "23514", map[string]any{"source_table": "other"}},
			{"operation", "23514", map[string]any{"operation": "other"}},
			{"from-zero", "invalid policy event", map[string]any{"from_epoch": 0}},
			{"stale-from", "invalid policy event", map[string]any{"from_epoch": 2}},
			{"to-equality", "invalid policy event", map[string]any{"to_epoch": 1}},
			{"skipped-to", "invalid policy event", map[string]any{"to_epoch": 3}},
			{"max-to", "invalid policy event", map[string]any{"to_epoch": json.Number("9223372036854775807")}},
			{"overflow", "22003", map[string]any{"to_epoch": json.Number("9223372036854775808")}},
			{"wrong-old-projection", "invalid policy event", map[string]any{"old_projection": map[string]any{}}},
			{"same-projection-without-cause", "invalid policy event", map[string]any{"new_projection": sudoSchemaObject(t, projection)}},
		} {
			t.Run("policy/"+change.name, func(t *testing.T) {
				sudoSchemaAttempt(t, sf, change.rejection, func(tx pgx.Tx) error {
					if change.patch != nil {
						sudoSchemaEventMutation(t, tx, "credprotect_sudo_policy_events", change.patch)
					}
					return connprofile.Upsert(ctx, tx, sf.host, connprofile.AuthUnknown, connprofile.SudoPassword)
				})
			})
		}
		for _, change := range []sudoSchemaMutation{
			{"valid", "", nil},
			{"missing-gate", "P0002", map[string]any{"gate_id": newID()}},
			{"evidence", "invalid account revocation", map[string]any{"evidence_id": newID()}},
			{"from-zero", "invalid account revocation", map[string]any{"from_epoch": 0}},
			{"stale-from", "invalid account revocation", map[string]any{"from_epoch": 2}},
			{"to-equality", "invalid account revocation", map[string]any{"to_epoch": 1}},
			{"skipped-to", "invalid account revocation", map[string]any{"to_epoch": 3}},
			{"max-to", "invalid account revocation", map[string]any{"to_epoch": json.Number("9223372036854775807")}},
			{"overflow", "22003", map[string]any{"to_epoch": json.Number("9223372036854775808")}},
			{"unrecorded-submission", "revocation requires recorded profile violation", map[string]any{"source_submission_id": newID()}},
			{"no-event-source", "23514", map[string]any{"source_submission_id": nil}},
			{"two-event-sources", "23514", map[string]any{"actor_id": sf.f.user, "action_id": newID(), "basis": "duplicate source"}},
		} {
			t.Run("revocation/"+change.name, func(t *testing.T) {
				sudoSchemaAttempt(t, sf, change.rejection, func(tx pgx.Tx) error {
					if change.patch != nil {
						sudoSchemaEventMutation(t, tx, "credprotect_sudo_revocations", change.patch)
					}
					store := New(tx, WithClock(sf.f.clock))
					_, err := store.Settle(ctx, sub.ID, OutcomeUnsupportedProfile)
					return err
				})
			})
		}
		// A direct event cannot manufacture a source write, even with correct
		// current epochs, the exclusive guard and canonical projection.
		t.Run("policy/no-direct-fabrication", func(t *testing.T) {
			c := sf.begin(t)
			sudoSchemaAttempt(t, sf, "invalid policy event", func(tx pgx.Tx) error {
				if _, err := tx.Exec(ctx, `SELECT openwatch_sudo_policy_guard($1,true)`, sf.host); err != nil {
					t.Fatal(err)
				}
				return sudoSchemaInsert(ctx, tx, "credprotect_sudo_policy_events", map[string]any{"id": newID(),
					"policy_id": c.context.PolicyID, "source_table": "hosts", "source_key": sf.host, "operation": "DELETE",
					"old_projection": sudoSchemaObject(t, projection), "new_projection": sudoSchemaObject(t, projection),
					"from_epoch": 1, "to_epoch": 2, "created_at": sf.f.clock.Now()})
			})
		})
	})
}

// @spec system-credential-protection
// @ac AC-93
func TestSudoSchemaInitializationRollback(t *testing.T) {
	t.Run("system-credential-protection/AC-93", func(t *testing.T) {
		for _, route := range []string{"begin", "writer"} {
			t.Run(route, func(t *testing.T) {
				sf := newSudoFixture(t)
				ctx := boundedCtx(t)
				before := sudoAcceptanceSnapshot(t, sf.f)
				table := "credprotect_sudo_challenges"
				if route == "writer" {
					table = "credprotect_sudo_policy_events"
				}
				if _, err := sf.f.pool.Exec(ctx, `CREATE FUNCTION ac93_init_fault() RETURNS trigger LANGUAGE plpgsql AS
					'BEGIN RAISE EXCEPTION ''AC93 initialization fault''; END'; CREATE TRIGGER aa_ac93_init_fault BEFORE INSERT ON `+
					pgx.Identifier{table}.Sanitize()+` FOR EACH ROW EXECUTE FUNCTION ac93_init_fault()`); err != nil {
					t.Fatal(err)
				}
				run := func() error {
					if route == "writer" {
						return connprofile.NewStore(sf.f.pool).RecordSudoMode(ctx, sf.host, connprofile.SudoPassword)
					}
					_, err := sf.issuer.Begin(ctx, SudoValidationRequest{Account: sf.auth.Account(), Descriptor: sf.descriptor,
						Actor: SudoEvidenceActor{sf.f.user, newID(), "initialization rollback"}})
					return err
				}
				var pgerr *pgconn.PgError
				if err := run(); !errors.As(err, &pgerr) || pgerr.Message != "AC93 initialization fault" {
					t.Fatalf("initialization fault not reached: %v", err)
				}
				wantSudoAcceptanceSnapshot(t, sf.f, before)
				if _, err := sf.f.pool.Exec(ctx, `DROP TRIGGER aa_ac93_init_fault ON `+pgx.Identifier{table}.Sanitize()); err != nil {
					t.Fatal(err)
				}
				if err := run(); err != nil {
					t.Fatal("initialization control", err)
				}
				if sudoCount(t, sf.f, "credprotect_sudo_host_policy") != 1 {
					t.Fatal("initialization control did not create one policy")
				}
			})
		}
	})
}

// @spec system-credential-protection
// @ac AC-93
func TestSudoSchemaUnknownHostDeleteAndUUIDReuse(t *testing.T) {
	t.Run("system-credential-protection/AC-93", func(t *testing.T) {
		sf := newSudoFixture(t)
		ctx := boundedCtx(t)
		ref := sf.issue(t)
		sub := sf.reserve(t, ref)
		if _, err := sf.f.StoreBase().Settle(ctx, sub.ID, OutcomeNotSubmitted); err != nil {
			t.Fatal(err)
		}
		host := sudoSchemaRow(t, sf, "hosts", "id", sf.host)
		before := sudoAcceptanceSnapshot(t, sf.f)
		if _, err := fixtureMaintenanceExec(ctx, sf.f.pool, `DELETE FROM hosts WHERE id=$1`, sf.host); err != nil {
			t.Fatal(err)
		}
		var same bool
		if err := sf.f.pool.QueryRow(ctx, `SELECT count(*)=1 AND bool_and(old_projection=new_projection AND from_epoch=1 AND to_epoch=2)
			FROM credprotect_sudo_policy_events WHERE operation='DELETE' AND source_table='hosts' AND source_key=$1`, sf.host).Scan(&same); err != nil || !same {
			t.Fatalf("unknown host deletion did not invalidate its equal projection: %v", err)
		}
		tx, err := sf.f.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		sudoSchemaSetupInsert(t, tx, "hosts", host)
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		fresh := refreshAuth(t, sf.f, sf.host, sf.auth.Account().credential)
		if fresh.Account() != sf.auth.Account() || fresh.Account().hostRevision != 1 {
			t.Fatal("UUID reuse control did not restore the same revision-1 account")
		}
		if sudoEpoch(t, sf) != 2 {
			t.Fatal("reinserted host reset retained policy")
		}
		if _, err := sf.f.StoreBase().Reserve(ctx, Request{Authentication: fresh, Kind: KindVerification, Stage: "sudo",
			Owner: owner, TTL: time.Minute, Sudo: &SudoAdmission{ref, sf.descriptor}}); !errors.Is(err, ErrSudoProfileStale) {
			t.Fatalf("same UUID/revision revived old authority: %v", err)
		}
		after := sudoAcceptanceSnapshot(t, sf.f)
		for _, table := range sudoSchemaTables {
			if table != "credprotect_sudo_host_policy" && table != "credprotect_sudo_policy_events" && before[table] != after[table] {
				t.Fatalf("host delete/reinsert lost retained %s", table)
			}
		}
	})
}

// @spec system-credential-protection
// @ac AC-93
func TestSudoSchemaCoordinatedKeyMoves(t *testing.T) {
	t.Run("system-credential-protection/AC-93", func(t *testing.T) {
		sf := newSudoFixture(t)
		ref := sf.issue(t)
		sub := sf.reserve(t, ref)
		ctx := boundedCtx(t)
		otherHost := sf.f.host()
		unclaimedHost := sf.f.host()
		if _, err := sf.f.pool.Exec(ctx, `SELECT openwatch_sudo_begin_policy_write($1)`, otherHost); err != nil {
			t.Fatal(err)
		}
		var otherPolicy, otherRoot uuid.UUID
		if err := sf.f.pool.QueryRow(ctx, `SELECT id FROM credprotect_sudo_host_policy WHERE host_id=$1`, otherHost).Scan(&otherPolicy); err != nil {
			t.Fatal(err)
		}
		if err := sf.f.StoreBase().inTx(ctx, func(tx pgx.Tx) error {
			var err error
			otherRoot, err = ensureRoot(ctx, tx, "coordinated-root", sf.f.clock.Now())
			return err
		}); err != nil {
			t.Fatal(err)
		}
		for _, change := range []struct {
			table, column, rejection string
			value                    any
		}{
			{"credprotect_sudo_host_policy", "id", "policy changes require linked events", newID()},
			{"credprotect_sudo_host_policy", "host_id", "policy changes require linked events", unclaimedHost},
			{"credprotect_sudo_host_policy", "created_at", "policy changes require linked events", sf.f.clock.Now().Add(time.Second)},
			{"credprotect_sudo_account_gates", "id", "gate changes require linked events", newID()},
			{"credprotect_sudo_account_gates", "host_policy_id", "gate changes require linked events", otherPolicy},
			{"credprotect_sudo_account_gates", "root_id", "gate changes require linked events", otherRoot},
			{"credprotect_sudo_account_gates", "created_at", "gate changes require linked events", sf.f.clock.Now().Add(time.Second)},
		} {
			t.Run(change.table+"/"+change.column, func(t *testing.T) {
				sudoSchemaAttempt(t, sf, change.rejection, func(tx pgx.Tx) error {
					sudoSchemaRewriteTrigger(t, tx, change.table, "UPDATE", map[string]any{change.column: change.value})
					if change.table == "credprotect_sudo_host_policy" {
						return connprofile.Upsert(ctx, tx, sf.host, connprofile.AuthUnknown, connprofile.SudoPassword)
					}
					_, err := New(tx, WithClock(sf.f.clock)).Settle(ctx, sub.ID, OutcomeUnsupportedProfile)
					return err
				})
			})
		}
	})
}

// @spec system-credential-protection
// @ac AC-93
func TestSudoSchemaInitialPolicyHostLock(t *testing.T) {
	t.Run("system-credential-protection/AC-93", func(t *testing.T) {
		sf := newSudoFixture(t)
		ctx := boundedCtx(t)
		var projection []byte
		if err := sf.f.pool.QueryRow(ctx, `SELECT openwatch_sudo_projection($1)`, sf.host).Scan(&projection); err != nil {
			t.Fatal(err)
		}
		row := map[string]any{"id": newID(), "host_id": sf.host, "epoch": 1, "last_event_id": nil,
			"projection": sudoSchemaObject(t, projection), "created_at": sf.f.clock.Now()}
		before := sudoAcceptanceSnapshot(t, sf.f)
		hold := sf.f.holdTx(ctx, `SELECT id FROM hosts WHERE id=$1 FOR UPDATE`, sf.host)
		wait, cancel := context.WithCancel(ctx)
		defer cancel()
		done := make(chan error, 1)
		go func() {
			done <- sf.f.StoreBase().inTx(wait, func(tx pgx.Tx) error {
				if _, err := tx.Exec(wait, `SELECT openwatch_sudo_policy_guard($1,true)`, sf.host); err != nil {
					return err
				}
				return sudoSchemaInsert(wait, tx, "credprotect_sudo_host_policy", row)
			})
		}()
		hold.awaitWaiter(ctx, "", time.Now().Add(3*time.Second), done)
		cancel()
		if err := receive(t, ctx, done); err == nil {
			t.Fatal("cancelled initial policy committed without its host lock")
		}
		hold.release(ctx)
		wantSudoAcceptanceSnapshot(t, sf.f, before)
		sudoSchemaAttempt(t, sf, "", func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SELECT openwatch_sudo_policy_guard($1,true)`, sf.host); err != nil {
				t.Fatal(err)
			}
			return sudoSchemaInsert(ctx, tx, "credprotect_sudo_host_policy", row)
		})
	})
}

// @spec system-credential-protection
// @ac AC-93
func TestSudoSchemaRevocationSourcesAndUniqueness(t *testing.T) {
	t.Run("system-credential-protection/AC-93", func(t *testing.T) {
		sf := newSudoFixture(t)
		ctx := boundedCtx(t)
		ref := sf.issue(t)
		sub := sf.reserve(t, ref)
		otherHost := sf.f.host()
		other := accountAuth(t, sf.f, otherHost, "other-revocation-root", "other-fixture-password")
		descriptor := sf.descriptor
		descriptor.HostID, descriptor.Username = otherHost, other.Account().Username()
		challenge, err := sf.issuer.Begin(ctx, SudoValidationRequest{Account: other.Account(), Descriptor: descriptor,
			Actor: SudoEvidenceActor{sf.f.user, newID(), "other retained account"}})
		if err != nil {
			t.Fatal(err)
		}
		otherRef, err := sf.issuer.Commit(ctx, challenge, sf.artifact(challenge))
		if err != nil {
			t.Fatal(err)
		}
		otherProfile := sudoSchemaRow(t, sf, "credprotect_sudo_profiles", "id", otherRef.id)
		if _, err := sf.f.StoreBase().Settle(ctx, sub.ID, OutcomeUnsupportedProfile); err != nil {
			t.Fatal(err)
		}
		actor := SudoEvidenceActor{sf.f.user, newID(), "retained administrator action"}
		if err := NewSudoProfileAdministrator(sf.f.StoreBase()).Revoke(ctx, ref.id, actor); err != nil {
			t.Fatal(err)
		}
		profile := sudoSchemaRow(t, sf, "credprotect_sudo_profiles", "id", ref.id)
		row := map[string]any{"id": newID(), "gate_id": profile["gate_id"], "evidence_id": profile["evidence_id"],
			"from_epoch": 3, "to_epoch": 4, "source_submission_id": nil, "actor_id": sf.f.user,
			"action_id": newID(), "basis": "new direct schema control", "created_at": sf.f.clock.Now()}
		for _, change := range []sudoSchemaMutation{
			{"valid-admin", "", nil},
			{"wrong-existing-evidence", "invalid account revocation", map[string]any{"evidence_id": otherProfile["evidence_id"]}},
			{"wrong-existing-gate", "invalid account revocation", map[string]any{"gate_id": otherProfile["gate_id"], "from_epoch": 1, "to_epoch": 2}},
			{"duplicate-admin-action", "23505", map[string]any{"action_id": actor.ActionID}},
			{"duplicate-submission", "23505", map[string]any{"source_submission_id": sub.ID, "actor_id": nil, "action_id": nil, "basis": nil}},
			{"missing-admin-actor", "23514", map[string]any{"actor_id": nil}},
			{"missing-admin-action", "23514", map[string]any{"action_id": nil}},
			{"missing-admin-basis", "23514", map[string]any{"basis": nil}},
			{"empty-admin-basis", "23514", map[string]any{"basis": " "}},
			{"dual-event-source", "23514", map[string]any{"source_submission_id": sub.ID}},
		} {
			t.Run(change.name, func(t *testing.T) {
				sudoSchemaAttempt(t, sf, change.rejection, func(tx pgx.Tx) error {
					return sudoSchemaInsert(ctx, tx, "credprotect_sudo_revocations", sudoSchemaClone(t, row, change.patch))
				})
			})
		}
	})
}
