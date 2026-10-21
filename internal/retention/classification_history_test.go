package retention

import (
	"context"
	"testing"

	"github.com/google/uuid"
)

// @spec system-retention-sweeper
// @ac AC-17
func TestClassificationHistoryRetentionPolicy(t *testing.T) {
	t.Run("system-retention-sweeper/AC-17", func(t *testing.T) {
		classificationHistorySweep(t)
		for _, name := range []string{"credprotect_classification_events", "credprotect_classification_heads"} {
			found := false
			for _, p := range Registry() {
				if p.Table == name {
					found = true
					if p.State != StateNever || p.TTLColumn != "" || p.Grace != 0 || p.Reason == "" {
						t.Errorf("%s lacks explicit durable history policy", name)
					}
				}
			}
			if !found {
				t.Errorf("%s has no StateNever retention decision", name)
			}
		}
	})
}

// @spec system-credential-protection
// @ac AC-81
func TestProtectionClassificationHistoryRetention(t *testing.T) {
	t.Run("system-credential-protection/AC-81", func(t *testing.T) { classificationHistorySweep(t) })
}
func classificationHistorySweep(t *testing.T) {
	t.Helper()
	pool := freshPool(t)
	user := seedUser(t, pool)
	ctx := context.Background()
	credentialID := uuid.New()
	account := "history-" + credentialID.String()
	if _, err := pool.Exec(ctx, `INSERT INTO credentials (id,scope,name,username,auth_method,encrypted_password,created_by) VALUES ($1,'system',$2,$2,'password','\x01'::bytea,$3)`, credentialID, account, user); err != nil {
		t.Fatal(err)
	}
	var previous uuid.UUID
	for sequence := int64(1); sequence <= 3; sequence++ {
		event := uuid.New()
		var prior, priorSeq any
		if sequence > 1 {
			prior = previous
			priorSeq = sequence - 1
		}
		if _, err := pool.Exec(ctx, `INSERT INTO credprotect_classification_events (event_id,credential_id,sequence,prior_event_id,prior_sequence,host_id,effective_username,prior_class,new_class,actor_type,actor_id,basis,created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,'{}','{}','operator',$8,'retention fixture',clock_timestamp()-interval '1 year')`, event, credentialID, sequence, prior, priorSeq, uuid.New(), account, user); err != nil {
			t.Fatal(err)
		}
		if sequence == 1 {
			if _, err := pool.Exec(ctx, `INSERT INTO credprotect_classification_heads VALUES ($1,$2,$3)`, credentialID, event, sequence); err != nil {
				t.Fatal(err)
			}
		} else {
			if _, err := pool.Exec(ctx, `UPDATE credprotect_classification_heads SET last_event_id=$2,last_sequence=$3 WHERE credential_id=$1`, credentialID, event, sequence); err != nil {
				t.Fatal(err)
			}
		}
		if sequence == 2 {
			if _, err := pool.Exec(ctx, `DELETE FROM credprotect_credential_classes WHERE credential_id=$1`, credentialID); err != nil {
				t.Fatal(err)
			}
		} else {
			if _, err := pool.Exec(ctx, `INSERT INTO credprotect_credential_classes (credential_id,scope,classified_at,classified_username,classification_event_id) VALUES ($1,'local',clock_timestamp(),$2,$3)`, credentialID, account, event); err != nil {
				t.Fatal(err)
			}
		}
		previous = event
	}
	root, restriction := uuid.New(), uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO credprotect_identities (id,scope,username,created_at) VALUES ($1,'unconfirmed',$2,clock_timestamp()-interval '1 year')`, root, account); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO credprotect_restrictions (id,identity_id,kind,reason,created_at) VALUES ($1,$2,'pause','history fixture',clock_timestamp()-interval '1 year')`, restriction, root); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM credentials WHERE id=$1`, credentialID); err != nil {
		t.Fatal(err)
	}
	if err := NewSweeper(pool, failIfCalled(t)).Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	var count int
	var head uuid.UUID
	var sequence int64
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM credprotect_classification_events WHERE credential_id=$1`, credentialID).Scan(&count); err != nil || count != 3 {
		t.Fatalf("history count=%d: %v", count, err)
	}
	if err := pool.QueryRow(ctx, `SELECT last_event_id,last_sequence FROM credprotect_classification_heads WHERE credential_id=$1`, credentialID).Scan(&head, &sequence); err != nil || head != previous || sequence != 3 {
		t.Fatalf("history head lost: %v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM credprotect_restrictions WHERE id=$1`, restriction).Scan(&count); err != nil || count != 1 {
		t.Fatal("sweep removed existing protection")
	}
}
