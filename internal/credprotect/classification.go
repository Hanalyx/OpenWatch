package credprotect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ClassificationActor attributes a durable classification decision.
type ClassificationActor struct {
	Type string
	ID   uuid.UUID
}

// ClassificationState includes the retained head even without a current class.
type ClassificationState struct {
	Present            bool
	Target             Target
	ClassifiedUsername *string
	HeadID             uuid.UUID
	Sequence           int64
}

// ClassificationRequest compares the last observed head before one atomic change.
type ClassificationRequest struct {
	Account      AccountSnapshot
	To           Target
	ExpectedHead uuid.UUID
	Actor        ClassificationActor
	Basis        string
}

// ClassificationChange identifies the committed event and its predecessor.
type ClassificationChange struct {
	EventID       uuid.UUID
	PreviousEvent uuid.UUID
	Sequence      int64
}

type classificationRow struct {
	State ClassificationState
	Event *uuid.UUID
}

// readClassification reads one committed preview. After the credential lock,
// optional row locks keep the head and class stable through the write.
func readClassification(ctx context.Context, tx pgx.Tx, id uuid.UUID, lock string) (classificationRow, error) {
	r := classificationRow{State: ClassificationState{Target: Target{Scope: ScopeUnconfirmed}}}
	if lock != "" {
		for _, table := range []string{"credprotect_classification_heads", "credprotect_credential_classes"} {
			var ignored uuid.UUID
			err := tx.QueryRow(ctx, "SELECT credential_id FROM "+table+" WHERE credential_id=$1 FOR UPDATE", id).Scan(&ignored)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return r, err
			}
		}
	}
	var head, directory *uuid.UUID
	var scope *string
	var inconsistent bool
	err := tx.QueryRow(ctx, `SELECT h.last_event_id,COALESCE(h.last_sequence,0),c.credential_id IS NOT NULL,
  c.scope,c.directory_identity_id,c.classified_username,c.classification_event_id,
  EXISTS(SELECT 1 FROM credprotect_classification_events e
          WHERE e.credential_id=$1 AND e.sequence>COALESCE(h.last_sequence,0))
 FROM (SELECT $1::uuid AS credential_id) wanted
 LEFT JOIN credprotect_classification_heads h ON h.credential_id=wanted.credential_id
 LEFT JOIN credprotect_credential_classes c ON c.credential_id=wanted.credential_id`, id).Scan(
		&head, &r.State.Sequence, &r.State.Present, &scope, &directory, &r.State.ClassifiedUsername, &r.Event, &inconsistent)
	if err != nil {
		return r, err
	}
	if inconsistent {
		return r, ErrClassificationHistory
	}
	if head != nil {
		r.State.HeadID = *head
	}
	if scope != nil {
		r.State.Target.Scope = Scope(*scope)
	}
	if directory != nil {
		r.State.Target.Directory = *directory
	}
	if r.Event != nil && (head == nil || *r.Event != *head) {
		return r, ErrClassificationHistory
	}
	return r, nil
}

// Classification reads checked metadata and the retained classification head.
func (s *Store) Classification(ctx context.Context, a AccountSnapshot) (ClassificationState, error) {
	var out ClassificationState
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		if err := lockAccount(ctx, tx, a, "FOR SHARE"); err != nil {
			return err
		}
		r, err := readClassification(ctx, tx, a.credential, "")
		out = r.State
		return err
	})
	if err != nil {
		return ClassificationState{}, err
	}
	return out, nil
}
func orderedAccountKeys(keys []int64) []int64 {
	keys = slices.Clone(keys)
	slices.Sort(keys)
	return slices.Compact(keys)
}
func lockAccounts(ctx context.Context, tx pgx.Tx, names []string) error {
	keys := make([]int64, 0, len(names))
	for _, name := range names {
		var key int64
		if err := tx.QueryRow(ctx, `SELECT hashtextextended($1,0)`, "credprotect:"+name).Scan(&key); err != nil {
			return err
		}
		keys = append(keys, key)
	}
	for _, key := range orderedAccountKeys(keys) {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, key); err != nil {
			return err
		}
	}
	return nil
}

// Classify atomically appends history, advances the head and changes the class.
func (s *Store) Classify(ctx context.Context, r ClassificationRequest) (ClassificationChange, error) {
	if !r.Account.valid() || r.Actor.ID == uuid.Nil || (r.Actor.Type != "operator" && r.Actor.Type != "service") || strings.TrimSpace(r.Basis) == "" {
		return ClassificationChange{}, ErrInvalid
	}
	if r.To.Scope != ScopeUnconfirmed && r.To.Scope != ScopeLocal && r.To.Scope != ScopeDirectory || (r.To.Scope == ScopeDirectory) != (r.To.Directory != uuid.Nil) {
		return ClassificationChange{}, ErrClassification
	}
	var out ClassificationChange
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		before, err := readClassification(ctx, tx, r.Account.credential, "")
		if err != nil {
			return err
		}
		username := normalizeUsername(r.Account.username)
		names := []string{username}
		if before.State.ClassifiedUsername != nil {
			names = append(names, *before.State.ClassifiedUsername)
		}
		if err := lockAccounts(ctx, tx, names); err != nil {
			return err
		}
		if err := recheckAccount(ctx, tx, r.Account, "FOR UPDATE"); err != nil {
			return err
		}
		prior, err := readClassification(ctx, tx, r.Account.credential, "FOR UPDATE")
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(before, prior) || prior.State.HeadID != r.ExpectedHead {
			return fmt.Errorf("%w: %w", ErrClassificationChanged, ErrClassification)
		}
		for _, name := range names {
			if err := outstanding(ctx, tx, name); err != nil {
				return err
			}
		}
		if r.To.Scope == ScopeDirectory {
			d, err := readIdentity(ctx, tx, r.To.Directory)
			if errors.Is(err, ErrNotFound) {
				return ErrClassification
			}
			if err != nil {
				return err
			}
			if d.scope != ScopeDirectory || d.username != username || d.admission == nil || Admission(*d.admission) == AdmissionRetired {
				return ErrClassification
			}
		}
		if prior.State.Sequence == math.MaxInt64 {
			return ErrClassificationHistory
		}
		sequence := prior.State.Sequence + 1
		id := newID()
		priorJSON, err := json.Marshal(prior.State)
		if err != nil {
			return err
		}
		next := ClassificationState{Present: r.To.Scope != ScopeUnconfirmed, Target: r.To, ClassifiedUsername: &username, HeadID: id, Sequence: sequence}
		nextJSON, err := json.Marshal(next)
		if err != nil {
			return err
		}
		var previous, previousSequence any
		if prior.State.HeadID != uuid.Nil {
			previous = prior.State.HeadID
			previousSequence = prior.State.Sequence
		}
		_, err = tx.Exec(ctx, `INSERT INTO credprotect_classification_events
   (event_id,credential_id,sequence,prior_event_id,prior_sequence,host_id,effective_username,prior_class,new_class,actor_type,actor_id,basis)
   VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, id, r.Account.credential, sequence, previous, previousSequence, r.Account.host, username, priorJSON, nextJSON, r.Actor.Type, r.Actor.ID, r.Basis)
		if err != nil {
			return fmt.Errorf("credprotect: write classification event: %w", err)
		}
		if prior.State.HeadID == uuid.Nil {
			_, err = tx.Exec(ctx, `INSERT INTO credprotect_classification_heads (credential_id,last_event_id,last_sequence) VALUES ($1,$2,$3)`, r.Account.credential, id, sequence)
		} else {
			_, err = tx.Exec(ctx, `UPDATE credprotect_classification_heads SET last_event_id=$2,last_sequence=$3 WHERE credential_id=$1`, r.Account.credential, id, sequence)
		}
		if err != nil {
			return err
		}
		if r.To.Scope == ScopeUnconfirmed {
			_, err = tx.Exec(ctx, `DELETE FROM credprotect_credential_classes WHERE credential_id=$1`, r.Account.credential)
		} else {
			var directory any
			if r.To.Scope == ScopeDirectory {
				directory = r.To.Directory
			}
			_, err = tx.Exec(ctx, `INSERT INTO credprotect_credential_classes
     (credential_id,scope,directory_identity_id,classified_at,classified_username,classification_event_id)
     VALUES ($1,$2,$3,clock_timestamp(),$4,$5) ON CONFLICT (credential_id) DO UPDATE SET
     scope=EXCLUDED.scope,directory_identity_id=EXCLUDED.directory_identity_id,classified_at=EXCLUDED.classified_at,
     classified_username=EXCLUDED.classified_username,classification_event_id=EXCLUDED.classification_event_id`, r.Account.credential, string(r.To.Scope), directory, username, id)
		}
		if err != nil {
			return err
		}
		out = ClassificationChange{EventID: id, PreviousEvent: prior.State.HeadID, Sequence: sequence}
		return nil
	})
	if err != nil {
		return ClassificationChange{}, err
	}
	return out, nil
}
