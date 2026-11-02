package credprotect

import (
	"context"
	"errors"
	"sort"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// MutationReference names original retained evidence. It grants no admission,
// settlement success, new account selection or protection-state mutation.
type MutationReference struct {
	Ordinal               int
	SubmissionID          uuid.UUID
	ProfileID, EvidenceID *uuid.UUID
}

func (s *Store) LockMutationReferencesWith(ctx context.Context, tx ObservationDBTX, o ObservationOrigin, refs []MutationReference) error {
	if s == nil || tx == nil || !o.valid(s) || (o.Consumer() != ObservationKensaApply && o.Consumer() != ObservationKensaRollback) {
		return ErrInvalid
	}
	a := o.state.account
	type binding struct {
		ref      MutationReference
		username string
	}
	values := make([]binding, 0, len(refs))
	names := map[string]bool{}
	seen := map[int]bool{}
	for _, r := range refs {
		if r.Ordinal < 0 || seen[r.Ordinal] || r.SubmissionID == uuid.Nil || (r.ProfileID == nil) != (r.EvidenceID == nil) {
			return ErrInvalid
		}
		seen[r.Ordinal] = true
		var username string
		if e := tx.QueryRow(ctx, "SELECT username FROM credprotect_submissions WHERE id=$1", r.SubmissionID).Scan(&username); e != nil {
			return e
		}
		names[username] = true
		values = append(values, binding{r, username})
	}
	usernames := make([]string, 0, len(names))
	for name := range names {
		usernames = append(usernames, name)
	}
	sort.Strings(usernames)
	for _, name := range usernames {
		if e := lockUsername(ctx, tx, name); e != nil {
			return e
		}
	}
	sort.Slice(values, func(i, j int) bool { return values[i].ref.SubmissionID.String() < values[j].ref.SubmissionID.String() })
	for _, v := range values {
		var h, c uuid.UUID
		var username string
		if e := tx.QueryRow(ctx, "SELECT COALESCE(host_id,bound_host_id),COALESCE(credential_id,bound_credential_id),username FROM credprotect_submissions WHERE id=$1 FOR UPDATE", v.ref.SubmissionID).Scan(&h, &c, &username); e != nil {
			return e
		}
		if h != a.host || c != a.credential || username != v.username || username != normalizeUsername(a.username) {
			return ErrInvalid
		}
		if v.ref.ProfileID != nil {
			var profile, evidence uuid.UUID
			e := tx.QueryRow(ctx, "SELECT b.profile_id,p.evidence_id FROM credprotect_sudo_submission_bindings b JOIN credprotect_sudo_profiles p ON p.id=b.profile_id JOIN credprotect_sudo_evidence e ON e.id=p.evidence_id WHERE b.submission_id=$1 FOR KEY SHARE OF p,e", v.ref.SubmissionID).Scan(&profile, &evidence)
			if errors.Is(e, pgx.ErrNoRows) {
				return ErrInvalid
			}
			if e != nil {
				return e
			}
			if profile != *v.ref.ProfileID || evidence != *v.ref.EvidenceID {
				return ErrInvalid
			}
		} else {
			var bound bool
			if e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM credprotect_sudo_submission_bindings WHERE submission_id=$1)", v.ref.SubmissionID).Scan(&bound); e != nil {
				return e
			}
			if bound {
				return ErrInvalid
			}
		}
	}
	return nil
}
