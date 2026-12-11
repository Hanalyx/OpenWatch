package credprotect

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type sudoProfileRow struct {
	id, evidence, gate, policy                        uuid.UUID
	revision, accountEpoch, policyEpoch, hostRevision int64
	login, format, purpose, target, mode              string
	digest                                            []byte
	expires                                           time.Time
	host                                              uuid.UUID
	username, source, version                         string
	manifest                                          []byte
	currentAccount, currentPolicy                     int64
}

const sudoProfileSelect = `SELECT p.id,p.evidence_id,p.gate_id,p.policy_id,p.revision,p.account_epoch,p.policy_epoch,p.host_revision,p.exact_login,p.format,p.invocation_digest,p.purpose,p.target,p.mode,p.expires_at,h.host_id,r.username,e.source_id,e.source_version,e.source_manifest_digest,g.epoch,h.epoch
 FROM credprotect_sudo_profiles p
 JOIN credprotect_sudo_evidence e ON e.id=p.evidence_id
 JOIN credprotect_sudo_challenges c ON c.id=e.challenge_id
 JOIN credprotect_sudo_account_gates g ON g.id=p.gate_id
 JOIN credprotect_sudo_host_policy h ON h.id=p.policy_id AND h.id=g.host_policy_id
 JOIN credprotect_identities r ON r.id=g.root_id `

func readSudoProfile(ctx context.Context, q Reader, id uuid.UUID) (sudoProfileRow, error) {
	var p sudoProfileRow
	err := q.QueryRow(ctx, sudoProfileSelect+` WHERE p.id=$1`, id).Scan(&p.id, &p.evidence, &p.gate, &p.policy, &p.revision, &p.accountEpoch, &p.policyEpoch, &p.hostRevision, &p.login, &p.format, &p.digest, &p.purpose, &p.target, &p.mode, &p.expires, &p.host, &p.username, &p.source, &p.version, &p.manifest, &p.currentAccount, &p.currentPolicy)
	if errors.Is(err, pgx.ErrNoRows) {
		return p, ErrSudoProfileUnavailable
	}
	return p, err
}
func (s *Store) checkSudoProfile(ctx context.Context, tx pgx.Tx, a AccountSnapshot, b SudoAdmission) (sudoProfileRow, error) {
	if b.Reference.store != s || b.Reference.id == uuid.Nil || !b.Descriptor.valid(a) {
		return sudoProfileRow{}, ErrSudoProfileUnavailable
	}
	p, err := readSudoProfile(ctx, tx, b.Reference.id)
	if err != nil {
		return p, err
	}
	d := b.Descriptor
	var digest [32]byte
	copy(digest[:], p.digest)
	if p.host != a.host || p.hostRevision != a.hostRevision || p.login != a.username || p.username != normalizeUsername(a.username) || p.format != d.FormatVersion || len(p.digest) != 32 || digest != d.Digest || p.purpose != string(d.Purpose) || p.target != d.Target || p.mode != d.Mode {
		return p, ErrSudoProfileUnavailable
	}
	if s.sudoSource(p.source, p.version, p.manifest) == nil {
		return p, ErrSudoEvidenceUnavailable
	}
	now, err := s.now(ctx, tx)
	if err != nil {
		return p, err
	}
	if p.accountEpoch != p.currentAccount || p.policyEpoch != p.currentPolicy || !now.Before(p.expires) {
		return p, ErrSudoProfileStale
	}
	return p, nil
}

// ResolveSudoProfile selects a candidate and rechecks its complete durable binding.
func (s *Store) ResolveSudoProfile(ctx context.Context, a AccountSnapshot, d SudoDescriptor) (SudoProfileReference, error) {
	if !d.valid(a) {
		return SudoProfileReference{}, ErrSudoProfileUnavailable
	}
	var id uuid.UUID
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		if err := s.sudoAccountLock(ctx, tx, a, false); err != nil {
			return err
		}
		now, err := s.now(ctx, tx)
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `SELECT p.id FROM credprotect_sudo_profiles p JOIN credprotect_sudo_host_policy h ON h.id=p.policy_id JOIN credprotect_sudo_account_gates g ON g.id=p.gate_id WHERE h.host_id=$1 AND p.exact_login=$2 AND p.format=$3 AND p.invocation_digest=$4 AND p.purpose=$5 AND p.target=$6 AND p.mode=$7 AND p.account_epoch=g.epoch AND p.policy_epoch=h.epoch AND p.expires_at>$8 ORDER BY p.created_at DESC,p.id DESC LIMIT 1`, a.host, a.username, d.FormatVersion, d.Digest[:], d.Purpose, d.Target, d.Mode, now).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrSudoProfileUnavailable
		}
		if err != nil {
			return err
		}
		_, err = s.checkSudoProfile(ctx, tx, a, SudoAdmission{SudoProfileReference{s, id}, d})
		return err
	})
	if err != nil {
		return SudoProfileReference{}, err
	}
	return SudoProfileReference{s, id}, nil
}
func bindSudoSubmission(ctx context.Context, tx pgx.Tx, id uuid.UUID, p sudoProfileRow) error {
	_, err := tx.Exec(ctx, `INSERT INTO credprotect_sudo_submission_bindings(submission_id,profile_id,evidence_id,gate_id,policy_id,revision,account_epoch,policy_epoch,host_revision,exact_login,format,invocation_digest,purpose,target,mode,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`, id, p.id, p.evidence, p.gate, p.policy, p.revision, p.accountEpoch, p.policyEpoch, p.hostRevision, p.login, p.format, p.digest, p.purpose, p.target, p.mode, p.expires)
	return err
}
func (s *Store) checkSudoSubmission(ctx context.Context, tx pgx.Tx, id uuid.UUID, a AccountSnapshot, stage FenceStage, kind Kind, recordedStage string) (time.Time, error) {
	var profile *uuid.UUID
	err := tx.QueryRow(ctx, `SELECT (SELECT profile_id FROM credprotect_sudo_submission_bindings WHERE submission_id=$1)`, id).Scan(&profile)
	if err != nil {
		return time.Time{}, err
	}
	sudo := stage == FenceSudoLaunch || stage == FenceSudoPrompt
	if profile == nil {
		if sudo || recordedStage == "sudo" {
			return time.Time{}, ErrSudoProfileUnavailable
		}
		return time.Time{}, nil
	}
	if !sudo || recordedStage != "sudo" {
		return time.Time{}, ErrSudoProfileUnavailable
	}
	p, err := readSudoProfile(ctx, tx, *profile)
	if err != nil {
		return time.Time{}, err
	}
	var digest [32]byte
	copy(digest[:], p.digest)
	d := SudoDescriptor{p.format, digest, SudoPurpose(p.purpose), p.host, p.login, p.target, p.mode}
	if !sudoKind(kind, d.Purpose) {
		return time.Time{}, ErrSudoProfileUnavailable
	}
	p, err = s.checkSudoProfile(ctx, tx, a, SudoAdmission{SudoProfileReference{s, *profile}, d})
	return p.expires, err
}
func sudoKind(k Kind, p SudoPurpose) bool {
	return k == KindOrdinary && p == SudoCommand || k == KindVerification && p == SudoVerify
}
func lockSudoSubmissionGate(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	_, err := tx.Exec(ctx, `SELECT g.id FROM credprotect_sudo_account_gates g JOIN credprotect_sudo_submission_bindings b ON b.gate_id=g.id WHERE b.submission_id=$1 FOR UPDATE OF g`, id)
	return err
}
func revokeSudoSubmission(ctx context.Context, tx pgx.Tx, id uuid.UUID, now time.Time) error {
	_, err := tx.Exec(ctx, `INSERT INTO credprotect_sudo_revocations(id,gate_id,evidence_id,from_epoch,to_epoch,source_submission_id,created_at)
 SELECT $2,g.id,b.evidence_id,g.epoch,g.epoch+1,b.submission_id,$3 FROM credprotect_sudo_submission_bindings b JOIN credprotect_sudo_account_gates g ON g.id=b.gate_id WHERE b.submission_id=$1 ON CONFLICT(source_submission_id) DO NOTHING`, id, newID(), now)
	return err
}

// Revoke is restrictive and remains usable after source withdrawal or live deletion.
func (a *SudoProfileAdministrator) Revoke(ctx context.Context, id uuid.UUID, actor SudoEvidenceActor) error {
	if a == nil || a.store == nil || id == uuid.Nil || !actor.valid() {
		return ErrInvalid
	}
	return a.store.inTx(ctx, func(tx pgx.Tx) error {
		p, err := readSudoProfile(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := lockUsername(ctx, tx, p.username); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT id FROM credprotect_sudo_account_gates WHERE id=$1 FOR UPDATE`, p.gate); err != nil {
			return err
		}
		var gate, evidence uuid.UUID
		var basis string
		err = tx.QueryRow(ctx, `SELECT gate_id,evidence_id,basis FROM credprotect_sudo_revocations WHERE actor_id=$1 AND action_id=$2`, actor.ID, actor.ActionID).Scan(&gate, &evidence, &basis)
		if err == nil {
			if gate != p.gate || evidence != p.evidence || basis != actor.Basis {
				return ErrSudoEvidenceConflict
			}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		now, err := a.store.now(ctx, tx)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO credprotect_sudo_revocations(id,gate_id,evidence_id,from_epoch,to_epoch,actor_id,action_id,basis,created_at) SELECT $1,id,$3,epoch,epoch+1,$4,$5,$6,$7 FROM credprotect_sudo_account_gates WHERE id=$2`, newID(), p.gate, p.evidence, actor.ID, actor.ActionID, actor.Basis, now)
		return err
	})
}
