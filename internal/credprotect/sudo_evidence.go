package credprotect

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"reflect"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// SudoPurpose distinguishes command authorization from dedicated verification.
type SudoPurpose string

const (
	SudoCommand SudoPurpose = "command"
	SudoVerify  SudoPurpose = "verify"
)

// SudoDescriptor is an expectation; only a stored reference grants admission.
type SudoDescriptor struct {
	FormatVersion string      `json:"format_version"`
	Digest        [32]byte    `json:"-"`
	Purpose       SudoPurpose `json:"purpose"`
	HostID        uuid.UUID   `json:"host_id"`
	Username      string      `json:"username"`
	Target        string      `json:"target"`
	Mode          string      `json:"mode"`
}

// MarshalJSON uses the canonical lowercase digest representation.
func (d SudoDescriptor) MarshalJSON() ([]byte, error) {
	type plain SudoDescriptor
	return json.Marshal(struct {
		plain
		Digest string `json:"digest"`
	}{plain(d), hex.EncodeToString(d.Digest[:])})
}

// UnmarshalJSON rejects unknown keys and malformed digests.
func (d *SudoDescriptor) UnmarshalJSON(b []byte) error {
	type plain SudoDescriptor
	v := struct {
		plain
		Digest string `json:"digest"`
	}{}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		return err
	}
	h, err := hex.DecodeString(v.Digest)
	if err != nil || len(h) != 32 || hex.EncodeToString(h) != v.Digest {
		return ErrSudoEvidenceInvalid
	}
	*d = SudoDescriptor(v.plain)
	copy(d.Digest[:], h)
	return nil
}
func (d SudoDescriptor) valid(a AccountSnapshot) bool {
	return a.valid() && d.FormatVersion == "openwatch/sudo-invocation/v1" && d.Digest != [32]byte{} && (d.Purpose == SudoCommand || d.Purpose == SudoVerify) && d.HostID == a.host && d.Username == a.username && d.Target == "root" && d.Mode == "password"
}

// SudoEvidenceActor attributes a durable, idempotent issuance or revocation.
type SudoEvidenceActor struct {
	ID, ActionID uuid.UUID
	Basis        string
}

func (a SudoEvidenceActor) valid() bool {
	return a.ID != uuid.Nil && a.ActionID != uuid.Nil && strings.TrimSpace(a.Basis) != ""
}

// SudoValidationContext contains safe metadata for a reviewed external validator.
type SudoValidationContext struct {
	ChallengeID, HostID, CredentialID uuid.UUID
	Hostname, IPAddress, ExactLogin   string
	Port                              uint16
	HostRevision, CredentialRevision  int64
	SourceID, SourceVersion           string
	SourceManifestDigest              [32]byte
	Descriptor                        SudoDescriptor
	GateID, PolicyID                  uuid.UUID
	AccountEpoch, PolicyEpoch         int64
	FamilyID, PriorProfileID          uuid.UUID
	Actor                             SudoEvidenceActor
	StartedAt, NotAfter               time.Time
}

// SudoValidationRequest captures one checked account and exact descriptor.
type SudoValidationRequest struct {
	Account    AccountSnapshot
	Descriptor SudoDescriptor
	Actor      SudoEvidenceActor
	FamilyID   uuid.UUID
}
type sudoSource struct {
	id, version        string
	manifest           [32]byte
	duration, lifetime time.Duration
	proofLimit         int
	verify             func(context.Context, []byte, SudoValidationContext) (sudoReceipt, error)
}
type sudoReceipt struct {
	Context                       SudoValidationContext
	ValidatedAt, ExpiresAt        time.Time
	Proof                         []byte
	Coverage                      string
	InvokingUser                  bool
	PasswordTries, MaxPAMFailures int
}

// The production registry is deliberately empty. Adding a validator needs review.
var productionSudoSources = map[string]*sudoSource{}

func sudoSourceKey(id, version string) string { return id + "\x00" + version }

// SudoEvidenceSource selects a compiled verifier. Callers cannot register one.
type SudoEvidenceSource struct{ source *sudoSource }

// SudoEvidenceIssuer is separate from consumer admission and administration.
type SudoEvidenceIssuer struct {
	store  *Store
	source *sudoSource
}

// SudoValidationChallenge is sealed to one issuer and retained challenge.
type SudoValidationChallenge struct {
	issuer          *SudoEvidenceIssuer
	id              uuid.UUID
	context         SudoValidationContext
	account         AccountSnapshot
	requestedFamily uuid.UUID
}

// SudoProfileReference is a candidate row sealed to its Store, never unchecked claims.
type SudoProfileReference struct {
	store *Store
	id    uuid.UUID
}

// SudoAdmission binds the expected invocation to an opaque durable reference.
type SudoAdmission struct {
	Reference  SudoProfileReference
	Descriptor SudoDescriptor
}

// SudoProfileAdministrator can only revoke existing evidence, without a source.
type SudoProfileAdministrator struct{ store *Store }

var (
	ErrSudoEvidenceUnavailable = errors.New("credprotect: sudo evidence source unavailable")
	ErrSudoEvidenceInvalid     = errors.New("credprotect: invalid sudo evidence")
	ErrSudoEvidenceConflict    = errors.New("credprotect: sudo evidence action conflict")
	ErrSudoProfileUnavailable  = errors.New("credprotect: durable sudo profile unavailable")
	ErrSudoProfileStale        = errors.New("credprotect: durable sudo profile stale")
)

func validSudoSource(v *sudoSource) bool {
	return v != nil && v.id != "" && v.version != "" && v.manifest != [32]byte{} && v.duration > 0 && v.lifetime > 0 && v.proofLimit > 0 && v.verify != nil
}

// OpenSudoEvidenceSource opens an exact reviewed compiled source.
func OpenSudoEvidenceSource(id, version string) (SudoEvidenceSource, error) {
	v := productionSudoSources[sudoSourceKey(id, version)]
	if !validSudoSource(v) {
		return SudoEvidenceSource{}, ErrSudoEvidenceUnavailable
	}
	return SudoEvidenceSource{v}, nil
}
func (s *Store) sudoSource(id, version string, digest []byte) *sudoSource {
	v := s.sudoSources[sudoSourceKey(id, version)]
	if !validSudoSource(v) || !bytes.Equal(v.manifest[:], digest) {
		return nil
	}
	return v
}

// NewSudoEvidenceIssuer refuses arbitrary or foreign source capabilities.
func NewSudoEvidenceIssuer(s *Store, source SudoEvidenceSource) (*SudoEvidenceIssuer, error) {
	v := source.source
	if s == nil || !validSudoSource(v) || s.sudoSources[sudoSourceKey(v.id, v.version)] != v {
		return nil, ErrSudoEvidenceUnavailable
	}
	return &SudoEvidenceIssuer{s, v}, nil
}

// NewSudoProfileAdministrator does not grant evidence issuance.
func NewSudoProfileAdministrator(s *Store) *SudoProfileAdministrator {
	return &SudoProfileAdministrator{s}
}

// Context returns a copy; editing it cannot change the sealed challenge.
func (i *SudoEvidenceIssuer) Context(c SudoValidationChallenge) (SudoValidationContext, error) {
	if i == nil || c.issuer != i || c.id == uuid.Nil {
		return SudoValidationContext{}, ErrSudoEvidenceInvalid
	}
	return c.context, nil
}

type sudoAccountJSON struct {
	HostID             uuid.UUID `json:"host_id"`
	CredentialID       uuid.UUID `json:"credential_id"`
	Hostname           string    `json:"hostname"`
	IP                 string    `json:"ip_address"`
	Port               uint16    `json:"port"`
	Login              string    `json:"effective_login"`
	HostRevision       int64     `json:"host_revision"`
	CredentialRevision int64     `json:"credential_revision"`
}

func accountJSON(a AccountSnapshot) sudoAccountJSON {
	return sudoAccountJSON{a.host, a.credential, a.hostname, a.ip.String(), a.port, a.username, a.hostRevision, a.credentialRevision}
}
func jsonBytes(v any) []byte { b, _ := json.Marshal(v); return b }
func sudoGuard(ctx context.Context, tx ObservationDBTX, h uuid.UUID, exclusive bool) error {
	_, err := tx.Exec(ctx, `SELECT openwatch_sudo_policy_guard($1,$2)`, h, exclusive)
	return err
}
func (s *Store) sudoAccountLock(ctx context.Context, tx pgx.Tx, a AccountSnapshot, exclusive bool) error {
	if !a.valid() {
		return ErrInvalid
	}
	if err := lockUsername(ctx, tx, normalizeUsername(a.username)); err != nil {
		return err
	}
	if err := sudoGuard(ctx, tx, a.host, exclusive); err != nil {
		return err
	}
	hl := "FOR SHARE"
	if exclusive {
		hl = "FOR UPDATE"
	}
	v, err := readAccount(ctx, tx, a.host, a.credential, hl, "FOR SHARE")
	if err != nil {
		return err
	}
	if v != a {
		return ErrAccountSnapshotChanged
	}
	return nil
}
func (i *SudoEvidenceIssuer) valid() bool {
	return i != nil && i.store != nil && validSudoSource(i.source) && i.store.sudoSources[sudoSourceKey(i.source.id, i.source.version)] == i.source
}

// Begin records a challenge without running any network operation.
func (i *SudoEvidenceIssuer) Begin(ctx context.Context, r SudoValidationRequest) (SudoValidationChallenge, error) {
	if !i.valid() {
		return SudoValidationChallenge{}, ErrSudoEvidenceUnavailable
	}
	if !r.Actor.valid() || !r.Descriptor.valid(r.Account) {
		return SudoValidationChallenge{}, ErrSudoEvidenceInvalid
	}
	var c SudoValidationChallenge
	err := i.store.inTx(ctx, func(tx pgx.Tx) error {
		if err := i.store.sudoAccountLock(ctx, tx, r.Account, true); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT openwatch_sudo_begin_policy_write($1)`, r.Account.host); err != nil {
			return err
		}
		var old uuid.UUID
		err := tx.QueryRow(ctx, `SELECT id FROM credprotect_sudo_challenges WHERE actor_id=$1 AND action_id=$2`, r.Actor.ID, r.Actor.ActionID).Scan(&old)
		if err == nil {
			existing, err := i.readChallenge(ctx, tx, old)
			if err != nil {
				return err
			}
			if existing.requestedFamily != r.FamilyID || existing.account != r.Account || existing.context.Descriptor != r.Descriptor || existing.context.Actor != r.Actor {
				return ErrSudoEvidenceConflict
			}
			now, err := i.store.now(ctx, tx)
			if err != nil {
				return err
			}
			if !now.Before(existing.context.NotAfter) {
				return ErrSudoEvidenceInvalid
			}
			c = existing
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		now, err := i.store.now(ctx, tx)
		if err != nil {
			return err
		}
		now = now.UTC().Truncate(time.Microsecond)
		root, err := ensureRoot(ctx, tx, normalizeUsername(r.Account.username), now)
		if err != nil {
			return err
		}
		v := SudoValidationContext{ChallengeID: newID(), HostID: r.Account.host, CredentialID: r.Account.credential, Hostname: r.Account.hostname, IPAddress: r.Account.ip.String(), Port: r.Account.port, ExactLogin: r.Account.username, HostRevision: r.Account.hostRevision, CredentialRevision: r.Account.credentialRevision, SourceID: i.source.id, SourceVersion: i.source.version, SourceManifestDigest: i.source.manifest, Descriptor: r.Descriptor, Actor: r.Actor, StartedAt: now, NotAfter: now.Add(i.source.duration), FamilyID: r.FamilyID}
		if err := tx.QueryRow(ctx, `SELECT id,epoch FROM credprotect_sudo_host_policy WHERE host_id=$1`, v.HostID).Scan(&v.PolicyID, &v.PolicyEpoch); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO credprotect_sudo_account_gates(id,host_policy_id,root_id,epoch,created_at) VALUES($1,$2,$3,1,$4) ON CONFLICT(host_policy_id,root_id) DO NOTHING`, newID(), v.PolicyID, root, now); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT id,epoch FROM credprotect_sudo_account_gates WHERE host_policy_id=$1 AND root_id=$2 FOR UPDATE`, v.PolicyID, root).Scan(&v.GateID, &v.AccountEpoch); err != nil {
			return err
		}
		if r.FamilyID == uuid.Nil {
			v.FamilyID = newID()
		} else {
			var d []byte
			err := tx.QueryRow(ctx, `SELECT p.id,c.descriptor FROM credprotect_sudo_profiles p JOIN credprotect_sudo_evidence e ON e.id=p.evidence_id JOIN credprotect_sudo_challenges c ON c.id=e.challenge_id WHERE p.family_id=$1 AND p.gate_id=$2 ORDER BY p.revision DESC LIMIT 1 FOR UPDATE OF p`, r.FamilyID, v.GateID).Scan(&v.PriorProfileID, &d)
			if err != nil {
				return ErrSudoEvidenceConflict
			}
			var prior SudoDescriptor
			if json.Unmarshal(d, &prior) != nil || prior != r.Descriptor {
				return ErrSudoEvidenceConflict
			}
		}
		_, err = tx.Exec(ctx, `INSERT INTO credprotect_sudo_challenges(id,source_id,source_version,source_manifest_digest,actor_id,action_id,basis,requested_family_id,family_id,prior_profile_id,account_snapshot,descriptor,gate_id,account_epoch,policy_id,policy_epoch,started_at,not_after) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)`, v.ChallengeID, v.SourceID, v.SourceVersion, v.SourceManifestDigest[:], r.Actor.ID, r.Actor.ActionID, r.Actor.Basis, nullableID(r.FamilyID), v.FamilyID, nullableID(v.PriorProfileID), jsonBytes(accountJSON(r.Account)), jsonBytes(r.Descriptor), v.GateID, v.AccountEpoch, v.PolicyID, v.PolicyEpoch, v.StartedAt, v.NotAfter)
		if err != nil {
			return err
		}
		c = SudoValidationChallenge{i, v.ChallengeID, v, r.Account, r.FamilyID}
		return nil
	})
	if err != nil {
		return SudoValidationChallenge{}, err
	}
	return c, nil
}
func nullableID(v uuid.UUID) any {
	if v == uuid.Nil {
		return nil
	}
	return v
}
func (i *SudoEvidenceIssuer) readChallenge(ctx context.Context, q Reader, id uuid.UUID) (SudoValidationChallenge, error) {
	c := SudoValidationChallenge{issuer: i, id: id}
	v := &c.context
	v.ChallengeID = id
	var a, d, manifest []byte
	var requested, prior *uuid.UUID
	err := q.QueryRow(ctx, `SELECT source_id,source_version,source_manifest_digest,actor_id,action_id,basis,requested_family_id,family_id,prior_profile_id,account_snapshot,descriptor,gate_id,account_epoch,policy_id,policy_epoch,started_at,not_after FROM credprotect_sudo_challenges WHERE id=$1`, id).Scan(&v.SourceID, &v.SourceVersion, &manifest, &v.Actor.ID, &v.Actor.ActionID, &v.Actor.Basis, &requested, &v.FamilyID, &prior, &a, &d, &v.GateID, &v.AccountEpoch, &v.PolicyID, &v.PolicyEpoch, &v.StartedAt, &v.NotAfter)
	if err != nil {
		return c, err
	}
	if len(manifest) != 32 {
		return c, ErrSudoEvidenceInvalid
	}
	copy(v.SourceManifestDigest[:], manifest)
	if requested != nil {
		c.requestedFamily = *requested
	}
	if prior != nil {
		v.PriorProfileID = *prior
	}
	var wire sudoAccountJSON
	if json.Unmarshal(a, &wire) != nil || json.Unmarshal(d, &v.Descriptor) != nil {
		return c, ErrSudoEvidenceInvalid
	}
	ip, err := netip.ParseAddr(wire.IP)
	if err != nil {
		return c, ErrSudoEvidenceInvalid
	}
	c.account = AccountSnapshot{host: wire.HostID, credential: wire.CredentialID, hostname: wire.Hostname, ip: ip, port: wire.Port, username: wire.Login, hostRevision: wire.HostRevision, credentialRevision: wire.CredentialRevision, sealed: true}
	v.StartedAt = v.StartedAt.UTC()
	v.NotAfter = v.NotAfter.UTC()
	v.HostID = wire.HostID
	v.CredentialID = wire.CredentialID
	v.Hostname = wire.Hostname
	v.IPAddress = wire.IP
	v.Port = wire.Port
	v.ExactLogin = wire.Login
	v.HostRevision = wire.HostRevision
	v.CredentialRevision = wire.CredentialRevision
	return c, nil
}

// Commit authenticates raw evidence and atomically creates one immutable revision.
func (i *SudoEvidenceIssuer) Commit(ctx context.Context, c SudoValidationChallenge, artifact []byte) (SudoProfileReference, error) {
	if !i.valid() {
		return SudoProfileReference{}, ErrSudoEvidenceUnavailable
	}
	if c.issuer != i || c.id == uuid.Nil {
		return SudoProfileReference{}, ErrSudoEvidenceInvalid
	}
	artifact = bytes.Clone(artifact)
	receipt, err := i.source.verify(ctx, bytes.Clone(artifact), c.context)
	if err != nil {
		return SudoProfileReference{}, fmt.Errorf("%w: verifier refused", ErrSudoEvidenceInvalid)
	}
	if !reflect.DeepEqual(receipt.Context, c.context) || len(receipt.Proof) == 0 || len(receipt.Proof) > i.source.proofLimit || receipt.Coverage == "" || !receipt.InvokingUser || receipt.PasswordTries != 1 || receipt.MaxPAMFailures != 1 {
		return SudoProfileReference{}, ErrSudoEvidenceInvalid
	}
	artifactHash := sha256.Sum256(artifact)
	proofHash := sha256.Sum256(receipt.Proof)
	var id uuid.UUID
	err = i.store.inTx(ctx, func(tx pgx.Tx) error {
		if err := i.store.sudoAccountLock(ctx, tx, c.account, false); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT id FROM credprotect_sudo_account_gates WHERE id=$1 FOR UPDATE`, c.context.GateID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT id FROM credprotect_sudo_challenges WHERE id=$1 FOR UPDATE`, c.id); err != nil {
			return err
		}
		stored, err := i.readChallenge(ctx, tx, c.id)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(stored, c) {
			return ErrSudoEvidenceInvalid
		}
		var oldHash []byte
		err = tx.QueryRow(ctx, `SELECT p.id,e.artifact_digest FROM credprotect_sudo_evidence e JOIN credprotect_sudo_profiles p ON p.evidence_id=e.id WHERE e.challenge_id=$1`, c.id).Scan(&id, &oldHash)
		if err == nil {
			if !bytes.Equal(oldHash, artifactHash[:]) {
				return ErrSudoEvidenceConflict
			}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		var ae, pe int64
		if err := tx.QueryRow(ctx, `SELECT g.epoch,p.epoch FROM credprotect_sudo_account_gates g JOIN credprotect_sudo_host_policy p ON p.id=g.host_policy_id WHERE g.id=$1 AND p.id=$2`, c.context.GateID, c.context.PolicyID).Scan(&ae, &pe); err != nil {
			return err
		}
		if ae != c.context.AccountEpoch || pe != c.context.PolicyEpoch {
			return ErrSudoProfileStale
		}
		now, err := i.store.now(ctx, tx)
		if err != nil {
			return err
		}
		if !validReceiptTime(receipt, c.context, now, i.source) {
			return ErrSudoEvidenceInvalid
		}
		rev := int64(1)
		if c.context.PriorProfileID != uuid.Nil {
			if err := tx.QueryRow(ctx, `SELECT revision+1 FROM credprotect_sudo_profiles WHERE id=$1 FOR UPDATE`, c.context.PriorProfileID).Scan(&rev); err != nil {
				return err
			}
		}
		evidence := newID()
		id = newID()
		if _, err := tx.Exec(ctx, `INSERT INTO credprotect_sudo_evidence(id,challenge_id,source_id,source_version,source_manifest_digest,artifact_digest,proof_digest,verified_proof,claims,validated_at,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, evidence, c.id, i.source.id, i.source.version, i.source.manifest[:], artifactHash[:], proofHash[:], receipt.Proof, jsonBytes(receipt), receipt.ValidatedAt, receipt.ExpiresAt); err != nil {
			return err
		}
		d := c.context.Descriptor
		if _, err := tx.Exec(ctx, `INSERT INTO credprotect_sudo_profiles(id,family_id,revision,prior_profile_id,evidence_id,gate_id,policy_id,account_epoch,policy_epoch,host_revision,exact_login,format,invocation_digest,purpose,target,mode,expires_at,created_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)`, id, c.context.FamilyID, rev, nullableID(c.context.PriorProfileID), evidence, c.context.GateID, c.context.PolicyID, ae, pe, c.context.HostRevision, c.context.ExactLogin, d.FormatVersion, d.Digest[:], d.Purpose, d.Target, d.Mode, receipt.ExpiresAt, now); err != nil {
			return err
		}
		now, err = i.store.now(ctx, tx)
		if err != nil {
			return err
		}
		if !validReceiptTime(receipt, c.context, now, i.source) {
			return ErrSudoEvidenceInvalid
		}
		return nil
	})
	if err != nil {
		return SudoProfileReference{}, err
	}
	return SudoProfileReference{i.store, id}, nil
}
func validReceiptTime(r sudoReceipt, c SudoValidationContext, now time.Time, s *sudoSource) bool {
	return !r.ValidatedAt.Before(c.StartedAt) && r.ValidatedAt.Before(c.NotAfter) && !r.ValidatedAt.After(now) && now.Before(c.NotAfter) && now.Before(r.ExpiresAt) && !r.ExpiresAt.After(r.ValidatedAt.Add(s.lifetime)) && r.ValidatedAt.Equal(r.ValidatedAt.Truncate(time.Microsecond)) && r.ExpiresAt.Equal(r.ExpiresAt.Truncate(time.Microsecond))
}

// Private handles redact formatting and refuse all serialization.
func (v SudoEvidenceSource) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "sudo evidence source")
}
func (v SudoValidationChallenge) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "sudo validation challenge")
}
func (v SudoProfileReference) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "sudo profile reference")
}
func (v SudoEvidenceSource) MarshalJSON() ([]byte, error)      { return nil, ErrInvalid }
func (v SudoValidationChallenge) MarshalJSON() ([]byte, error) { return nil, ErrInvalid }
func (v SudoProfileReference) MarshalJSON() ([]byte, error)    { return nil, ErrInvalid }
func (v *SudoEvidenceSource) UnmarshalJSON([]byte) error {
	*v = SudoEvidenceSource{}
	return ErrInvalid
}
func (v *SudoValidationChallenge) UnmarshalJSON([]byte) error {
	*v = SudoValidationChallenge{}
	return ErrInvalid
}
func (v *SudoProfileReference) UnmarshalJSON([]byte) error {
	*v = SudoProfileReference{}
	return ErrInvalid
}

// Format redacts issuer capability state.
func (v SudoEvidenceIssuer) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "sudo evidence issuer")
}

// Format redacts administration capability state.
func (v SudoProfileAdministrator) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "sudo profile administrator")
}

// MarshalJSON refuses persistence of issuer authority.
func (v SudoEvidenceIssuer) MarshalJSON() ([]byte, error) { return nil, ErrInvalid }

// MarshalJSON refuses persistence of administration authority.
func (v SudoProfileAdministrator) MarshalJSON() ([]byte, error) { return nil, ErrInvalid }

// UnmarshalJSON clears and refuses caller-created issuers.
func (v *SudoEvidenceIssuer) UnmarshalJSON([]byte) error {
	*v = SudoEvidenceIssuer{}
	return ErrInvalid
}

// UnmarshalJSON clears and refuses caller-created administrators.
func (v *SudoProfileAdministrator) UnmarshalJSON([]byte) error {
	*v = SudoProfileAdministrator{}
	return ErrInvalid
}
