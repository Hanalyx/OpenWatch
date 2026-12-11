package credprotect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"time"

	"github.com/Hanalyx/openwatch/internal/credential"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// ObservationConsumer binds a handle to a closed production read purpose.
type ObservationConsumer string

const (
	ObservationDiscovery     ObservationConsumer = "discovery"
	ObservationCollector     ObservationConsumer = "collector"
	ObservationScheduled     ObservationConsumer = "scheduled"
	ObservationBanner        ObservationConsumer = "banner"
	ObservationKensaScan     ObservationConsumer = "kensa_scan"
	ObservationKensaPreview  ObservationConsumer = "kensa_preview"
	ObservationKensaApply    ObservationConsumer = "kensa_apply"
	ObservationKensaRollback ObservationConsumer = "kensa_rollback"
)

func (c ObservationConsumer) valid() bool {
	return c == ObservationDiscovery || c == ObservationCollector || c == ObservationScheduled || c == ObservationBanner || c == ObservationKensaScan || c == ObservationKensaPreview || c == ObservationKensaApply || c == ObservationKensaRollback
}

// ObservationSelection selects inventory once, without decrypting material.
type ObservationSelection struct {
	HostID, CredentialID uuid.UUID
	Consumer             ObservationConsumer
}
type observationEndpoint struct {
	host     uuid.UUID
	hostname string
	ip       netip.Addr
	port     uint16
	revision int64
	deleted  bool
}
type observationOriginState struct {
	store      *Store
	consumer   ObservationConsumer
	endpoint   observationEndpoint
	account    AccountSnapshot
	accountErr error
	generation int64
	id         uuid.UUID
	captured   time.Time
}

// ObservationOrigin is a process-local capability, not serialized evidence.
type ObservationOrigin struct{ state *observationOriginState }

func (o ObservationOrigin) valid(s *Store) bool {
	return o.state != nil && o.state.store == s && o.state.generation > 0 && o.state.consumer.valid()
}
func (o ObservationOrigin) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "observation origin")
}
func (ObservationOrigin) MarshalJSON() ([]byte, error)  { return nil, ErrInvalid }
func (o *ObservationOrigin) UnmarshalJSON([]byte) error { *o = ObservationOrigin{}; return ErrInvalid }
func (o ObservationOrigin) Account() (AccountSnapshot, bool) {
	if o.state == nil {
		return AccountSnapshot{}, false
	}
	return o.state.account, o.state.account.valid()
}
func (o ObservationOrigin) AccountFailure() error {
	if o.state == nil {
		return ErrInvalid
	}
	return o.state.accountErr
}
func (o ObservationOrigin) Endpoint() (netip.Addr, uint16) {
	if o.state == nil {
		return netip.Addr{}, 0
	}
	return o.state.endpoint.ip, o.state.endpoint.port
}
func (o ObservationOrigin) Consumer() ObservationConsumer {
	if o.state == nil {
		return ""
	}
	return o.state.consumer
}

// ObservationProvenance attributes a value. It cannot mint an origin handle.
type ObservationProvenance struct {
	OperationID        uuid.UUID `json:"operation_id"`
	HostID             uuid.UUID `json:"host_id"`
	CredentialID       uuid.UUID `json:"credential_id,omitempty"`
	HostRevision       int64     `json:"host_revision"`
	CredentialRevision int64     `json:"credential_revision,omitempty"`
	Hostname           string    `json:"hostname"`
	Endpoint           string    `json:"endpoint"`
	Port               uint16    `json:"port"`
	Username           string    `json:"username,omitempty"`
	Generation         int64     `json:"generation"`
	CapturedAt         time.Time `json:"captured_at"`
}

// Equal reports whether p and q name the same origin. It compares each field,
// and the capture time by instant: a time.Time's == also compares its
// Location, which a JSON copy changes when the process runs in UTC.
func (p ObservationProvenance) Equal(q ObservationProvenance) bool {
	return p.OperationID == q.OperationID && p.HostID == q.HostID && p.CredentialID == q.CredentialID &&
		p.HostRevision == q.HostRevision && p.CredentialRevision == q.CredentialRevision &&
		p.Hostname == q.Hostname && p.Endpoint == q.Endpoint && p.Port == q.Port && p.Username == q.Username &&
		p.Generation == q.Generation && p.CapturedAt.Equal(q.CapturedAt)
}

// UnmarshalJSON decodes the capture time in UTC, the form capture builds, so
// a copy read back from JSON has the same canonical value as its origin.
func (p *ObservationProvenance) UnmarshalJSON(raw []byte) error {
	type plain ObservationProvenance
	var v plain
	if e := json.Unmarshal(raw, &v); e != nil {
		return e
	}
	v.CapturedAt = v.CapturedAt.UTC()
	*p = ObservationProvenance(v)
	return nil
}

func (o ObservationOrigin) Provenance() ObservationProvenance {
	if o.state == nil {
		return ObservationProvenance{}
	}
	v := o.state
	e := v.endpoint
	a := v.account
	return ObservationProvenance{OperationID: v.id, HostID: e.host, CredentialID: a.credential, HostRevision: e.revision, CredentialRevision: a.credentialRevision, Hostname: e.hostname, Endpoint: e.ip.String(), Port: e.port, Username: a.username, Generation: v.generation, CapturedAt: v.captured}
}
func readObservationEndpoint(ctx context.Context, q Reader, h uuid.UUID, lock string) (observationEndpoint, error) {
	e := observationEndpoint{host: h}
	var ip string
	var port int
	err := q.QueryRow(ctx, `SELECT hostname,host(ip_address),port,auth_revision,deleted_at IS NOT NULL FROM hosts WHERE id=$1 `+lock, h).Scan(&e.hostname, &ip, &port, &e.revision, &e.deleted)
	if errors.Is(err, pgx.ErrNoRows) {
		return e, ErrAccountSnapshotChanged
	}
	if err != nil {
		return e, err
	}
	e.ip, err = netip.ParseAddr(ip)
	if err != nil || port < 1 || port > 65535 {
		return e, ErrInvalid
	}
	e.ip = e.ip.Unmap()
	e.port = uint16(port)
	return e, nil
}

// CaptureObservation commits a retained generation before any network work.
func (s *Store) CaptureObservation(ctx context.Context, r ObservationSelection) (ObservationOrigin, error) {
	if s == nil || s.db == nil || ctx == nil || r.HostID == uuid.Nil || !r.Consumer.valid() {
		return ObservationOrigin{}, ErrInvalid
	}
	v := &observationOriginState{store: s, consumer: r.Consumer, id: newID()}
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		initial, e := readObservationEndpoint(ctx, tx, r.HostID, "")
		if e != nil {
			return e
		}
		if initial.deleted {
			return ErrAccountSnapshotChanged
		}
		if r.Consumer != ObservationBanner {
			c := r.CredentialID
			if c == uuid.Nil {
				c, e = credential.SelectIDWith(ctx, tx, r.HostID)
				if e != nil && !errors.Is(e, credential.ErrNoCredential) {
					return e
				}
			}
			if c != uuid.Nil {
				v.account, e = readAccount(ctx, tx, r.HostID, c, "", "")
			}
			if e != nil && !errors.Is(e, ErrAccountSnapshotChanged) && !errors.Is(e, credential.ErrNoCredential) {
				return e
			}
			v.accountErr = e
			if !v.account.valid() {
				v.accountErr = credential.ErrNoCredential
			}
		}
		if v.account.valid() {
			if e = lockUsername(ctx, tx, normalizeUsername(v.account.username)); e != nil {
				return e
			}
		}
		if e = sudoGuard(ctx, tx, r.HostID, true); e != nil {
			return e
		}
		current, e := readObservationEndpoint(ctx, tx, r.HostID, "FOR UPDATE")
		if e != nil {
			return e
		}
		if current != initial || current.deleted {
			return ErrAccountSnapshotChanged
		}
		v.endpoint = current
		if v.account.valid() {
			if e = recheckAccount(ctx, tx, v.account, "FOR SHARE"); e != nil {
				return e
			}
		}
		e = tx.QueryRow(ctx, `INSERT INTO host_observation_heads(host_id,generation) VALUES($1,1) ON CONFLICT(host_id) DO UPDATE SET generation=host_observation_heads.generation+1 RETURNING generation`, r.HostID).Scan(&v.generation)
		if e != nil {
			return e
		}
		v.captured, e = s.now(ctx, tx)
		// Canonical UTC, whatever location the clock or pgx answers in.
		v.captured = v.captured.UTC()
		return e
	})
	if err != nil {
		return ObservationOrigin{}, err
	}
	return ObservationOrigin{state: v}, nil
}

// ObservationDBTX cannot commit or start an independent transaction.
type ObservationDBTX interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}
type observationDB struct{ tx ObservationDBTX }

func (d observationDB) Exec(c context.Context, q string, a ...any) (pgconn.CommandTag, error) {
	return d.tx.Exec(c, q, a...)
}
func (d observationDB) Query(c context.Context, q string, a ...any) (pgx.Rows, error) {
	return d.tx.Query(c, q, a...)
}
func (d observationDB) QueryRow(c context.Context, q string, a ...any) pgx.Row {
	return d.tx.QueryRow(c, q, a...)
}

// ObservationWrite exposes validated masks under the transaction's live locks.
type ObservationWrite struct {
	db                    observationDB
	origin                ObservationOrigin
	endpointOK, accountOK bool
}

func (w ObservationWrite) DB() ObservationDBTX               { return w.db }
func (w ObservationWrite) EndpointValid() bool               { return w.endpointOK }
func (w ObservationWrite) AccountValid() bool                { return w.accountOK }
func (w ObservationWrite) Generation() int64                 { return w.origin.state.generation }
func (w ObservationWrite) Provenance() ObservationProvenance { return w.origin.Provenance() }

// WithObservationWrite checks the retained target and owns the entire save.
// Invalid masks permit attributed history only; callers must not apply facts.
func (s *Store) WithObservationWrite(ctx context.Context, o ObservationOrigin, fn func(ObservationWrite) error) error {
	if s == nil || !o.valid(s) || fn == nil {
		return ErrInvalid
	}
	return s.inTx(ctx, func(tx pgx.Tx) error { return s.WithObservationWriteWith(ctx, tx, o, fn) })
}

// WithObservationWriteWith validates the origin within the caller's transaction.
// The caller owns commit, rollback and any scan-specific lock prefix.
func (s *Store) WithObservationWriteWith(ctx context.Context, tx ObservationDBTX, o ObservationOrigin, fn func(ObservationWrite) error) error {
	if s == nil || tx == nil || !o.valid(s) || fn == nil {
		return ErrInvalid
	}
	v := o.state
	// Discovery's existing scheduling prefix must precede every parent lock.
	// Its enqueue and retirement transactions use the same prefix.
	if v.consumer == ObservationDiscovery {
		if _, e := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "host.discovery:"+v.endpoint.host.String()); e != nil {
			return e
		}
	}
	if v.account.valid() {
		if e := lockUsername(ctx, tx, normalizeUsername(v.account.username)); e != nil {
			return e
		}
	}
	if e := sudoGuard(ctx, tx, v.endpoint.host, true); e != nil {
		return e
	}
	current, e := readObservationEndpoint(ctx, tx, v.endpoint.host, "FOR UPDATE")
	if e != nil {
		return e
	}
	w := ObservationWrite{db: observationDB{tx}, origin: o, endpointOK: current == v.endpoint && !current.deleted}
	if v.account.valid() {
		a, e := readAccount(ctx, tx, v.account.host, v.account.credential, "FOR SHARE", "FOR SHARE")
		if e != nil && !errors.Is(e, ErrAccountSnapshotChanged) {
			return e
		}
		w.accountOK = e == nil && a == v.account && w.endpointOK
	}
	// Existing policy state is locked before the observation head. Initialization
	// remains the guarded projection writer's job after origin validation.
	var policy uuid.UUID
	e = tx.QueryRow(ctx, `SELECT id FROM credprotect_sudo_host_policy WHERE host_id=$1 FOR UPDATE`, v.endpoint.host).Scan(&policy)
	if e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return e
	}
	var generation int64
	if e = tx.QueryRow(ctx, `SELECT generation FROM host_observation_heads WHERE host_id=$1 FOR UPDATE`, v.endpoint.host).Scan(&generation); e != nil {
		return e
	}
	if generation < v.generation {
		return ErrInvalid
	}
	return fn(w)
}

// ObservationAccount returns only this store's sealed captured account.
// It grants no admission; callers must still check current account metadata.
func (s *Store) ObservationAccount(o ObservationOrigin) (AccountSnapshot, error) {
	if !o.valid(s) || !o.state.account.valid() {
		return AccountSnapshot{}, ErrInvalid
	}
	return o.state.account, nil
}
