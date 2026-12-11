package credprotect

import (
	"bytes"
	"context"
	"net/netip"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ObservedFieldView preserves historical attribution while masking current use.
// It is reporting data only; it cannot authorize admission or issue evidence.
type ObservedFieldView struct {
	Field          ObservedField
	AttemptCurrent bool
	ValueCurrent   bool
}

type observationValidity struct{ endpoint, account bool }

// ObservationReader is the read surface for a consistent projection snapshot.
type ObservationReader interface {
	Reader
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

// ObservationViewRequest attributes one projection in a batched read.
type ObservationViewRequest struct {
	HostID   uuid.UUID
	Consumer ObservationConsumer
	State    ObservationState
}
type observationHostMetadata struct {
	endpoint   observationEndpoint
	override   *string
	generation int64
}
type observationCredentialMetadata struct {
	username, scope string
	scopeID         *uuid.UUID
	active          bool
	revision        int64
}

// ReadObservationView compares stored provenance with the pinned account.
// Read it in the same read-only repeatable-read transaction as the projection.
func ReadObservationView(ctx context.Context, q ObservationReader, host uuid.UUID, consumer ObservationConsumer, state ObservationState) (map[string]ObservedFieldView, error) {
	views, err := ReadObservationViews(ctx, q, []ObservationViewRequest{{HostID: host, Consumer: consumer, State: state}})
	if err != nil {
		return nil, err
	}
	return views[0], nil
}

// ReadObservationViews uses at most two metadata queries for the entire page.
// It never selects defaults, decrypts credentials or creates admission handles.
func ReadObservationViews(ctx context.Context, q ObservationReader, requests []ObservationViewRequest) ([]map[string]ObservedFieldView, error) {
	if ctx == nil || q == nil {
		return nil, ErrInvalid
	}
	hosts := map[uuid.UUID]observationHostMetadata{}
	credentials := map[uuid.UUID]observationCredentialMetadata{}
	hostIDs, credentialIDs := []uuid.UUID{}, []uuid.UUID{}
	seenHost, seenCredential := map[uuid.UUID]bool{}, map[uuid.UUID]bool{}
	for _, r := range requests {
		if r.HostID == uuid.Nil || !r.Consumer.valid() || r.State.Version != 1 || r.State.Fields == nil {
			return nil, ErrInvalid
		}
		if !seenHost[r.HostID] {
			hostIDs = append(hostIDs, r.HostID)
			seenHost[r.HostID] = true
		}
		for _, field := range r.State.Fields {
			ids := []uuid.UUID{field.AttemptOrigin.CredentialID}
			if field.ValueOrigin != nil {
				ids = append(ids, field.ValueOrigin.CredentialID)
			}
			for _, id := range ids {
				if id != uuid.Nil && !seenCredential[id] {
					credentialIDs = append(credentialIDs, id)
					seenCredential[id] = true
				}
			}
		}
	}
	if len(hostIDs) > 0 {
		rows, err := q.Query(ctx, `SELECT h.id,h.hostname,host(h.ip_address),h.port,h.auth_revision,h.deleted_at IS NOT NULL,h.username,COALESCE(o.generation,0) FROM hosts h LEFT JOIN host_observation_heads o ON o.host_id=h.id WHERE h.id=ANY($1::uuid[])`, hostIDs)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var v observationHostMetadata
			var ip string
			var port int
			if err = rows.Scan(&v.endpoint.host, &v.endpoint.hostname, &ip, &port, &v.endpoint.revision, &v.endpoint.deleted, &v.override, &v.generation); err != nil {
				rows.Close()
				return nil, err
			}
			v.endpoint.ip, err = netip.ParseAddr(ip)
			if err != nil || port < 1 || port > 65535 {
				rows.Close()
				return nil, ErrInvalid
			}
			v.endpoint.ip = v.endpoint.ip.Unmap()
			v.endpoint.port = uint16(port)
			hosts[v.endpoint.host] = v
		}
		rows.Close()
		if err = rows.Err(); err != nil {
			return nil, err
		}
	}
	if len(credentialIDs) > 0 {
		rows, err := q.Query(ctx, `SELECT id,username,scope,scope_id,is_active,auth_revision FROM credentials WHERE id=ANY($1::uuid[])`, credentialIDs)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id uuid.UUID
			var c observationCredentialMetadata
			if err = rows.Scan(&id, &c.username, &c.scope, &c.scopeID, &c.active, &c.revision); err != nil {
				rows.Close()
				return nil, err
			}
			credentials[id] = c
		}
		rows.Close()
		if err = rows.Err(); err != nil {
			return nil, err
		}
	}
	out := make([]map[string]ObservedFieldView, len(requests))
	for i, r := range requests {
		check := func(p ObservationProvenance) (observationValidity, error) {
			var result observationValidity
			h, ok := hosts[r.HostID]
			if !ok || p.HostID != r.HostID || p.OperationID == uuid.Nil || p.Generation <= 0 || p.HostRevision <= 0 || p.CapturedAt.IsZero() || h.generation < p.Generation {
				return result, nil
			}
			e := h.endpoint
			result.endpoint = !e.deleted && e.hostname == p.Hostname && e.revision == p.HostRevision && e.ip.String() == p.Endpoint && e.port == p.Port
			c, ok := credentials[p.CredentialID]
			if !result.endpoint || !ok || !c.active || p.CredentialRevision <= 0 || c.revision != p.CredentialRevision {
				return result, nil
			}
			if !(c.scope == "system" && c.scopeID == nil || c.scope == "host" && c.scopeID != nil && *c.scopeID == r.HostID) {
				return result, nil
			}
			username := c.username
			if h.override != nil && *h.override != "" {
				username = *h.override
			}
			result.account = normalizeUsername(username) != "" && username == p.Username
			return result, nil
		}
		var err error
		out[i], err = buildObservationView(r.Consumer, r.State, check)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}
func buildObservationView(consumer ObservationConsumer, state ObservationState, check func(ObservationProvenance) (observationValidity, error)) (map[string]ObservedFieldView, error) {
	out := make(map[string]ObservedFieldView, len(state.Fields))
	for key, field := range state.Fields {
		if !observationFieldAllowed(consumer, key) || field.Generation < 0 {
			return nil, ErrInvalid
		}
		attempt, err := check(field.AttemptOrigin)
		if err != nil {
			return nil, err
		}
		var value observationValidity
		if field.ValueOrigin != nil {
			value, err = check(*field.ValueOrigin)
			if err != nil {
				return nil, err
			}
		}
		current := func(v observationValidity) bool {
			if endpointField(consumer, key) {
				return v.endpoint
			}
			return v.account
		}
		// Do not return aliases into the durable state supplied by the caller.
		field.Value = bytes.Clone(field.Value)
		if field.ValueOrigin != nil {
			p := *field.ValueOrigin
			field.ValueOrigin = &p
		}
		if field.ObservedAt != nil {
			at := *field.ObservedAt
			field.ObservedAt = &at
		}
		attemptCurrent := current(attempt)
		if field.AttemptOrigin.CredentialID == uuid.Nil && field.Evaluation == ObservationNotEvaluated {
			attemptCurrent = attempt.endpoint
		}
		out[key] = ObservedFieldView{Field: field, AttemptCurrent: attemptCurrent, ValueCurrent: current(value)}
	}
	return out, nil
}
