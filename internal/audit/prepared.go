package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/jackc/pgx/v5/pgconn"
)

// PreparedEvent seals one validated, redacted audit value before a transaction.
// Reusing the value preserves its identifier and occurrence time.
type PreparedEvent struct{ event *Event }

// Execer stages a write on the transaction supplied by its owner.
type Execer interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}

// Prepare fixes audit defaults and copies the event before it can be staged.
func Prepare(ctx context.Context, code Code, ev Event) (PreparedEvent, error) {
	if _, ok := Metadata[code]; !ok {
		return PreparedEvent{}, errors.New("audit: unknown prepared action")
	}
	if ev.Action != "" && ev.Action != code {
		return PreparedEvent{}, errors.New("audit: conflicting prepared action")
	}
	if ev.CorrelationID == "" {
		if id, ok := correlation.From(ctx); ok {
			ev.CorrelationID = id
		}
	}
	if ev.CorrelationID == "" {
		return PreparedEvent{}, errors.New("audit: prepared event needs correlation")
	}
	if len(ev.Detail) > 0 && !json.Valid(ev.Detail) {
		return PreparedEvent{}, errors.New("audit: malformed prepared detail")
	}
	ev.ActorLabel = ClipDetail(ev.ActorLabel)
	ev.ActorUserAgent = ClipDetail(ev.ActorUserAgent)
	ev.Detail = append(json.RawMessage(nil), ev.Detail...)
	prepared := prepareEvent(ctx, code, ev)
	prepared.Detail, prepared.Redactions = Redact(prepared.Detail)
	if len(prepared.Detail) > 0 {
		var v any
		if err := json.Unmarshal(prepared.Detail, &v); err != nil {
			return PreparedEvent{}, err
		}
		clipPreparedDetail(v)
		detail, err := json.Marshal(v)
		if err != nil {
			return PreparedEvent{}, err
		}
		prepared.Detail = detail
	} else {
		prepared.Detail = json.RawMessage(`{}`)
	}
	if prepared.ParentEventID != nil {
		v := *prepared.ParentEventID
		prepared.ParentEventID = &v
	}
	if prepared.ActorSessionID != nil {
		v := *prepared.ActorSessionID
		prepared.ActorSessionID = &v
	}
	return PreparedEvent{event: prepared}, nil
}

func clipPreparedDetail(v any) {
	switch x := v.(type) {
	case map[string]any:
		for k, value := range x {
			if s, ok := value.(string); ok {
				x[k] = ClipDetail(s)
			} else {
				clipPreparedDetail(value)
			}
		}
	case []any:
		for i, value := range x {
			if s, ok := value.(string); ok {
				x[i] = ClipDetail(s)
			} else {
				clipPreparedDetail(value)
			}
		}
	}
}

// Value returns a copy for frozen terminal receipt construction.
func (p PreparedEvent) Value() (Event, error) {
	if p.event == nil {
		return Event{}, errors.New("audit: missing prepared event")
	}
	e := *p.event
	e.Detail = append(json.RawMessage(nil), e.Detail...)
	e.Redactions = append([]string(nil), e.Redactions...)
	if e.ParentEventID != nil {
		v := *e.ParentEventID
		e.ParentEventID = &v
	}
	if e.ActorSessionID != nil {
		v := *e.ActorSessionID
		e.ActorSessionID = &v
	}
	return e, nil
}

// InsertPreparedWith stages every event on db without committing or emitting.
// Duplicate IDs refuse; the terminal receipt owns idempotent replay.
func InsertPreparedWith(ctx context.Context, db Execer, events []PreparedEvent) error {
	values := make([]Event, len(events))
	for i, p := range events {
		e, err := p.Value()
		if err != nil {
			return err
		}
		values[i] = e
	}
	for _, e := range values {
		tag, err := db.Exec(ctx, insertSQL, e.ID, e.CorrelationID, string(e.Action), nilIfEmpty(string(e.Severity)), nilIfEmpty(string(e.Outcome)), e.ActorType, nilIfEmpty(e.ActorID), nilIfEmpty(e.ActorLabel), nilIfEmpty(e.ActorIP), nilIfEmpty(e.ActorUserAgent), e.ActorSessionID, nilIfEmpty(e.ResourceType), nilIfEmpty(e.ResourceID), e.ParentEventID, nilIfEmpty(e.PolicyVersion), e.Detail, e.Redactions, e.OccurredAt)
		if err != nil {
			return fmt.Errorf("audit: prepared insert: %w", err)
		}
		if tag.RowsAffected() != 1 {
			return errors.New("audit: prepared insert affected no row")
		}
	}
	return nil
}
