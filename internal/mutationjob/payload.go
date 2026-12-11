// Package mutationjob encodes signed mutation intent without execution authority.
package mutationjob

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/google/uuid"
)

type Kind uint8

const (
	Apply Kind = iota + 1
	Rollback
)

func (k Kind) String() string {
	if k == Apply {
		return "apply"
	}
	if k == Rollback {
		return "rollback"
	}
	return ""
}

type Payload struct {
	ActionID, RequestID, HostID, TargetTxnID uuid.UUID
	Kind                                     Kind
	RuleID                                   string
	Actor                                    audit.Actor
}

var ErrInvalid = errors.New("mutation: invalid signed intent")

const domain = "openwatch-remediation-v2\x00"

type envelope struct {
	Version     int       `json:"version"`
	ActionID    uuid.UUID `json:"action_id"`
	RequestID   uuid.UUID `json:"request_id"`
	HostID      uuid.UUID `json:"host_id"`
	TargetTxnID uuid.UUID `json:"target_txn_id"`
	Kind        Kind      `json:"kind"`
	RuleID      string    `json:"rule_id"`
	ActorType   string    `json:"actor_type"`
	ActorID     uuid.UUID `json:"actor_id"`
	HMAC        string    `json:"hmac"`
}

func actorID(p Payload) (uuid.UUID, error) {
	if p.Actor.Type == audit.ActorSystem && p.Actor.ID == "" {
		return uuid.Nil, nil
	}
	if p.Actor.Type != audit.ActorUser && p.Actor.Type != audit.ActorAPIKey {
		return uuid.Nil, ErrInvalid
	}
	id, err := uuid.Parse(p.Actor.ID)
	if err != nil || id == uuid.Nil {
		return uuid.Nil, ErrInvalid
	}
	return id, nil
}
func encode(p Payload) ([]byte, error) {
	id, err := actorID(p)
	if err != nil || p.ActionID == uuid.Nil || p.RequestID == uuid.Nil || p.HostID == uuid.Nil || len(p.RuleID) == 0 || len(p.RuleID) > 1024 || !utf8.ValidString(p.RuleID) || (p.Kind != Apply && p.Kind != Rollback) || (p.Kind == Apply && p.TargetTxnID != uuid.Nil) || (p.Kind == Rollback && p.TargetTxnID == uuid.Nil) {
		return nil, ErrInvalid
	}
	b := append([]byte(domain), p.ActionID[:]...)
	b = append(b, p.RequestID[:]...)
	b = append(b, p.HostID[:]...)
	b = append(b, p.TargetTxnID[:]...)
	b = append(b, byte(p.Kind))
	for _, s := range []string{p.RuleID, p.Actor.Type} {
		length := len(s)
		if length > 1024 {
			return nil, ErrInvalid
		}
		b = binary.BigEndian.AppendUint32(b, uint32(length))
		b = append(b, s...)
	}
	return append(b, id[:]...), nil
}
func Marshal(key []byte, p Payload) ([]byte, error) {
	if len(key) != 32 {
		return nil, ErrInvalid
	}
	b, err := encode(p)
	if err != nil {
		return nil, err
	}
	id, _ := actorID(p)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(b)
	return json.Marshal(envelope{2, p.ActionID, p.RequestID, p.HostID, p.TargetTxnID, p.Kind, p.RuleID, p.Actor.Type, id, hex.EncodeToString(mac.Sum(nil))})
}
func Verify(key, raw []byte) (Payload, error) {
	if len(key) != 32 || len(raw) > 65536 || !utf8.Valid(raw) {
		return Payload{}, ErrInvalid
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	first, err := decoder.Token()
	if err != nil || first != json.Delim('{') {
		return Payload{}, ErrInvalid
	}
	seen := map[string]bool{}
	for decoder.More() {
		k, err := decoder.Token()
		name, ok := k.(string)
		if err != nil || !ok || seen[name] {
			return Payload{}, ErrInvalid
		}
		seen[name] = true
		var value json.RawMessage
		if err = decoder.Decode(&value); err != nil {
			return Payload{}, ErrInvalid
		}
	}
	if _, err = decoder.Token(); err != nil {
		return Payload{}, ErrInvalid
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return Payload{}, ErrInvalid
	}
	if len(seen) != 10 {
		return Payload{}, ErrInvalid
	}
	decoder = json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var e envelope
	if err = decoder.Decode(&e); err != nil || e.Version != 2 {
		return Payload{}, ErrInvalid
	}
	actor := audit.Actor{Type: e.ActorType, ID: e.ActorID.String()}
	if actor.Type == audit.ActorSystem {
		if e.ActorID != uuid.Nil {
			return Payload{}, ErrInvalid
		}
		actor.ID = ""
	}
	p := Payload{e.ActionID, e.RequestID, e.HostID, e.TargetTxnID, e.Kind, e.RuleID, actor}
	b, err := encode(p)
	if err != nil {
		return Payload{}, err
	}
	tag, err := hex.DecodeString(e.HMAC)
	if err != nil || len(tag) != 32 {
		return Payload{}, ErrInvalid
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(b)
	if !hmac.Equal(tag, mac.Sum(nil)) {
		return Payload{}, ErrInvalid
	}
	return p, nil
}
