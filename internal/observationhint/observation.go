// Package observationhint saves diagnostic connection hints under origin locks.
package observationhint

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/Hanalyx/openwatch/internal/connprofile"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/jackc/pgx/v5"
)

// MergeObservation saves diagnostic hints in the caller's observation transaction.
// Call before later projections. A hint never creates or validates sudo evidence.
func MergeObservation(ctx context.Context, w credprotect.ObservationWrite, hints connprofile.Profile) error {
	if !w.AccountValid() {
		return nil
	}
	if hints.SSHAuthMethod != connprofile.AuthUnknown && hints.SSHAuthMethod != connprofile.AuthKey && hints.SSHAuthMethod != connprofile.AuthPassword {
		return credprotect.ErrInvalid
	}
	if hints.SudoMode != connprofile.SudoUnknown && hints.SudoMode != connprofile.SudoRoot && hints.SudoMode != connprofile.SudoNopasswd && hints.SudoMode != connprofile.SudoPassword {
		return credprotect.ErrInvalid
	}
	if hints == (connprofile.Profile{}) {
		return nil
	}
	tx := w.DB()
	host := w.Provenance().HostID
	state := credprotect.NewObservationState()
	var raw []byte
	var auth, sudo *string
	err := tx.QueryRow(ctx, `SELECT ssh_auth_method,sudo_mode,observation_state FROM host_connection_profile WHERE host_id=$1 FOR UPDATE`, host).Scan(&auth, &sudo, &raw)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if err == nil {
		if err = json.Unmarshal(raw, &state); err != nil {
			return err
		}
	}
	updates := map[string]credprotect.FieldObservation{}
	for key, value := range map[string]string{"ssh_hint": string(hints.SSHAuthMethod), "sudo_hint": string(hints.SudoMode)} {
		if value != "" {
			b, _ := json.Marshal(value)
			updates[key] = credprotect.FieldObservation{Evaluation: credprotect.ObservationEvaluated, Value: b, ObservedAt: w.Provenance().CapturedAt}
		}
	}
	merged, err := credprotect.MergeObservations(state, w, updates)
	if err != nil {
		return err
	}
	if len(merged.Applied) == 0 {
		return nil
	}
	if merged.Applied["ssh_hint"] {
		auth = ptr(string(hints.SSHAuthMethod))
	}
	if merged.Applied["sudo_hint"] {
		sudo = ptr(string(hints.SudoMode))
	}
	raw, err = json.Marshal(merged.State)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO host_connection_profile(host_id,ssh_auth_method,sudo_mode,observation_state,updated_at) VALUES($1,$2,$3,$4,now()) ON CONFLICT(host_id) DO UPDATE SET ssh_auth_method=EXCLUDED.ssh_auth_method,sudo_mode=EXCLUDED.sudo_mode,observation_state=EXCLUDED.observation_state,updated_at=now()`, host, auth, sudo, raw)
	return err
}

func ptr(s string) *string { return &s }
