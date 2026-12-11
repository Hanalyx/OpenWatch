package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"

	"github.com/Hanalyx/openwatch/internal/config"
	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/Hanalyx/openwatch/internal/mutationresult"
	"github.com/Hanalyx/openwatch/internal/protectedmutation"
)

// evidenceKeySigning selects and checks the Kensa evidence signing key once
// at startup, and returns how each protected apply and rollback composes its
// engine (system-kensa-evidence-key C-03, C-04). A usable key is logged with
// its key ID, and each composition re-checks it and loads only that key. An
// unusable key is logged once as an ERROR with its code and reason; the
// process keeps running, scans and the plan preview continue, and every
// apply and rollback is refused with that code before any host contact.
func evidenceKeySigning(ctx context.Context, cfg *config.Config) protectedmutation.Signing {
	keyFile, publicDir := cfg.Kensa.EvidenceSigningKeyFile, cfg.Kensa.EvidencePublicKeyDir
	key, err := kensa.ResolveEvidenceKey(os.Getenv, keyFile, publicDir)
	if err != nil {
		refusal := evidenceKeyRefusal(err)
		detail := ""
		var kerr *kensa.EvidenceKeyError
		if errors.As(err, &kerr) {
			detail = kerr.Detail
		}
		slog.ErrorContext(ctx, "remediation unavailable: apply and rollback will be refused without contacting a host; scans continue",
			slog.String("code", refusal.Code),
			slog.String("reason", refusal.Message),
			slog.String("detail", detail),
			slog.Bool("plan_preview", true))
		return protectedmutation.Signing{Refused: refusal}
	}
	slog.InfoContext(ctx, "kensa evidence signing key loaded",
		slog.String("key_id", key.KeyID),
		slog.String("path", key.Path),
		slog.String("source", key.Source),
		slog.String("public_key", key.RetainedPublicKey))
	return protectedmutation.Signing{KeyID: key.KeyID, Compose: func(compose func() error) (string, error) {
		used, err := kensa.ComposeWithEvidenceKey(keyFile, publicDir, compose)
		var kerr *kensa.EvidenceKeyError
		if errors.As(err, &kerr) {
			// The key stopped being usable after startup: refuse with its code.
			return "", errors.Join(evidenceKeyRefusal(err), err)
		}
		return used.KeyID, err
	}}
}

// evidenceKeyRefusal maps a key selection error to the refusal recorded in
// the terminal. The kensa codes are a subset of the refusal codes. A message
// that cannot be recorded, such as one naming a path longer than a refusal
// message allows, keeps its code with a fixed message.
func evidenceKeyRefusal(err error) *mutationresult.Refusal {
	var kerr *kensa.EvidenceKeyError
	if !errors.As(err, &kerr) {
		return &mutationresult.Refusal{Code: mutationresult.RefusalEngineUnavailable, Message: mutationresult.RefusalEngineUnavailableMessage}
	}
	r := &mutationresult.Refusal{Code: kerr.Code, Message: kerr.Message()}
	if !r.Valid() {
		r.Message = "the Kensa evidence signing key on this server is not usable (" + kerr.Code + "); run openwatch evidence-key check for details"
	}
	if !r.Valid() {
		return &mutationresult.Refusal{Code: mutationresult.RefusalEngineUnavailable, Message: mutationresult.RefusalEngineUnavailableMessage}
	}
	return r
}

// applyRemediationWiring binds the composed remediation seams onto the
// executor, or records why they are unavailable so apply and rollback fail
// with the stable reason before any host contact. It logs the key Kensa
// signs with, or one ERROR naming the code, path and reason
// (system-kensa-evidence-key C-03, C-04).
func applyRemediationWiring(ctx context.Context, exec *kensa.Executor, w kensa.RemediationWiring) *kensa.Executor {
	if w.UnavailableCode != "" {
		slog.ErrorContext(ctx, "remediation unavailable: apply and rollback will be refused without contacting a host; scans continue",
			slog.String("code", w.UnavailableCode),
			slog.String("reason", w.UnavailableMessage),
			slog.String("detail", w.UnavailableDetail),
			slog.Bool("plan_preview", w.Plan != nil))
		return exec.WithRemediationUnavailable(w.UnavailableCode, w.UnavailableMessage)
	}
	slog.InfoContext(ctx, "kensa evidence signing key loaded",
		slog.String("key_id", w.Key.KeyID),
		slog.String("path", w.Key.Path),
		slog.String("source", w.Key.Source),
		slog.String("public_key", w.Key.RetainedPublicKey))
	return exec.WithRemediateFunc(w.Remediate, w.Rollback)
}

// cmdEvidenceKey reports the Kensa evidence signing key settings this
// process would use (system-kensa-evidence-key C-07, AC-17).
//
//	openwatch evidence-key paths   effective key file, its source and the
//	                               public key directory; exit 0
//	openwatch evidence-key check   key_id and paths when the key is usable
//	                               (exit 0), or its stable code and reason
//	                               (exit 1)
//
// Packaging calls `paths` with /etc/openwatch/secrets.env loaded so it
// provisions where the service will look.
func cmdEvidenceKey(cfg *config.Config, args []string, stdout, stderr *os.File) int {
	if len(args) != 1 || (args[0] != "paths" && args[0] != "check") {
		fmt.Fprintln(stderr, "usage: openwatch evidence-key paths|check")
		return 2
	}
	var key kensa.EvidenceKey
	var err error
	if args[0] == "paths" {
		// The paths are printed as serve and the worker open them: a
		// relative one with this process's working directory in front,
		// uncleaned (provisioning runs this in the service's working
		// directory). The package scripts read these lines, so an effective
		// path that cannot pass through them losslessly is refused here,
		// before they change anything, exactly as serve and the worker
		// refuse it.
		var path, source, dir string
		path, source, dir, err = kensa.SelectEvidenceKeyFile(os.Getenv, cfg.Kensa.EvidenceSigningKeyFile, cfg.Kensa.EvidencePublicKeyDir)
		if err == nil {
			fmt.Fprintf(stdout, "key_file=%s\nkey_source=%s\npublic_key_dir=%s\n", path, source, dir)
			return 0
		}
	} else {
		key, err = kensa.ResolveEvidenceKey(os.Getenv, cfg.Kensa.EvidenceSigningKeyFile, cfg.Kensa.EvidencePublicKeyDir)
	}
	if err != nil {
		var kerr *kensa.EvidenceKeyError
		if errors.As(err, &kerr) {
			fmt.Fprintf(stdout, "code=%s\nreason=%s\n", kerr.Code, kerr.Message())
			if kerr.Detail != "" {
				fmt.Fprintf(stderr, "detail: %s\n", kerr.Detail)
			}
			return 1
		}
		fmt.Fprintf(stderr, "openwatch evidence-key: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "key_id=%s\nkey_file=%s\nkey_source=%s\npublic_key=%s\n", key.KeyID, key.Path, key.Source, key.RetainedPublicKey)
	return 0
}
