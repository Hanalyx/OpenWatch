package worker

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/Hanalyx/openwatch/internal/protectedmutation"
	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/Hanalyx/openwatch/internal/remediation"
	"github.com/google/uuid"
)

// @spec system-remediation-evidence
// @ac AC-24
// The recording-unknown warning names an envelope mismatch by a fixed reason
// and never logs the error text.
func TestMutationRecordingUnknownNamesEvidenceMismatch(t *testing.T) {
	t.Run("system-remediation-evidence/AC-24", func(t *testing.T) {
		var buf bytes.Buffer
		previous := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
		defer slog.SetDefault(previous)
		w := &RemediationWorker{}
		job := &queue.Job{ID: uuid.New()}
		detail := "fixture-detail-not-for-logs"
		mismatch := errors.Join(protectedmutation.ErrRecordingUnknown, errors.New(detail), remediation.ErrEvidenceMismatch)
		w.mutationRecordingUnknown(context.Background(), job, mismatch)
		w.mutationRecordingUnknown(context.Background(), job, errors.New(detail))
		lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
		if len(lines) != 2 {
			t.Fatalf("got %d log lines, want 2: %q", len(lines), buf.String())
		}
		if !strings.Contains(lines[0], "reason=evidence_mismatch") || !strings.Contains(lines[0], job.ID.String()) {
			t.Errorf("mismatch warning does not name its reason: %s", lines[0])
		}
		if strings.Contains(lines[1], "reason=") {
			t.Errorf("other cause given a reason: %s", lines[1])
		}
		if strings.Contains(buf.String(), detail) {
			t.Error("warning logged error text")
		}
	})
}
