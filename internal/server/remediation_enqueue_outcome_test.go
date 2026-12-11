package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Hanalyx/openwatch/internal/mutationjob"
	"github.com/Hanalyx/openwatch/internal/protectedmutation"
	"github.com/Hanalyx/openwatch/internal/remediation"
	"github.com/google/uuid"
)

// @spec api-remediation
// @ac AC-06
// A repeated execute or rollback answers honestly. While the existing action
// is queued or running, the replay is the same acceptance: 202 with the same
// job. Once that action has finished and may not be attempted again, the
// replay is 409 remediation.already_finished with the action's outcome, not
// a 202 for a job that has already ended. (Store.Enqueue sets Finished only
// for such an action; protectedmutation.TestRollbackAttemptAfterRefusal.)
func TestEnqueueOutcomeReplay(t *testing.T) {
	t.Run("api-remediation/AC-06", func(t *testing.T) {
		rq := remediation.Request{ID: uuid.New()}
		action, job := uuid.New(), uuid.New()
		cases := []struct {
			name    string
			kind    mutationjob.Kind
			result  protectedmutation.EnqueueResult
			status  int
			outcome string
		}{
			{"queued replay", mutationjob.Rollback, protectedmutation.EnqueueResult{ActionID: action, JobID: job, Existing: true, Attempt: 1}, http.StatusAccepted, ""},
			{"new attempt", mutationjob.Rollback, protectedmutation.EnqueueResult{ActionID: action, JobID: job, Attempt: 2}, http.StatusAccepted, ""},
			{"finished rollback", mutationjob.Rollback, protectedmutation.EnqueueResult{ActionID: action, JobID: job, Existing: true, Finished: "rollback_failed", Attempt: 1}, http.StatusConflict, "rollback_failed"},
			{"finished apply", mutationjob.Apply, protectedmutation.EnqueueResult{ActionID: action, JobID: job, Existing: true, Finished: "completed", Attempt: 1}, http.StatusConflict, "completed"},
		}
		for _, c := range cases {
			w := httptest.NewRecorder()
			(&handlers{}).writeEnqueueOutcome(w, rq, c.kind, c.result, nil)
			if w.Code != c.status {
				t.Fatalf("%s: status %d, want %d", c.name, w.Code, c.status)
			}
			if c.status == http.StatusAccepted {
				var body struct {
					JobID  string `json:"job_id"`
					Status string `json:"status"`
				}
				if e := json.Unmarshal(w.Body.Bytes(), &body); e != nil || body.JobID != job.String() || body.Status != "queued" {
					t.Fatalf("%s: body %s", c.name, w.Body.String())
				}
				continue
			}
			var body struct {
				Error struct {
					Code      string         `json:"code"`
					Retryable bool           `json:"retryable"`
					Message   string         `json:"human_message"`
					Detail    map[string]any `json:"detail"`
				} `json:"error"`
			}
			if e := json.Unmarshal(w.Body.Bytes(), &body); e != nil {
				t.Fatal(e)
			}
			if body.Error.Code != "remediation.already_finished" || body.Error.Retryable || body.Error.Detail["outcome"] != c.outcome ||
				body.Error.Detail["job_id"] != job.String() || body.Error.Detail["action_id"] != action.String() {
				t.Fatalf("%s: body %s", c.name, w.Body.String())
			}
			want := "this " + c.kind.String() + " already finished with outcome " + c.outcome + " and cannot be repeated"
			if body.Error.Message != want {
				t.Fatalf("%s: message %q, want %q", c.name, body.Error.Message, want)
			}
		}
	})
}
