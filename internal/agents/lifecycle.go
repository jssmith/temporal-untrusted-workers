package agents

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"go.temporal.io/api/serviceerror"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/temporal"
)

// The lifecycle contract.
//
// The proxy suspends and resumes an agent's sandbox by calling a workflow that
// the agent host runs (one per agent; its ID is in the registration). The
// proxy defines what that workflow must offer; the names are per
// registration, so any host can implement it:
//
//   - a suspend update and a resume update. Both take one argument, a
//     LifecycleRequest (JSON object), return nothing, and are idempotent:
//     suspending a suspended sandbox, or resuming a running one, succeeds. They
//     return once the sandbox is in the requested state. A permanent refusal
//     is a non-retryable application error; anything else is retried.
//   - a state query returning the sandbox's State: the JSON string "running",
//     "suspended" or "gone", or an object {"state": "<one of those>"}. The
//     proxy reads it when it restores agents after a restart.
//
// Each attempt gets a new update ID, because Temporal answers a reused update
// ID with the completed update's cached outcome.

// Default names, used when a registration gives none.
const (
	DefaultSuspendUpdate = "sandbox-suspend"
	DefaultResumeUpdate  = "sandbox-resume"
	DefaultStateQuery    = "sandbox-state"
)

// LifecycleTarget names the workflow and the handlers the proxy calls.
type LifecycleTarget struct {
	WorkflowID    string `json:"workflow_id"`
	SuspendUpdate string `json:"suspend_update,omitempty"`
	ResumeUpdate  string `json:"resume_update,omitempty"`
	StateQuery    string `json:"state_query,omitempty"`
}

// withDefaults fills in the default handler names.
func (t LifecycleTarget) withDefaults() LifecycleTarget {
	if t.SuspendUpdate == "" {
		t.SuspendUpdate = DefaultSuspendUpdate
	}
	if t.ResumeUpdate == "" {
		t.ResumeUpdate = DefaultResumeUpdate
	}
	if t.StateQuery == "" {
		t.StateQuery = DefaultStateQuery
	}
	return t
}

// LifecycleRequest is the argument of the suspend and resume updates.
type LifecycleRequest struct {
	AgentID string `json:"agent_id"`
	// Reason is "idle" (suspend), "work" (resume for a task), or
	// "silent-worker" (a suspend forced because the worker stopped polling
	// while work waited; the host should replace a dead sandbox).
	Reason string `json:"reason"`
}

// Lifecycle reasons.
const (
	ReasonIdle         = "idle"
	ReasonWork         = "work"
	ReasonSilentWorker = "silent-worker"
)

// SandboxState is the state query's answer.
type SandboxState string

const (
	SandboxRunning   SandboxState = "running"
	SandboxSuspended SandboxState = "suspended"
	SandboxGone      SandboxState = "gone"
)

// ErrNonRetryable marks a lifecycle error that retrying will not fix.
var ErrNonRetryable = errors.New("non-retryable")

// Lifecycle suspends and resumes sandboxes through the contract above.
type Lifecycle interface {
	Suspend(ctx context.Context, t LifecycleTarget, updateID string, req LifecycleRequest) error
	Resume(ctx context.Context, t LifecycleTarget, updateID string, req LifecycleRequest) error
	State(ctx context.Context, t LifecycleTarget) (SandboxState, error)
}

// TemporalLifecycle implements Lifecycle with the proxy's trusted SDK client.
type TemporalLifecycle struct{ Client client.Client }

func (l *TemporalLifecycle) Suspend(ctx context.Context, t LifecycleTarget, updateID string, req LifecycleRequest) error {
	t = t.withDefaults()
	return l.update(ctx, t.WorkflowID, updateID, t.SuspendUpdate, req)
}

func (l *TemporalLifecycle) Resume(ctx context.Context, t LifecycleTarget, updateID string, req LifecycleRequest) error {
	t = t.withDefaults()
	return l.update(ctx, t.WorkflowID, updateID, t.ResumeUpdate, req)
}

func (l *TemporalLifecycle) update(ctx context.Context, id, updateID, name string, req LifecycleRequest) error {
	h, err := l.Client.UpdateWorkflow(ctx, client.UpdateWorkflowOptions{
		WorkflowID:   id,
		UpdateID:     updateID,
		UpdateName:   name,
		Args:         []any{req},
		WaitForStage: client.WorkflowUpdateStageCompleted,
	})
	if err == nil {
		err = h.Get(ctx, nil)
	}
	return classify(err)
}

// classify maps an update error to nil, retryable, or ErrNonRetryable.
func classify(err error) error {
	if err == nil {
		return nil
	}
	var appErr *temporal.ApplicationError
	if errors.As(err, &appErr) {
		if appErr.NonRetryable() {
			return fmt.Errorf("%w: %v", ErrNonRetryable, err)
		}
		return err
	}
	var nf *serviceerror.NotFound
	if errors.As(err, &nf) {
		return fmt.Errorf("%w: %v", ErrNonRetryable, err)
	}
	var invalid *serviceerror.InvalidArgument
	if errors.As(err, &invalid) {
		return fmt.Errorf("%w: %v", ErrNonRetryable, err)
	}
	return err
}

func (l *TemporalLifecycle) State(ctx context.Context, t LifecycleTarget) (SandboxState, error) {
	t = t.withDefaults()
	v, err := l.Client.QueryWorkflow(ctx, t.WorkflowID, "", t.StateQuery)
	if err != nil {
		return "", err
	}
	var raw json.RawMessage
	if err := v.Get(&raw); err != nil {
		return "", err
	}
	return ParseSandboxState(raw)
}

// ParseSandboxState decodes the state query's answer: "running" or
// {"state": "running"} (likewise suspended, gone).
func ParseSandboxState(raw []byte) (SandboxState, error) {
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		var obj struct {
			State string `json:"state"`
		}
		if err := json.Unmarshal(raw, &obj); err != nil || obj.State == "" {
			return "", fmt.Errorf("state query: want \"running\", \"suspended\" or \"gone\" (or {\"state\": ...}), got %s", raw)
		}
		s = obj.State
	}
	switch st := SandboxState(s); st {
	case SandboxRunning, SandboxSuspended, SandboxGone:
		return st, nil
	}
	return "", fmt.Errorf("state query: unknown state %q", s)
}

// NoopLifecycle succeeds without doing anything (proxy soak tests only).
type NoopLifecycle struct{}

func (NoopLifecycle) Suspend(context.Context, LifecycleTarget, string, LifecycleRequest) error {
	return nil
}
func (NoopLifecycle) Resume(context.Context, LifecycleTarget, string, LifecycleRequest) error {
	return nil
}
func (NoopLifecycle) State(context.Context, LifecycleTarget) (SandboxState, error) {
	return SandboxSuspended, nil
}
