package agents

import (
	"encoding/json"
	"errors"
	"testing"

	"go.temporal.io/api/serviceerror"
	"go.temporal.io/sdk/temporal"
)

func TestParseSandboxState(t *testing.T) {
	for raw, want := range map[string]SandboxState{
		`"running"`:             SandboxRunning,
		`"suspended"`:           SandboxSuspended,
		`{"state":"gone"}`:      SandboxGone,
		`{"state":"suspended"}`: SandboxSuspended,
	} {
		got, err := ParseSandboxState([]byte(raw))
		if err != nil || got != want {
			t.Errorf("%s: got %q, %v; want %q", raw, got, err, want)
		}
	}
	// Other shapes (a numeric state, unknown names) are not the contract.
	for _, raw := range []string{`"paused"`, `{"lifecycle":2}`, `2`, `{}`} {
		if _, err := ParseSandboxState([]byte(raw)); err == nil {
			t.Errorf("%s accepted", raw)
		}
	}
}

func TestLifecycleTargetDefaults(t *testing.T) {
	got := LifecycleTarget{WorkflowID: "w", ResumeUpdate: "wake"}.withDefaults()
	want := LifecycleTarget{WorkflowID: "w", SuspendUpdate: DefaultSuspendUpdate, ResumeUpdate: "wake", StateQuery: DefaultStateQuery}
	if got != want {
		t.Fatalf("got %+v", got)
	}
}

func TestClassifyLifecycleErrors(t *testing.T) {
	if classify(nil) != nil {
		t.Fatal("nil")
	}
	for _, err := range []error{
		temporal.NewNonRetryableApplicationError("no", "Refused", nil),
		serviceerror.NewNotFound("no workflow"),
		serviceerror.NewInvalidArgument("bad"),
	} {
		if !errors.Is(classify(err), ErrNonRetryable) {
			t.Errorf("%v should be non-retryable", err)
		}
	}
	for _, err := range []error{
		temporal.NewApplicationError("busy", "AnyType"),
		serviceerror.NewUnavailable("down"),
	} {
		if errors.Is(classify(err), ErrNonRetryable) {
			t.Errorf("%v should be retryable", err)
		}
	}
}

func TestRegistrationReadsLegacySandboxWorkflowID(t *testing.T) {
	var r Registration
	if err := json.Unmarshal([]byte(`{"agent_id":"a","sandbox_workflow_id":"sbx-1"}`), &r); err != nil {
		t.Fatal(err)
	}
	if r.Lifecycle.WorkflowID != "sbx-1" || r.AgentID != "a" {
		t.Fatalf("%+v", r)
	}
	b, _ := json.Marshal(&Registration{AgentID: "a", Lifecycle: LifecycleTarget{WorkflowID: "h", SuspendUpdate: "s"}})
	var back Registration
	if err := json.Unmarshal(b, &back); err != nil || back.Lifecycle.WorkflowID != "h" || back.Lifecycle.SuspendUpdate != "s" {
		t.Fatalf("round trip %s: %+v %v", b, back, err)
	}
}

func TestRestoreUsesStateQuery(t *testing.T) {
	for st, want := range map[SandboxState]State{SandboxRunning: StateAwake, SandboxSuspended: StateSuspended, SandboxGone: StateSuspended} {
		store := NewMemStore()
		reg := testReg()
		reg.Lifecycle = LifecycleTarget{WorkflowID: "host-1", StateQuery: "agent-state"}
		store.Put(reg)
		lc := &fakeLifecycle{state: st, suspendGate: make(chan struct{})}
		r := NewRegistry(store, Options{Upstream: newFakeUpstream(), Lifecycle: lc})
		if err := r.Restore(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := r.Get("a1").State(); got != want {
			t.Errorf("%s: restored as %v, want %v", st, got, want)
		}
		r.Close()
	}
}
