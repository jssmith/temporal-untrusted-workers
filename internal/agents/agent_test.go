package agents

import (
	"context"
	"errors"
	"testing"
	"time"

	commandpb "go.temporal.io/api/command/v1"
	commonpb "go.temporal.io/api/common/v1"
	querypb "go.temporal.io/api/query/v1"
	"go.temporal.io/api/workflowservice/v1"
)

const q = "sandbox-q1"

func testReg() *Registration {
	return &Registration{
		AgentID: "a1", StaticKeyHash: HashKey("k1"), Namespace: "default", TaskQueue: q,
		AgentWorkflowID: "agent-a1", AllowedNexusEndpoints: []string{"human"},
	}
}

func setup(t *testing.T) (*Registry, *Agent) {
	t.Helper()
	r := NewRegistry(NewMemStore(), Options{})
	if _, err := r.Register(testReg()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	return r, r.Get("a1")
}

func task(tok, wf string) *workflowservice.PollWorkflowTaskQueueResponse {
	return &workflowservice.PollWorkflowTaskQueueResponse{
		TaskToken:         []byte(tok),
		WorkflowType:      &commonpb.WorkflowType{Name: "AgentWorkflow"},
		WorkflowExecution: &commonpb.WorkflowExecution{WorkflowId: wf, RunId: "run-" + wf},
	}
}

func TestRegisterIdempotentAndConflict(t *testing.T) {
	r, _ := setup(t)
	reg := testReg()
	reg.AllowedNexusEndpoints = []string{"human", "echo"}
	created, err := r.Register(reg)
	if err != nil || created {
		t.Fatalf("re-register: created=%v err=%v", created, err)
	}
	if !r.Get("a1").Registration().AllowsEndpoint("echo") {
		t.Fatal("update not applied")
	}
	bad := testReg()
	bad.TaskQueue = "other"
	if _, err := r.Register(bad); !errors.Is(err, ErrConflict) {
		t.Fatalf("want conflict, got %v", err)
	}
	other := testReg()
	other.AgentID = "a2"
	if _, err := r.Register(other); !errors.Is(err, ErrConflict) {
		t.Fatalf("want queue conflict, got %v", err)
	}
	id, _ := r.Authenticate(context.Background(), "k1")
	if !id.Valid || id.AgentID != "a1" || id.TaskQueues[0] != q {
		t.Fatalf("identity %+v", id)
	}
	if id, _ := r.Authenticate(context.Background(), "nope"); id.Valid {
		t.Fatal("unknown key accepted")
	}
	if err := r.Deregister("a1"); err != nil {
		t.Fatal(err)
	}
	if id, _ := r.Authenticate(context.Background(), "k1"); id.Valid {
		t.Fatal("deregistered key accepted")
	}
}

func TestSubjectIdentity(t *testing.T) {
	r := NewRegistry(NewMemStore(), Options{})
	reg := testReg()
	reg.StaticKeyHash, reg.Subject = "", "actor/ns/sandbox-1"
	if _, err := r.Register(reg); err != nil {
		t.Fatal(err)
	}
	if id, ok := r.AuthenticateSubject("actor/ns/sandbox-1"); !ok || id.AgentID != "a1" {
		t.Fatalf("subject identity %+v %v", id, ok)
	}
	if _, ok := r.AuthenticateSubject("actor/ns/other"); ok {
		t.Fatal("unknown subject accepted")
	}
}

func TestRestoreFromStore(t *testing.T) {
	store := NewMemStore()
	store.Put(testReg())
	r := NewRegistry(store, Options{})
	if err := r.Restore(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if a := r.Get("a1"); a == nil {
		t.Fatal("agent not restored")
	}
	if id, _ := r.Authenticate(context.Background(), "k1"); !id.Valid {
		t.Fatal("restored key not indexed")
	}
}

func TestBoltStoreRoundTrip(t *testing.T) {
	s, err := OpenBoltStore(t.TempDir() + "/p.db")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	reg := testReg()
	reg.AllowedActivityTaskQueues = []string{"tools"}
	s.Put(reg)
	l, _ := s.List()
	if len(l) != 1 || l[0].AgentID != "a1" || l[0].AllowedActivityTaskQueues[0] != "tools" {
		t.Fatalf("list %+v", l)
	}
	s.Delete("a1")
	if l, _ := s.List(); len(l) != 0 {
		t.Fatal("not deleted")
	}
}

// The agent remembers the run behind each task it was handed until the task
// is answered, and the workflows it runs (for history reads).
func TestTaskTracking(t *testing.T) {
	_, a := setup(t)
	a.OnWorkflowTask(task("t1", "wf-1"))
	if got := a.WorkflowForToken([]byte("t1")); got != (TaskWorkflow{Type: "AgentWorkflow", WorkflowID: "wf-1", RunID: "run-wf-1"}) {
		t.Fatalf("WorkflowForToken = %+v", got)
	}
	if !a.OwnsWorkflow("wf-1") || !a.OwnsWorkflow("agent-a1") || a.OwnsWorkflow("wf-2") {
		t.Fatal("OwnsWorkflow")
	}
	// Completion hands back a new task inline.
	a.OnRespondCompleted(&workflowservice.RespondWorkflowTaskCompletedRequest{TaskToken: []byte("t1")},
		&workflowservice.RespondWorkflowTaskCompletedResponse{WorkflowTask: task("t2", "wf-1")})
	if a.WorkflowForToken([]byte("t1")) != (TaskWorkflow{}) || a.WorkflowForToken([]byte("t2")).WorkflowID != "wf-1" {
		t.Fatal("completion bookkeeping")
	}
	a.OnRespondFailed([]byte("t2"))
	if a.Info().Outstanding != 0 {
		t.Fatalf("outstanding %d", a.Info().Outstanding)
	}
	// A legacy query task ends on its query response; a workflow task does not.
	qt := task("q1", "wf-1")
	qt.Query = &querypb.WorkflowQuery{QueryType: "state"}
	a.OnWorkflowTask(qt)
	a.OnWorkflowTask(task("t3", "wf-1"))
	a.OnQueryCompleted([]byte("q1"))
	a.OnQueryCompleted([]byte("t3"))
	if a.Info().Outstanding != 1 || a.WorkflowForToken([]byte("t3")).WorkflowID != "wf-1" {
		t.Fatalf("query bookkeeping: %+v", a.Info())
	}
}

func TestUnansweredTasksExpire(t *testing.T) {
	now := time.Unix(1000, 0)
	r := NewRegistry(NewMemStore(), Options{Now: func() time.Time { return now }, TokenTTL: time.Minute})
	r.Register(testReg())
	a := r.Get("a1")
	a.OnWorkflowTask(task("t1", "wf-1"))
	now = now.Add(2 * time.Minute)
	a.OnWorkflowTask(task("t2", "wf-1"))
	if a.Info().Outstanding != 1 || a.WorkflowForToken([]byte("t1")) != (TaskWorkflow{}) {
		t.Fatalf("expired token kept: %+v", a.Info())
	}
}

func TestChildrenTrackedFromAcceptedCommands(t *testing.T) {
	_, a := setup(t)
	a.OnRespondCompleted(&workflowservice.RespondWorkflowTaskCompletedRequest{Commands: []*commandpb.Command{{
		Attributes: &commandpb.Command_StartChildWorkflowExecutionCommandAttributes{
			StartChildWorkflowExecutionCommandAttributes: &commandpb.StartChildWorkflowExecutionCommandAttributes{WorkflowId: "c1"}}}}}, nil)
	if !a.IsChild("c1") || a.IsChild("c2") {
		t.Fatal("children")
	}
}
