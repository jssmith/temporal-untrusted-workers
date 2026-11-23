package proxy

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	commandpb "go.temporal.io/api/command/v1"
	commonpb "go.temporal.io/api/common/v1"
	taskqueuepb "go.temporal.io/api/taskqueue/v1"
	"go.temporal.io/api/workflowservice/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/02strich/temporal-untrusted-workers/internal/audit"
	"github.com/02strich/temporal-untrusted-workers/internal/auth"
	"github.com/02strich/temporal-untrusted-workers/internal/tokencache"
	"github.com/02strich/temporal-untrusted-workers/internal/toolpolicy"
)

const deniedQueue = "proxy-policy-denied"

// perCallVerifier denies the calls named in deny and allows the rest; a
// request is denied when any of its calls is.
type perCallVerifier struct {
	deny map[string]string
	reqs []toolpolicy.Request
}

func (v *perCallVerifier) VerifyOutcome(_ context.Context, req toolpolicy.Request) toolpolicy.Outcome {
	v.reqs = append(v.reqs, req)
	for _, c := range req.Calls {
		if rule, ok := v.deny[c.Name]; ok {
			return toolpolicy.Outcome{
				Err:       toolpolicy.DeniedError{Reason: "not allowed", Rule: rule, PolicyHash: "sha256:abc"},
				DecidedBy: audit.DecidedByVerifier, Rule: rule, PolicyHash: "sha256:abc", Reason: "not allowed",
			}
		}
	}
	return toolpolicy.Outcome{DecidedBy: audit.DecidedByVerifier, Rule: "ok-rule", PolicyHash: "sha256:abc", Reason: "fine"}
}

func (v *perCallVerifier) Verify(ctx context.Context, req toolpolicy.Request) error {
	return v.VerifyOutcome(ctx, req).Err
}

func activityCommand(taskQueue, activityType string) *commandpb.Command {
	return &commandpb.Command{
		Attributes: &commandpb.Command_ScheduleActivityTaskCommandAttributes{
			ScheduleActivityTaskCommandAttributes: &commandpb.ScheduleActivityTaskCommandAttributes{
				ActivityId:   "1",
				ActivityType: &commonpb.ActivityType{Name: activityType},
				TaskQueue:    &taskqueuepb.TaskQueue{Name: taskQueue},
				Input: &commonpb.Payloads{Payloads: []*commonpb.Payload{{
					Metadata: map[string][]byte{"encoding": []byte("json/plain")},
					Data:     []byte(`{"to":"x@elsewhere.example"}`),
				}}},
			},
		},
	}
}

type harness struct {
	interceptor grpc.UnaryServerInterceptor
	audit       *audit.Log
}

func newHarness(t *testing.T, verifier toolpolicy.Verifier, withDenials bool) *harness {
	t.Helper()
	authr := &fakeAuthenticator{identities: map[string]auth.Identity{
		"key-a": {Valid: true, Namespace: "ns", TaskQueues: []string{"queue-a"}, Subject: "guest"},
	}}
	cache := tokencache.New(time.Hour, 1000)
	t.Cleanup(func() { cache.Close() })
	h := &harness{audit: audit.New(0)}
	opts := []Option{WithAudit(h.audit)}
	if withDenials {
		// Not started: the test only checks the rewrite.
		opts = append(opts, WithDenials(&Denials{TaskQueue: deniedQueue}))
	}
	h.interceptor = NewInterceptor(authr, cache, verifier, nil, opts...)
	return h
}

// complete polls a workflow task for wf-1/run-1 and completes it with commands.
func (h *harness) complete(t *testing.T, commands ...*commandpb.Command) (error, bool) {
	t.Helper()
	_, err, _ := callInterceptor(t, h.interceptor, ctxWithBearer("key-a"),
		"/temporal.api.workflowservice.v1.WorkflowService/PollWorkflowTaskQueue",
		&workflowservice.PollWorkflowTaskQueueRequest{Namespace: "ns", TaskQueue: &taskqueuepb.TaskQueue{Name: "queue-a"}},
		&workflowservice.PollWorkflowTaskQueueResponse{TaskToken: []byte("wt-tok"), WorkflowExecution: &commonpb.WorkflowExecution{WorkflowId: "wf-1", RunId: "run-1"}}, nil)
	if err != nil {
		t.Fatalf("poll: %v", err)
	}
	_, err, called := callInterceptor(t, h.interceptor, ctxWithBearer("key-a"),
		"/temporal.api.workflowservice.v1.WorkflowService/RespondWorkflowTaskCompleted",
		&workflowservice.RespondWorkflowTaskCompletedRequest{Namespace: "ns", TaskToken: []byte("wt-tok"), Commands: commands},
		&workflowservice.RespondWorkflowTaskCompletedResponse{}, nil)
	return err, called
}

func (h *harness) records() []audit.Record {
	records, _ := h.audit.Since(0, 1000)
	return records
}

func denialOf(t *testing.T, cmd *commandpb.Command) Denial {
	t.Helper()
	a := cmd.GetScheduleActivityTaskCommandAttributes()
	p := a.GetHeader().GetFields()[DenialHeader]
	if p == nil {
		t.Fatalf("command has no denial header: %v", a)
	}
	var d Denial
	if err := json.Unmarshal(p.GetData(), &d); err != nil {
		t.Fatalf("denial header: %v", err)
	}
	return d
}

func TestDenials_DeniedActivityIsDivertedNotRejected(t *testing.T) {
	h := newHarness(t, &perCallVerifier{deny: map[string]string{"trusted-tools/send_email": "no-email-outside"}}, true)
	cmd := activityCommand("trusted-tools", "send_email")
	err, called := h.complete(t, cmd)
	if !called || err != nil {
		t.Fatalf("a denied activity must be forwarded diverted, called=%v err=%v", called, err)
	}
	a := cmd.GetScheduleActivityTaskCommandAttributes()
	if got := a.GetTaskQueue().GetName(); got != deniedQueue {
		t.Fatalf("task queue %q, want %q", got, deniedQueue)
	}
	if a.GetRetryPolicy().GetMaximumAttempts() != 1 {
		t.Fatalf("diverted activity must have a single attempt: %v", a.GetRetryPolicy())
	}
	if a.GetActivityType().GetName() != "send_email" || a.GetActivityId() != "1" || len(a.GetInput().GetPayloads()) != 1 {
		t.Fatalf("type, id and input must be unchanged for replay: %v", a)
	}
	d := denialOf(t, cmd)
	want := Denial{Tool: "send_email", Target: "trusted-tools", Verdict: "denied", DecidedBy: "verifier", Rule: "no-email-outside", Message: "not allowed", PolicyHash: "sha256:abc"}
	if d != want {
		t.Fatalf("denial %+v, want %+v", d, want)
	}

	records := h.records()
	if len(records) != 1 {
		t.Fatalf("want one audit record, got %+v", records)
	}
	r := records[0]
	if r.Kind != "activity" || r.Name != "send_email" || r.Target != "trusted-tools" || r.Verdict != "denied" ||
		r.DecidedBy != "verifier" || r.Rule != "no-email-outside" || r.PolicyHash != "sha256:abc" ||
		r.WorkflowID != "wf-1" || r.RunID != "run-1" || r.Namespace != "ns" || r.ArgsSummary != "to=x@elsewhere.example" || r.Subject != "x@elsewhere.example" {
		t.Fatalf("unexpected audit record %+v", r)
	}
}

func TestDenials_OnlyTheDeniedCallOfABatchIsDiverted(t *testing.T) {
	v := &perCallVerifier{deny: map[string]string{"trusted-tools/send_email": "no-email-outside"}}
	h := newHarness(t, v, true)
	query, email := activityCommand("trusted-tools", "run_query"), activityCommand("trusted-tools", "send_email")
	if err, called := h.complete(t, query, email); !called || err != nil {
		t.Fatalf("called=%v err=%v", called, err)
	}
	if got := query.GetScheduleActivityTaskCommandAttributes().GetTaskQueue().GetName(); got != "trusted-tools" {
		t.Fatalf("the allowed call must keep its queue, got %q", got)
	}
	if got := email.GetScheduleActivityTaskCommandAttributes().GetTaskQueue().GetName(); got != deniedQueue {
		t.Fatalf("the denied call must be diverted, got %q", got)
	}
	// One batch request, then one per call.
	if len(v.reqs) != 3 {
		t.Fatalf("want 3 verifier requests, got %d", len(v.reqs))
	}
	var verdicts []string
	for _, r := range h.records() {
		verdicts = append(verdicts, r.Name+":"+r.Verdict)
	}
	if want := []string{"run_query:allowed", "send_email:denied"}; !slices.Equal(verdicts, want) {
		t.Fatalf("audit verdicts %v, want %v", verdicts, want)
	}
}

func TestDenials_WithoutDenialsTheTaskIsRejected(t *testing.T) {
	h := newHarness(t, &perCallVerifier{deny: map[string]string{"trusted-tools/send_email": "r"}}, false)
	err, called := h.complete(t, activityCommand("trusted-tools", "send_email"))
	if called || status.Code(err) != codes.PermissionDenied {
		t.Fatalf("want PermissionDenied, called=%v err=%v", called, err)
	}
	if records := h.records(); len(records) != 1 || records[0].Verdict != "denied" {
		t.Fatalf("the verdict is still recorded once: %+v", records)
	}
}

func TestDenials_DeniedNexusOperationStillRejectsTheTask(t *testing.T) {
	h := newHarness(t, &perCallVerifier{deny: map[string]string{"payments/billing/Charge": "r"}}, true)
	err, called := h.complete(t, scheduleNexus())
	if called || status.Code(err) != codes.PermissionDenied {
		t.Fatalf("want PermissionDenied, called=%v err=%v", called, err)
	}
	if r := h.records(); len(r) != 1 || r[0].Kind != "nexus" || r[0].Name != "billing/Charge" || r[0].Target != "payments" {
		t.Fatalf("unexpected audit %+v", r)
	}
}

func TestDenials_TheDenialQueueIsReserved(t *testing.T) {
	v := &perCallVerifier{}
	h := newHarness(t, v, true)
	err, called := h.complete(t, activityCommand(deniedQueue, "send_email"))
	if called || status.Code(err) != codes.PermissionDenied {
		t.Fatalf("want PermissionDenied, called=%v err=%v", called, err)
	}
	if len(v.reqs) != 0 {
		t.Fatalf("the verifier must not be asked")
	}
	if r := h.records(); len(r) != 1 || r[0].Kind != "rpc" || r[0].Name != "RespondWorkflowTaskCompleted" || r[0].DecidedBy != "proxy-allowlist" {
		t.Fatalf("unexpected audit %+v", r)
	}
}

// An escalation waits as before; a reviewer's rejection then becomes a
// PolicyDenied failure instead of a rejected task, and approval lets the
// retry through from the stored decision. The audit log tells the story.
func TestDenials_ReviewedEscalation(t *testing.T) {
	for _, approve := range []bool{true, false} {
		inner := &fakeVerifier{err: toolpolicy.DeniedError{Reason: "pending human review: risk", Escalated: true, Rule: "risk-tables"}}
		escalations := &toolpolicy.Escalations{Inner: inner}
		h := newHarness(t, escalations, true)
		escalations.Audit = h.audit

		for range 2 {
			if err, called := h.complete(t, activityCommand("trusted-tools", "run_query")); called || status.Code(err) != codes.Unavailable {
				t.Fatalf("pending must be Unavailable, called=%v err=%v", called, err)
			}
		}
		id := escalations.Decisions(true)[0].ID
		if err := escalations.ResolveBy(id, approve, "Risk reviewer", "ok"); err != nil {
			t.Fatal(err)
		}
		cmd := activityCommand("trusted-tools", "run_query")
		if err, called := h.complete(t, cmd); !called || err != nil {
			t.Fatalf("the reviewed retry must be forwarded, called=%v err=%v", called, err)
		}
		gotQueue := cmd.GetScheduleActivityTaskCommandAttributes().GetTaskQueue().GetName()

		var trail []string
		for _, r := range h.records() {
			trail = append(trail, r.Verdict+"/"+r.DecidedBy)
			if r.DecisionID != id || r.Rule != "risk-tables" {
				t.Fatalf("record must name the decision and rule: %+v", r)
			}
		}
		if approve {
			if gotQueue != "trusted-tools" {
				t.Fatalf("approved call must keep its queue, got %q", gotQueue)
			}
			if want := []string{"escalated/verifier", "approved/reviewer", "allowed/stored-decision"}; !slices.Equal(trail, want) {
				t.Fatalf("audit %v, want %v", trail, want)
			}
			continue
		}
		if gotQueue != deniedQueue {
			t.Fatalf("rejected call must be diverted, got %q", gotQueue)
		}
		d := denialOf(t, cmd)
		if d.Verdict != "rejected" || d.DecidedBy != "reviewer" || d.DecisionID != id || d.Message != "denied by Risk reviewer: ok" {
			t.Fatalf("unexpected denial %+v", d)
		}
		if want := []string{"escalated/verifier", "rejected/reviewer", "denied/stored-decision"}; !slices.Equal(trail, want) {
			t.Fatalf("audit %v, want %v", trail, want)
		}
	}
}

func TestDenials_RefusedRPCsAreAttributedToTheEagerActivitysRun(t *testing.T) {
	h := newHarness(t, nil, true)
	_, err, _ := callInterceptor(t, h.interceptor, ctxWithBearer("key-a"),
		"/temporal.api.workflowservice.v1.WorkflowService/PollWorkflowTaskQueue",
		&workflowservice.PollWorkflowTaskQueueRequest{Namespace: "ns", TaskQueue: &taskqueuepb.TaskQueue{Name: "queue-a"}},
		&workflowservice.PollWorkflowTaskQueueResponse{TaskToken: []byte("wt-tok"), WorkflowExecution: &commonpb.WorkflowExecution{WorkflowId: "wf-2", RunId: "run-2"}}, nil)
	if err != nil {
		t.Fatalf("poll: %v", err)
	}
	_, err, _ = callInterceptor(t, h.interceptor, ctxWithBearer("key-a"),
		"/temporal.api.workflowservice.v1.WorkflowService/RespondWorkflowTaskCompleted",
		&workflowservice.RespondWorkflowTaskCompletedRequest{Namespace: "ns", TaskToken: []byte("wt-tok"), Commands: []*commandpb.Command{activityCommand("queue-a", "run_step")}},
		&workflowservice.RespondWorkflowTaskCompletedResponse{ActivityTasks: []*workflowservice.PollActivityTaskQueueResponse{{
			TaskToken: []byte("at-eager"), WorkflowExecution: &commonpb.WorkflowExecution{WorkflowId: "wf-2", RunId: "run-2"},
		}}}, nil)
	if err != nil {
		t.Fatalf("complete: %v", err)
	}
	_, _, _ = callInterceptor(t, h.interceptor, ctxWithBearer("key-a"),
		"/temporal.api.workflowservice.v1.WorkflowService/StartWorkflowExecution",
		&workflowservice.StartWorkflowExecutionRequest{Namespace: "ns", WorkflowId: "evil"}, nil, nil)
	records := h.records()
	if len(records) != 1 || records[0].WorkflowID != "wf-2" || records[0].RunID != "run-2" {
		t.Fatalf("want the refusal attributed to wf-2/run-2, got %+v", records)
	}
}

func TestDenials_RefusedRPCsAreAuditedButPollsAreNot(t *testing.T) {
	h := newHarness(t, nil, true)
	// The caller was handed an activity task of wf-1, so the refusal is attributed to that run.
	_, err, _ := callInterceptor(t, h.interceptor, ctxWithBearer("key-a"),
		"/temporal.api.workflowservice.v1.WorkflowService/PollActivityTaskQueue",
		&workflowservice.PollActivityTaskQueueRequest{Namespace: "ns", TaskQueue: &taskqueuepb.TaskQueue{Name: "queue-a"}},
		&workflowservice.PollActivityTaskQueueResponse{TaskToken: []byte("at-tok"), WorkflowExecution: &commonpb.WorkflowExecution{WorkflowId: "wf-1", RunId: "run-1"}}, nil)
	if err != nil {
		t.Fatalf("poll: %v", err)
	}
	_, err, _ = callInterceptor(t, h.interceptor, ctxWithBearer("key-a"),
		"/temporal.api.workflowservice.v1.WorkflowService/StartWorkflowExecution",
		&workflowservice.StartWorkflowExecutionRequest{Namespace: "ns", WorkflowId: "evil", TaskQueue: &taskqueuepb.TaskQueue{Name: "queue-a"}, WorkflowType: &commonpb.WorkflowType{Name: "Wf"}},
		nil, nil)
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("want PermissionDenied, got %v", err)
	}
	_, err, _ = callInterceptor(t, h.interceptor, ctxWithBearer("key-a"),
		"/temporal.api.workflowservice.v1.WorkflowService/PollWorkflowTaskQueue",
		&workflowservice.PollWorkflowTaskQueueRequest{Namespace: "ns", TaskQueue: &taskqueuepb.TaskQueue{Name: "other"}}, nil, nil)
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("want PermissionDenied, got %v", err)
	}
	records := h.records()
	if len(records) != 1 {
		t.Fatalf("want only the StartWorkflowExecution record, got %+v", records)
	}
	r := records[0]
	if r.Kind != "rpc" || r.Name != "StartWorkflowExecution" || r.Verdict != "denied" || r.DecidedBy != "proxy-allowlist" ||
		r.Namespace != "ns" || r.WorkflowID != "wf-1" || r.RunID != "run-1" || r.Target != "queue-a" ||
		r.ArgsSummary != "workflow_id=evil, workflow_type=Wf" || r.Subject != "Wf" || r.Message != `access denied: rpc "StartWorkflowExecution" is not permitted through this proxy (caller guest)` {
		t.Fatalf("unexpected record %+v", r)
	}
}

// fakeUpstream records the activity failure the denial poller sends.
type fakeUpstream struct {
	workflowservice.WorkflowServiceClient
	failed []*workflowservice.RespondActivityTaskFailedRequest
}

func (f *fakeUpstream) RespondActivityTaskFailed(_ context.Context, req *workflowservice.RespondActivityTaskFailedRequest, _ ...grpc.CallOption) (*workflowservice.RespondActivityTaskFailedResponse, error) {
	f.failed = append(f.failed, req)
	return &workflowservice.RespondActivityTaskFailedResponse{}, nil
}

func TestDenials_PolledDenialFailsAsPolicyDenied(t *testing.T) {
	up := &fakeUpstream{}
	d := &Denials{TaskQueue: deniedQueue, Upstream: up}
	cmd := activityCommand("trusted-tools", "send_email")
	denial := Denial{Tool: "send_email", Target: "trusted-tools", Verdict: "denied", DecidedBy: "verifier", Rule: "no-email-outside", Message: "outside the bank"}
	if err := d.Rewrite(cmd, denial); err != nil {
		t.Fatal(err)
	}
	task := &workflowservice.PollActivityTaskQueueResponse{
		TaskToken:    []byte("at-tok"),
		ActivityType: &commonpb.ActivityType{Name: "send_email"},
		Header:       cmd.GetScheduleActivityTaskCommandAttributes().GetHeader(),
	}
	if err := d.fail(context.Background(), "ns", task); err != nil {
		t.Fatal(err)
	}
	if len(up.failed) != 1 {
		t.Fatalf("want one failure, got %d", len(up.failed))
	}
	f := up.failed[0].GetFailure()
	info := f.GetApplicationFailureInfo()
	if info.GetType() != PolicyDeniedType || !info.GetNonRetryable() {
		t.Fatalf("want a non-retryable PolicyDenied failure, got %v", f)
	}
	if f.GetMessage() != "policy denied send_email (no-email-outside): outside the bank" {
		t.Fatalf("unexpected message %q", f.GetMessage())
	}
	var got Denial
	if err := json.Unmarshal(info.GetDetails().GetPayloads()[0].GetData(), &got); err != nil || got != denial {
		t.Fatalf("details %+v (%v), want %+v", got, err, denial)
	}
}
