package toolpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.temporal.io/api/workflowservice/v1"

	"github.com/02strich/temporal-untrusted-workers/internal/audit"
)

// scriptedVerifier answers every call with err and counts the calls.
type scriptedVerifier struct {
	err   error
	calls int
}

func (s *scriptedVerifier) Verify(context.Context, Request) error {
	s.calls++
	return s.err
}

func escalate(reason string) error {
	return DeniedError{Reason: "pending human review: " + reason, Escalated: true}
}

func requestForRun(runID string, calls ...Call) Request {
	req := testRequest()
	req.RunID = runID
	req.Calls = calls
	return req
}

func readCall(table string) Call {
	return Call{Kind: KindActivity, Name: "trusted/RunQuery", Parameters: []json.RawMessage{json.RawMessage(`{"sql":"select * from ` + table + `"}`)}}
}

func assertPending(t *testing.T, err error) PendingError {
	t.Helper()
	var pending PendingError
	if !errors.As(err, &pending) {
		t.Fatalf("expected PendingError, got %T: %v", err, err)
	}
	// The proxy treats pending like any verifier outage: Unavailable.
	var unavailable UnavailableError
	if !errors.As(err, &unavailable) {
		t.Fatalf("PendingError must unwrap to UnavailableError, got %T: %v", err, err)
	}
	return pending
}

func TestEscalations_EscalateWaitsThenApproveLetsRetryPass(t *testing.T) {
	inner := &scriptedVerifier{err: escalate("table is sensitive")}
	e := &Escalations{Inner: inner}
	req := requestForRun("run-1", readCall("customers"))

	pending := assertPending(t, e.Verify(context.Background(), req))
	if pending.Reason != "pending human review: table is sensitive" {
		t.Fatalf("unexpected reason %q", pending.Reason)
	}
	// Retries while pending stay open and don't ask the verifier again.
	assertPending(t, e.Verify(context.Background(), req))
	if inner.calls != 1 {
		t.Fatalf("verifier asked %d times while pending, want 1", inner.calls)
	}

	listed := e.Decisions(true)
	if len(listed) != 1 || listed[0].ID != pending.ID || listed[0].State != DecisionPending || listed[0].RunID != "run-1" || listed[0].Calls[0] != "trusted/RunQuery" {
		t.Fatalf("unexpected pending list: %+v", listed)
	}

	if err := e.Resolve(pending.ID, true, ""); err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	// The verifier would escalate again; the stored approval answers instead.
	for range 2 {
		if err := e.Verify(context.Background(), req); err != nil {
			t.Fatalf("approved call must pass on retry, got %v", err)
		}
	}
	if inner.calls != 1 {
		t.Fatalf("an approved call must not be asked again; verifier asked %d times", inner.calls)
	}
	if len(e.Decisions(true)) != 0 || e.Decisions(false)[0].State != DecisionApproved {
		t.Fatalf("approved decision should no longer be pending: %+v", e.Decisions(false))
	}
}

func TestEscalations_DenyCompletesAsDenied(t *testing.T) {
	inner := &scriptedVerifier{err: escalate("table is sensitive")}
	e := &Escalations{Inner: inner}
	req := requestForRun("run-1", readCall("customers"))

	pending := assertPending(t, e.Verify(context.Background(), req))
	if err := e.Resolve(pending.ID, false, "not for this agent"); err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	for range 2 {
		err := e.Verify(context.Background(), req)
		var denied DeniedError
		if !errors.As(err, &denied) || denied.Escalated {
			t.Fatalf("expected a final DeniedError, got %T: %v", err, err)
		}
		if denied.Reason != "denied by human reviewer: not for this agent" {
			t.Fatalf("unexpected reason %q", denied.Reason)
		}
	}
	if inner.calls != 1 {
		t.Fatalf("a denied call must not be asked again; verifier asked %d times", inner.calls)
	}
}

func TestEscalations_KeyIsRunAndCall(t *testing.T) {
	inner := &scriptedVerifier{err: escalate("sensitive")}
	e := &Escalations{Inner: inner}

	first := assertPending(t, e.Verify(context.Background(), requestForRun("run-1", readCall("customers"))))
	if err := e.Resolve(first.ID, true, ""); err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	// Another run, or another call in the same run, escalates afresh.
	other := assertPending(t, e.Verify(context.Background(), requestForRun("run-2", readCall("customers"))))
	if other.ID == first.ID {
		t.Fatalf("different runs must have different decisions")
	}
	another := assertPending(t, e.Verify(context.Background(), requestForRun("run-1", readCall("accounts"))))
	if another.ID == first.ID {
		t.Fatalf("different calls must have different decisions")
	}
	if inner.calls != 3 {
		t.Fatalf("expected the verifier to be asked once per distinct call, got %d", inner.calls)
	}
}

func TestEscalations_PassesOtherAnswersThrough(t *testing.T) {
	for name, err := range map[string]error{
		"approved":    nil,
		"denied":      DeniedError{Reason: "no"},
		"unavailable": UnavailableError{Err: errors.New("down")},
	} {
		t.Run(name, func(t *testing.T) {
			inner := &scriptedVerifier{err: err}
			e := &Escalations{Inner: inner}
			req := requestForRun("run-1", readCall("orders"))
			for range 2 {
				got := e.Verify(context.Background(), req)
				if (got == nil) != (err == nil) || (err != nil && got.Error() != err.Error()) {
					t.Fatalf("got %v, want %v", got, err)
				}
			}
			// Not escalations, so nothing is stored and every call is judged.
			if inner.calls != 2 || len(e.Decisions(false)) != 0 {
				t.Fatalf("verifier asked %d times, %d decisions stored", inner.calls, len(e.Decisions(false)))
			}
		})
	}
}

func TestEscalations_ResolveErrors(t *testing.T) {
	e := &Escalations{Inner: &scriptedVerifier{err: escalate("x")}}
	if err := e.Resolve("nope", true, ""); !errors.Is(err, ErrUnknownDecision) {
		t.Fatalf("expected ErrUnknownDecision, got %v", err)
	}
	pending := assertPending(t, e.Verify(context.Background(), requestForRun("run-1", readCall("customers"))))
	if err := e.Resolve(pending.ID, true, ""); err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if err := e.Resolve(pending.ID, false, ""); !errors.Is(err, ErrAlreadyResolved) {
		t.Fatalf("expected ErrAlreadyResolved, got %v", err)
	}
}

func TestEscalations_WithNexusVerifier(t *testing.T) {
	// End to end through the Nexus decoding: the verifier's DECISION_ESCALATE
	// reaches Escalations as an escalation, and on approval the next attempt
	// never reaches the Nexus operation.
	client := &fakeNexusClient{responses: []*workflowservice.PollNexusOperationExecutionResponse{
		closedWithResult(`{"decision":"DECISION_ESCALATE","reason":"charge over 1000"}`),
	}}
	e := &Escalations{Inner: newTestVerifier(client)}
	req := testRequest()

	pending := assertPending(t, e.Verify(context.Background(), req))
	if !strings.Contains(pending.Reason, "charge over 1000") {
		t.Fatalf("unexpected reason %q", pending.Reason)
	}
	if err := e.Resolve(pending.ID, true, ""); err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if err := e.Verify(context.Background(), req); err != nil {
		t.Fatalf("expected approval, got %v", err)
	}
	if len(client.starts) != 1 {
		t.Fatalf("expected one Nexus operation, got %d", len(client.starts))
	}
}

func TestEscalations_Handler(t *testing.T) {
	e := &Escalations{Inner: &scriptedVerifier{err: escalate("sensitive")}}
	srv := httptest.NewServer(e.Handler())
	defer srv.Close()

	req := requestForRun("run-1", readCall("customers"))
	pending := assertPending(t, e.Verify(context.Background(), req))

	resp, err := http.Get(srv.URL + "/decisions?state=pending")
	if err != nil {
		t.Fatal(err)
	}
	var listed []PendingDecision
	if err := json.NewDecoder(resp.Body).Decode(&listed); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(listed) != 1 || listed[0].ID != pending.ID || listed[0].State != DecisionPending {
		t.Fatalf("unexpected list: %+v", listed)
	}

	post := func(id, body string) int {
		t.Helper()
		resp, err := http.Post(srv.URL+"/decisions/"+id, "application/json", bytes.NewBufferString(body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if got := post(pending.ID, `{"decision":"maybe"}`); got != http.StatusBadRequest {
		t.Fatalf("bad decision: got %d", got)
	}
	if got := post("missing", `{"decision":"approve"}`); got != http.StatusNotFound {
		t.Fatalf("unknown id: got %d", got)
	}
	if got := post(pending.ID, `{"decision":"approve"}`); got != http.StatusNoContent {
		t.Fatalf("approve: got %d", got)
	}
	if got := post(pending.ID, `{"decision":"deny"}`); got != http.StatusConflict {
		t.Fatalf("second resolve: got %d", got)
	}
	if err := e.Verify(context.Background(), req); err != nil {
		t.Fatalf("approved over HTTP, retry must pass: %v", err)
	}
}

// A reviewer named over HTTP is kept on the decision and in the audit log, and
// a denial carries the name to the workflow.
func TestEscalations_HandlerRecordsTheReviewer(t *testing.T) {
	log := audit.New(0)
	e := &Escalations{Inner: &scriptedVerifier{err: escalate("sensitive")}, Audit: log}
	srv := httptest.NewServer(e.Handler())
	defer srv.Close()

	req := requestForRun("run-1", readCall("risk.loans"))
	pending := assertPending(t, e.Verify(context.Background(), req))
	resp, err := http.Post(srv.URL+"/decisions/"+pending.ID, "application/json",
		bytes.NewBufferString(`{"decision":"deny","reason":"not for this report","reviewer":"Risk reviewer"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("deny: got %d", resp.StatusCode)
	}

	if d := e.Decisions(false)[0]; d.ResolvedBy != "Risk reviewer" || d.State != DecisionDenied {
		t.Fatalf("unexpected decision %+v", d)
	}
	records, _ := log.Since(0, 10)
	if len(records) != 1 || records[0].Verdict != audit.VerdictRejected || records[0].DecidedBy != audit.DecidedByReviewer ||
		records[0].DecisionID != pending.ID || records[0].Message != "rejected by Risk reviewer: not for this report" ||
		records[0].WorkflowID != req.WorkflowID {
		t.Fatalf("unexpected audit %+v", records)
	}

	o := e.VerifyOutcome(context.Background(), req)
	var denied DeniedError
	if !errors.As(o.Err, &denied) || denied.Reason != "denied by Risk reviewer: not for this report" || o.DecidedBy != audit.DecidedByStoredDecision {
		t.Fatalf("unexpected outcome %+v", o)
	}
}
