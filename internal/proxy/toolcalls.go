package proxy

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	commandpb "go.temporal.io/api/command/v1"
	commonpb "go.temporal.io/api/common/v1"
	taskqueuepb "go.temporal.io/api/taskqueue/v1"
	"google.golang.org/protobuf/proto"

	"github.com/02strich/temporal-untrusted-workers/internal/audit"
	"github.com/02strich/temporal-untrusted-workers/internal/auth"
	"github.com/02strich/temporal-untrusted-workers/internal/scope"
	"github.com/02strich/temporal-untrusted-workers/internal/toolpolicy"
)

// Option configures NewInterceptor.
type Option func(*options)

type options struct {
	audit   *audit.Log
	denials *Denials
	// runs attributes refused RPCs to a workflow run; set with audit.
	runs *activityRuns
}

// WithAudit records tool-call verdicts and refused RPCs in log.
func WithAudit(log *audit.Log) Option {
	return func(o *options) { o.audit, o.runs = log, &activityRuns{last: map[string]run{}} }
}

type run struct{ workflowID, runID string }

// activityRuns remembers, per worker subject, the run of the activity task it
// was last handed. An RPC such as StartWorkflowExecution names no run of its
// own; a worker that makes one is most likely running that activity, so the
// audit log attributes it there.
type activityRuns struct {
	mu   sync.Mutex
	last map[string]run
}

func (a *activityRuns) handedOut(subject string, r run) {
	if a == nil || subject == "" || r.workflowID == "" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.last[subject] = r
}

func (a *activityRuns) of(subject string) (run, bool) {
	if a == nil {
		return run{}, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	r, ok := a.last[subject]
	return r, ok
}

// WithDenials makes a denied activity call fail in the workflow as
// PolicyDenied (see Denials) instead of rejecting its workflow task. Denied
// Nexus operations still reject the task.
func WithDenials(d *Denials) Option {
	return func(o *options) { o.denials = d }
}

// verifyToolCalls judges the tool calls of one RespondWorkflowTaskCompleted
// request, whose commands they were translated from. It returns an error to
// reject the request; with denials configured, it rewrites denied activity
// commands in place instead.
//
// The calls are judged together, as one request. Only when that is a plain
// denial of several calls, and denials are configured, is each call judged on
// its own, to divert just the denied ones.
func (o options) verifyToolCalls(ctx context.Context, verifier toolpolicy.Verifier, caller toolpolicy.Caller, calls []toolpolicy.Call, commands []*commandpb.Command) error {
	if o.denials != nil {
		for _, call := range calls {
			if call.Kind == toolpolicy.KindActivity && call.TargetTaskQueue == o.denials.TaskQueue {
				return fmt.Errorf("task queue %q is reserved for the proxy", call.TargetTaskQueue)
			}
		}
	}
	out := toolpolicy.Decide(ctx, verifier, toolpolicy.Request{Caller: caller, Calls: calls})
	var denied toolpolicy.DeniedError
	if o.denials == nil || len(calls) == 1 || !errors.As(out.Err, &denied) || denied.Escalated {
		return o.apply(caller, calls, out, commands)
	}
	for _, call := range calls {
		single := []toolpolicy.Call{call}
		if err := o.apply(caller, single, toolpolicy.Decide(ctx, verifier, toolpolicy.Request{Caller: caller, Calls: single}), commands); err != nil {
			return err
		}
	}
	return nil
}

// apply acts on, and records, the outcome of judging calls.
func (o options) apply(caller toolpolicy.Caller, calls []toolpolicy.Call, out toolpolicy.Outcome, commands []*commandpb.Command) error {
	var pending toolpolicy.PendingError
	var unavailable toolpolicy.UnavailableError
	var denied toolpolicy.DeniedError
	switch {
	case out.Err == nil:
		o.record(caller, calls, out, audit.VerdictAllowed, out.Reason)
		return nil
	case errors.As(out.Err, &pending):
		if out.NewEscalation {
			o.record(caller, calls, out, audit.VerdictEscalated, out.Reason)
		}
		return out.Err
	case errors.As(out.Err, &unavailable):
		return out.Err
	case errors.As(out.Err, &denied):
	default:
		// Any other verifier error is a denial.
		denied = toolpolicy.DeniedError{Reason: out.Err.Error()}
	}

	divertable := o.denials != nil
	for _, call := range calls {
		if call.Kind != toolpolicy.KindActivity {
			divertable = false
		}
	}
	if !divertable {
		o.record(caller, calls, out, audit.VerdictDenied, denied.Reason)
		return out.Err
	}
	verdict, decidedBy := audit.VerdictDenied, out.DecidedBy
	if out.DecidedBy == audit.DecidedByStoredDecision {
		// A reviewer's rejection, answered from the stored decision.
		verdict, decidedBy = audit.VerdictRejected, audit.DecidedByReviewer
	}
	for _, call := range calls {
		denial := Denial{
			Tool:       call.Type,
			Target:     call.TargetTaskQueue,
			Verdict:    verdict,
			DecidedBy:  decidedBy,
			Rule:       out.Rule,
			Message:    denied.Reason,
			PolicyHash: out.PolicyHash,
			DecisionID: out.DecisionID,
		}
		if err := o.denials.Rewrite(commands[call.CommandIndex], denial); err != nil {
			return fmt.Errorf("diverting denied call %q: %w", call.Name, err)
		}
	}
	o.denials.EnsureServing(caller.Identity.Namespace)
	o.record(caller, calls, out, audit.VerdictDenied, denied.Reason+" (failed in the workflow as "+PolicyDeniedType+")")
	return nil
}

func (o options) record(caller toolpolicy.Caller, calls []toolpolicy.Call, out toolpolicy.Outcome, verdict, message string) {
	for _, call := range calls {
		r := toolpolicy.AuditRecord(caller, call)
		r.Verdict, r.DecidedBy, r.Rule, r.Message, r.DecisionID = verdict, out.DecidedBy, out.Rule, message, out.DecisionID
		if out.DecidedBy == audit.DecidedByVerifier {
			r.PolicyHash = out.PolicyHash
		}
		o.audit.Add(r)
	}
}

// recordRPCDenied records a refused RPC. namespace is the caller's when it
// was authenticated; otherwise the caller is looked up through authenticator
// (when set) just for attribution, falling back to the request's namespace.
func (o options) recordRPCDenied(ctx context.Context, authenticator auth.Authenticator, req any, rpcName string, identity auth.Identity, message string) {
	if o.audit == nil {
		return
	}
	msg, _ := req.(proto.Message)
	namespace, subject := identity.Namespace, identity.Subject
	if namespace == "" && authenticator != nil {
		if key, err := extractAPIKey(ctx); err == nil {
			if id, err := authenticator.Authenticate(ctx, key); err == nil && id.Valid {
				namespace, subject = id.Namespace, id.Subject
			}
		}
	}
	if namespace == "" && msg != nil {
		namespace, _ = scope.RequestNamespace(msg)
	}
	r := audit.Record{
		Namespace: namespace,
		Kind:      audit.KindRPC,
		Name:      rpcName,
		Verdict:   audit.VerdictDenied,
		DecidedBy: audit.DecidedByAllowlist,
		Message:   message,
	}
	if subject != "" {
		r.Message += " (caller " + subject + ")"
	}
	// The run the request names, if any, is what it asks about; the record
	// is attributed to the run the caller is working for, when known.
	// The subject is the workflow type it names, else the workflow.
	var args []string
	if v, ok := req.(interface{ GetWorkflowId() string }); ok && v.GetWorkflowId() != "" {
		args = append(args, "workflow_id="+v.GetWorkflowId())
		r.Subject = v.GetWorkflowId()
	}
	if v, ok := req.(interface {
		GetWorkflowExecution() *commonpb.WorkflowExecution
	}); ok && v.GetWorkflowExecution().GetWorkflowId() != "" {
		args = append(args, "workflow_id="+v.GetWorkflowExecution().GetWorkflowId())
		r.Subject = v.GetWorkflowExecution().GetWorkflowId()
	}
	if v, ok := req.(interface {
		GetWorkflowType() *commonpb.WorkflowType
	}); ok && v.GetWorkflowType().GetName() != "" {
		args = append(args, "workflow_type="+v.GetWorkflowType().GetName())
		r.Subject = v.GetWorkflowType().GetName()
	}
	if v, ok := req.(interface{ GetTaskQueue() *taskqueuepb.TaskQueue }); ok {
		r.Target = v.GetTaskQueue().GetName()
	}
	r.ArgsSummary = audit.Truncate(strings.Join(args, ", "), argsSummaryLength)
	if run, ok := o.runs.of(subject); ok {
		r.WorkflowID, r.RunID = run.workflowID, run.runID
	}
	o.audit.Add(r)
}

// argsSummaryLength bounds an RPC record's ArgsSummary.
const argsSummaryLength = 480
