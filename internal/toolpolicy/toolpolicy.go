// Package toolpolicy decides whether the work a RespondWorkflowTaskCompleted
// call sends outside the worker's own task queue may be forwarded.
//
// The proxy enforces the local rules itself (scope.ValidateCommands). Commands
// that leave the worker's task queue - Nexus operations, and activities on
// other task queues - are translated into tool calls (FromCommands) and judged
// by a Verifier: Default when no verifier is configured, or NexusVerifier,
// which delegates to an operator-provided Temporal Nexus service.
package toolpolicy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/02strich/temporal-untrusted-workers/internal/audit"
	"github.com/02strich/temporal-untrusted-workers/internal/auth"
	"github.com/02strich/temporal-untrusted-workers/internal/inputevents"
)

// Kind is the kind of command a tool call was translated from.
type Kind int

const (
	// KindNexusOperation is a ScheduleNexusOperation command.
	KindNexusOperation Kind = iota
	// KindActivity is a ScheduleActivityTask command targeting another task
	// queue.
	KindActivity
)

// Call is one tool call.
type Call struct {
	// Kind is not sent to the verifier; it lets Default keep the proxy's
	// historic behavior for each kind.
	Kind Kind
	// Name is "<endpoint>/<service>/<operation>" for Nexus operations and
	// "<taskQueue>/<activityType>" for activities.
	Name string
	// Type is the activity type, or "<service>/<operation>" for Nexus
	// operations.
	Type string
	// Parameters are the call's inputs in the protobuf JSON form of
	// google.protobuf.Any, one per input payload.
	Parameters []json.RawMessage
	// TargetTaskQueue is the task queue an activity call targets.
	TargetTaskQueue string
	// Endpoint is the endpoint a Nexus operation targets.
	Endpoint string
	// CommandIndex is the position of the command the call was translated
	// from, in the RespondWorkflowTaskCompleted request.
	CommandIndex int
	// Err is set when an input could not be rendered as a parameter (e.g.
	// binary/protobuf of a type the proxy does not know). Verifiers that need
	// parameters must reject such calls.
	Err error
}

// Caller identifies the workflow run a workflow task belongs to and the
// worker identity processing it.
type Caller struct {
	// Identity is the authenticated worker.
	Identity auth.Identity
	// TaskQueue is the task queue that issued the workflow task token -
	// always one of Identity.TaskQueues.
	TaskQueue string
	// WorkflowID and RunID identify the workflow run.
	WorkflowID string
	RunID      string
}

// Request describes the tool calls of one RespondWorkflowTaskCompleted call.
type Request struct {
	Caller
	// Calls are the tool calls, in command order.
	Calls []Call
}

// InputRecorder records the context a workflow run receives (input events)
// with the tool verifier, before the worker sees it.
type InputRecorder interface {
	RecordInputEvents(ctx context.Context, caller Caller, batch inputevents.Batch) error
}

// Verifier decides whether a set of tool calls may be forwarded.
//
// Verify returns nil to allow the call, a DeniedError when the tool calls are
// not permitted, or an UnavailableError when no decision could be made (the
// proxy fails closed in that case). Any other error is treated as a denial.
type Verifier interface {
	Verify(ctx context.Context, req Request) error
}

// DeniedError reports that a Verifier rejected the tool calls.
type DeniedError struct {
	Reason string
	// Escalated marks a denial that is really a request for human review (the
	// verifier answered DECISION_ESCALATE). Without Escalations in front of
	// the verifier it is an ordinary denial; Escalations turns it into a
	// pending decision instead.
	Escalated bool
	// Rule and PolicyHash are what the verifier reported about the decision,
	// if anything; they are only recorded in the audit log.
	Rule       string
	PolicyHash string
}

func (e DeniedError) Error() string {
	return e.Reason
}

// Outcome is a Verifier's answer together with what the audit log records
// about it.
type Outcome struct {
	// Err is what Verify returns: nil to allow, a DeniedError, a PendingError
	// or an UnavailableError.
	Err error
	// DecidedBy is audit.DecidedByVerifier, or audit.DecidedByStoredDecision
	// when a human's earlier answer decided without asking the verifier.
	DecidedBy string
	// Rule, PolicyHash and Reason are what the verifier reported, when it did.
	Rule       string
	PolicyHash string
	Reason     string
	// DecisionID is the escalation the outcome concerns, if any.
	DecisionID string
	// NewEscalation is set the one time an escalation is recorded.
	NewEscalation bool
}

// OutcomeVerifier is a Verifier that can say more about its answer than an
// error does.
type OutcomeVerifier interface {
	Verifier
	VerifyOutcome(ctx context.Context, req Request) Outcome
}

// Decide asks v about req, with the detail of VerifyOutcome when v has it.
func Decide(ctx context.Context, v Verifier, req Request) Outcome {
	if ov, ok := v.(OutcomeVerifier); ok {
		return ov.VerifyOutcome(ctx, req)
	}
	o := Outcome{Err: v.Verify(ctx, req), DecidedBy: audit.DecidedByVerifier}
	var denied DeniedError
	if errors.As(o.Err, &denied) {
		o.Rule, o.PolicyHash, o.Reason = denied.Rule, denied.PolicyHash, denied.Reason
	}
	return o
}

// AuditRecord is the audit record of call, made by caller, without a verdict.
func AuditRecord(caller Caller, call Call) audit.Record {
	r := audit.Record{
		Namespace:   caller.Identity.Namespace,
		WorkflowID:  caller.WorkflowID,
		RunID:       caller.RunID,
		Kind:        audit.KindActivity,
		Name:        call.Type,
		Target:      call.TargetTaskQueue,
		Subject:     subjectOf(call.Parameters),
		ArgsSummary: summarizeParameters(call.Parameters),
	}
	if call.Kind == KindNexusOperation {
		r.Kind, r.Target = audit.KindNexus, call.Endpoint
	}
	return r
}

// argsSummaryLength bounds AuditRecord's ArgsSummary.
const argsSummaryLength = 480

// argFieldLength bounds one field's value in an ArgsSummary: long enough
// that a query's FROM clause is not cut off.
const argFieldLength = 240

// subjectLength bounds AuditRecord's Subject.
const subjectLength = 120

// unwrapParameter returns a parameter's value, without the protobuf Any
// wrapper ({"@type": ..., "value": ...}) when it has one, and that value as
// an object when it is one.
func unwrapParameter(p json.RawMessage) (json.RawMessage, map[string]json.RawMessage) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(p, &fields) != nil {
		return p, nil
	}
	value := p
	if v, ok := fields["value"]; ok && len(fields) == 2 {
		value = v
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(value, &object) != nil {
		return value, nil
	}
	delete(object, "@type")
	return value, object
}

// sqlTables finds the tables a query reads or writes, in order, once each.
var sqlTables = regexp.MustCompile(`(?i)\b(?:from|join|into|update)\s+([A-Za-z_][\w.]*)`)

// plainString is raw as a string, when it is a JSON string, number or bool.
func plainString(raw json.RawMessage) (string, bool) {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s, s != ""
	}
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return "", false
	}
	switch v.(type) {
	case float64, bool:
		return string(raw), true
	}
	return "", false
}

// recipients is an email field's addresses: a string, or a list of them.
func recipients(raw json.RawMessage) []string {
	if s, ok := plainString(raw); ok {
		return []string{s}
	}
	var list []string
	if json.Unmarshal(raw, &list) == nil {
		return list
	}
	return nil
}

// subjectOf says what a call is about: the tables named by a "sql" (or
// "query") field, the recipients in "to", "cc" and "bcc", or else the first
// plain field by name (or the parameter itself, when it is not an object).
func subjectOf(params []json.RawMessage) string {
	for _, p := range params {
		value, object := unwrapParameter(p)
		if object == nil {
			if s, ok := plainString(value); ok {
				return audit.Truncate(s, subjectLength)
			}
			continue
		}
		for _, key := range []string{"sql", "query"} {
			query, ok := plainString(object[key])
			if !ok {
				continue
			}
			var tables []string
			seen := map[string]bool{}
			for _, m := range sqlTables.FindAllStringSubmatch(query, -1) {
				if t := strings.ToLower(m[1]); !seen[t] {
					seen[t] = true
					tables = append(tables, m[1])
				}
			}
			if len(tables) > 0 {
				return audit.Truncate(strings.Join(tables, ", "), subjectLength)
			}
		}
		var to []string
		for _, key := range []string{"to", "cc", "bcc"} {
			to = append(to, recipients(object[key])...)
		}
		if len(to) > 0 {
			return audit.Truncate(strings.Join(to, ", "), subjectLength)
		}
		keys := make([]string, 0, len(object))
		for k := range object {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if s, ok := plainString(object[k]); ok {
				return audit.Truncate(s, subjectLength)
			}
		}
	}
	return ""
}

// summarizeParameters renders parameters compactly for a person: an object as
// "key=value" pairs, shortest values first so that a long body doesn't hide a
// recipient, each value truncated; anything else as compact JSON. The "@type"
// of each Any is left out.
func summarizeParameters(params []json.RawMessage) string {
	var parts []string
	for _, p := range params {
		value, object := unwrapParameter(p)
		if object == nil {
			parts = append(parts, string(value))
			continue
		}
		type pair struct{ key, value string }
		var pairs []pair
		for k, raw := range object {
			text := string(raw)
			var s string
			if json.Unmarshal(raw, &s) == nil {
				text = s
			}
			pairs = append(pairs, pair{k, audit.Truncate(text, argFieldLength)})
		}
		sort.Slice(pairs, func(i, j int) bool {
			if len(pairs[i].value) != len(pairs[j].value) {
				return len(pairs[i].value) < len(pairs[j].value)
			}
			return pairs[i].key < pairs[j].key
		})
		for _, kv := range pairs {
			parts = append(parts, kv.key+"="+kv.value)
		}
	}
	return audit.Truncate(strings.Join(parts, ", "), argsSummaryLength)
}

// UnavailableError reports that a Verifier could not reach a decision.
type UnavailableError struct {
	Err error
}

func (e UnavailableError) Error() string {
	return fmt.Sprintf("tool verifier unavailable: %v", e.Err)
}

func (e UnavailableError) Unwrap() error {
	return e.Err
}

// Default is the Verifier used when no tool verifier is configured. It keeps
// the proxy's behavior from before tool calls existed: Nexus operations are
// allowed, and activities on other task queues are denied.
type Default struct{}

func (Default) Verify(_ context.Context, req Request) error {
	for _, call := range req.Calls {
		if call.Kind == KindActivity {
			return DeniedError{Reason: fmt.Sprintf("activity %q targets task queue %q, not authorized queue %q", call.Name, call.TargetTaskQueue, req.TaskQueue)}
		}
	}
	return nil
}
