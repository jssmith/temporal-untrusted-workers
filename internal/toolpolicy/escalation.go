package toolpolicy

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/02strich/temporal-untrusted-workers/internal/audit"
)

// DecisionState is where a pending decision stands.
type DecisionState string

const (
	// DecisionPending waits for a human; the task stays open.
	DecisionPending DecisionState = "pending"
	// DecisionApproved lets the call through, now and on every retry.
	DecisionApproved DecisionState = "approved"
	// DecisionDenied completes the call as denied, now and on every retry.
	DecisionDenied DecisionState = "denied"
)

var (
	// ErrUnknownDecision is returned by Resolve for an ID that was never
	// recorded.
	ErrUnknownDecision = errors.New("unknown decision")
	// ErrAlreadyResolved is returned by Resolve for a decision that a human
	// already approved or denied; the first answer stands.
	ErrAlreadyResolved = errors.New("decision already resolved")
)

// DecisionKey identifies one escalated call of one workflow run. It is what a
// stored human decision is keyed by, so that a retried workflow task - which
// replays the same workflow code and so schedules the same call again - finds
// the answer instead of asking again.
//
// Calls is a digest of the tool calls of the workflow task completion that was
// escalated: each call's name and its parameters, in command order. Retries of
// the same task send identical bytes, so they produce the same digest; the same
// call scheduled later in the same run does too, which is why one approval
// covers a call that repeats. A different parameter (another table, another
// recipient) is a different call and is judged, and escalated, afresh.
type DecisionKey struct {
	Namespace  string
	WorkflowID string
	RunID      string
	Calls      string
}

// NewDecisionKey derives the key of req.
func NewDecisionKey(req Request) DecisionKey {
	h := sha256.New()
	writeField := func(b []byte) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(b)))
		h.Write(n[:])
		h.Write(b)
	}
	for _, call := range req.Calls {
		writeField([]byte(call.Name))
		for _, p := range call.Parameters {
			writeField(p)
		}
		// Separate calls: an empty field closes each call's parameters.
		writeField(nil)
	}
	return DecisionKey{
		Namespace:  req.Identity.Namespace,
		WorkflowID: req.WorkflowID,
		RunID:      req.RunID,
		Calls:      hex.EncodeToString(h.Sum(nil)),
	}
}

// ID is the key's opaque string form, which Resolve and the HTTP API take.
func (k DecisionKey) ID() string {
	h := sha256.New()
	for _, f := range []string{k.Namespace, k.WorkflowID, k.RunID, k.Calls} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(f)))
		h.Write(n[:])
		h.Write([]byte(f))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// PendingDecision is a recorded escalation, as the console lists it.
type PendingDecision struct {
	ID         string        `json:"id"`
	State      DecisionState `json:"state"`
	Namespace  string        `json:"namespace"`
	WorkflowID string        `json:"workflowId"`
	RunID      string        `json:"runId"`
	// Calls are the escalated tool calls, "<taskQueue>/<activityType>" or
	// "<endpoint>/<service>/<operation>", in command order.
	Calls []string `json:"calls"`
	// Parameters are the calls' parameters, in the protobuf JSON form
	// verifiers receive them in, so a reviewer can see what is being approved.
	Parameters [][]json.RawMessage `json:"parameters,omitempty"`
	// Reason is the verifier's reason for escalating.
	Reason string `json:"reason"`
	// Rule and PolicyHash are what the verifier reported, if anything.
	Rule       string `json:"rule,omitempty"`
	PolicyHash string `json:"policyHash,omitempty"`
	// Resolution is the reviewer's note, once resolved.
	Resolution string `json:"resolution,omitempty"`
	// ResolvedBy names the reviewer, when they gave a name.
	ResolvedBy string    `json:"resolvedBy,omitempty"`
	CreatedAt  time.Time `json:"createdAt"`
	ResolvedAt time.Time `json:"resolvedAt,omitzero"`

	// caller and calls are kept for the audit records of the resolution.
	caller Caller
	calls  []Call
}

// PendingError is returned by Escalations.Verify while a human has not
// answered yet. It is an UnavailableError, so the proxy answers the worker
// with Unavailable and the worker retries the workflow task later - the same
// signal as DECISION_RETRY_LATER - but it carries the decision ID.
type PendingError struct {
	ID     string
	Reason string
}

func (e PendingError) Error() string {
	return fmt.Sprintf("awaiting human approval (decision %s): %s", e.ID, e.Reason)
}

func (e PendingError) Unwrap() error {
	return UnavailableError{Err: errors.New("awaiting human approval")}
}

// Escalations holds escalated tool calls for a human, in front of Inner.
//
// Without it, a verifier's DECISION_ESCALATE is an ordinary denial. With it,
// Verify handles an escalation like this, keyed by DecisionKey (the workflow
// run plus the call):
//
//   - The first time Inner escalates a call, the proxy records a pending
//     decision and answers the worker with Unavailable (PendingError). The
//     workflow task is not failed or denied: nothing is written to history,
//     and the worker retries the task, which sends the same call again.
//   - While the decision is pending, retries answer Unavailable again without
//     asking Inner, so the verifier sees one escalation per call.
//   - Resolve records the human's answer. Once approved, the retried task
//     passes (Verify returns nil). Once denied, Verify returns a DeniedError,
//     like any denial from the verifier (which the proxy turns into a
//     PolicyDenied activity failure or a PermissionDenied rejection).
//   - A stored decision is never asked again, for the life of the run: the same
//     call proceeds (or stays denied) without consulting Inner.
//
// The console (or a test) resolves decisions through Resolve, or over HTTP
// through Handler. Decisions live in this process's memory: they are lost when
// the proxy restarts, in which case the next retry escalates afresh. Everything
// Inner answers other than an escalation passes through untouched.
type Escalations struct {
	Inner Verifier

	// Audit, when set, records each human resolution (approved/rejected, by
	// the reviewer). Verdicts on workflow tasks are recorded by the proxy.
	Audit *audit.Log

	// Now is the clock; time.Now when nil.
	Now func() time.Time

	mu        sync.Mutex
	decisions map[string]*PendingDecision
}

var _ OutcomeVerifier = (*Escalations)(nil)

func (e *Escalations) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

// Verify implements Verifier.
func (e *Escalations) Verify(ctx context.Context, req Request) error {
	return e.VerifyOutcome(ctx, req).Err
}

// VerifyOutcome implements OutcomeVerifier. A stored decision is reported as
// decided by audit.DecidedByStoredDecision; the first escalation of a call has
// NewEscalation set.
func (e *Escalations) VerifyOutcome(ctx context.Context, req Request) Outcome {
	key := NewDecisionKey(req)
	id := key.ID()

	if o, found := e.stored(id); found {
		return o
	}

	o := Decide(ctx, e.Inner, req)
	var denied DeniedError
	if !errors.As(o.Err, &denied) || !denied.Escalated {
		return o
	}

	d := &PendingDecision{
		ID:         id,
		State:      DecisionPending,
		Namespace:  key.Namespace,
		WorkflowID: key.WorkflowID,
		RunID:      key.RunID,
		Reason:     denied.Reason,
		Rule:       o.Rule,
		PolicyHash: o.PolicyHash,
		CreatedAt:  e.now(),
		caller:     req.Caller,
		calls:      req.Calls,
	}
	for _, call := range req.Calls {
		d.Calls = append(d.Calls, call.Name)
		d.Parameters = append(d.Parameters, call.Parameters)
	}

	created := false
	e.mu.Lock()
	if e.decisions == nil {
		e.decisions = map[string]*PendingDecision{}
	}
	if existing, ok := e.decisions[id]; ok {
		// A concurrent retry recorded it first; its answer stands.
		d = existing
	} else {
		e.decisions[id] = d
		created = true
		slog.Info("tool call escalated; awaiting human decision",
			"decision", id, "workflow_id", d.WorkflowID, "run_id", d.RunID, "calls", d.Calls, "reason", d.Reason)
	}
	e.mu.Unlock()

	// Re-read through the stored path so a decision resolved in the meantime
	// is honored on this very attempt.
	stored, _ := e.stored(id)
	if _, pending := stored.Err.(PendingError); pending {
		// Still the verifier's escalation, not a stored answer.
		stored.DecidedBy = audit.DecidedByVerifier
		stored.NewEscalation = created
	}
	return stored
}

// stored reports whether a decision exists and its outcome: nil for approved, a
// DeniedError for denied, a PendingError while pending.
func (e *Escalations) stored(id string) (Outcome, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	d, ok := e.decisions[id]
	if !ok {
		return Outcome{}, false
	}
	o := Outcome{DecidedBy: audit.DecidedByStoredDecision, Rule: d.Rule, PolicyHash: d.PolicyHash, DecisionID: id}
	switch d.State {
	case DecisionApproved:
		o.Reason = "approved by " + d.reviewer()
		if d.Resolution != "" {
			o.Reason += ": " + d.Resolution
		}
	case DecisionDenied:
		reason := "denied by human reviewer"
		if d.ResolvedBy != "" {
			reason = "denied by " + d.ResolvedBy
		}
		if d.Resolution != "" {
			reason += ": " + d.Resolution
		}
		o.Reason = reason
		o.Err = DeniedError{Reason: reason, Rule: d.Rule, PolicyHash: d.PolicyHash}
	default:
		o.Reason = d.Reason
		o.Err = PendingError{ID: id, Reason: d.Reason}
	}
	return o, true
}

func (d *PendingDecision) reviewer() string {
	if d.ResolvedBy != "" {
		return d.ResolvedBy
	}
	return "human reviewer"
}

// Resolve records a human's answer to the pending decision id: approve lets the
// retried task pass, otherwise the call is denied. note is shown to the worker
// on a denial. It returns ErrUnknownDecision for an ID that was never recorded
// and ErrAlreadyResolved if the decision already has an answer.
func (e *Escalations) Resolve(id string, approve bool, note string) error {
	return e.ResolveBy(id, approve, "", note)
}

// ResolveBy is Resolve, naming the reviewer who answered (may be empty).
func (e *Escalations) ResolveBy(id string, approve bool, reviewer, note string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	d, ok := e.decisions[id]
	if !ok {
		return ErrUnknownDecision
	}
	if d.State != DecisionPending {
		return ErrAlreadyResolved
	}
	d.State = DecisionDenied
	if approve {
		d.State = DecisionApproved
	}
	d.Resolution = note
	d.ResolvedBy = reviewer
	d.ResolvedAt = e.now()
	slog.Info("escalation resolved", "decision", id, "state", d.State, "reviewer", reviewer, "workflow_id", d.WorkflowID, "run_id", d.RunID)

	verdict, message := audit.VerdictRejected, "rejected by "+d.reviewer()
	if approve {
		verdict, message = audit.VerdictApproved, "approved by "+d.reviewer()
	}
	if note != "" {
		message += ": " + note
	}
	for _, call := range d.calls {
		r := AuditRecord(d.caller, call)
		r.Verdict, r.DecidedBy, r.Rule, r.Message, r.DecisionID = verdict, audit.DecidedByReviewer, d.Rule, message, id
		e.Audit.Add(r)
	}
	return nil
}

// Decisions lists the recorded decisions, oldest first. With pendingOnly, only
// those still waiting for a human.
func (e *Escalations) Decisions(pendingOnly bool) []PendingDecision {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]PendingDecision, 0, len(e.decisions))
	for _, d := range e.decisions {
		if pendingOnly && d.State != DecisionPending {
			continue
		}
		out = append(out, *d)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Handler serves the API the console resolves decisions with. It is
// unauthenticated: serve it only to the trusted control plane, never on the
// address workers connect to.
//
//	GET  /decisions[?state=pending]   list decisions
//	POST /decisions/{id}              {"decision": "approve"|"deny", "reason": "...", "reviewer": "..."}
//
// A resolve answers 204; 404 for an unknown ID and 409 for one that is already
// resolved.
func (e *Escalations) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /decisions", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(e.Decisions(r.URL.Query().Get("state") == string(DecisionPending)))
	})
	mux.HandleFunc("POST /decisions/{id}", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Decision string `json:"decision"`
			Reason   string `json:"reason"`
			Reviewer string `json:"reviewer"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
			http.Error(w, "invalid JSON body", http.StatusBadRequest)
			return
		}
		if body.Decision != "approve" && body.Decision != "deny" {
			http.Error(w, `decision must be "approve" or "deny"`, http.StatusBadRequest)
			return
		}
		switch err := e.ResolveBy(r.PathValue("id"), body.Decision == "approve", body.Reviewer, body.Reason); {
		case errors.Is(err, ErrUnknownDecision):
			http.Error(w, err.Error(), http.StatusNotFound)
		case errors.Is(err, ErrAlreadyResolved):
			http.Error(w, err.Error(), http.StatusConflict)
		case err != nil:
			http.Error(w, err.Error(), http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	})
	return mux
}
