package agents

import (
	"log/slog"
	"sync"
	"time"

	"go.temporal.io/api/workflowservice/v1"
)

// Options configures every agent. Zero values take defaults.
type Options struct {
	Metrics *Metrics
	Now     func() time.Time
	// TokenTTL bounds how long the proxy remembers a workflow task it saw
	// handed to the agent's worker and never saw answered (10m).
	TokenTTL time.Duration
}

func (o *Options) withDefaults() *Options {
	c := *o
	if c.TokenTTL <= 0 {
		c.TokenTTL = 10 * time.Minute
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Metrics == nil {
		c.Metrics = NopMetrics()
	}
	return &c
}

type outstandingTask struct {
	deadline     time.Time
	query        bool
	workflowType string
	workflowID   string
	runID        string
}

// Info is the GetAgent view of an agent.
type Info struct {
	Registration *Registration `json:"registration"`
	Outstanding  int           `json:"outstanding_tokens"`
	Counters     Counters      `json:"counters"`
}

// Counters are per-agent totals, exposed through GetAgent.
type Counters struct {
	TasksDelivered int64 `json:"tasks_delivered"`
	HistoryFetches int64 `json:"history_fetches"`
	DeniedCommands int64 `json:"denied_commands"`
}

// Agent is one registered agent: its registration, plus what the proxy
// learns from its traffic that the command policy needs - the workflow run
// behind each workflow task it was handed, the workflows it runs (for
// history reads) and the children it started (for signals and cancels).
type Agent struct {
	opts *Options
	log  *slog.Logger

	mu          sync.Mutex
	reg         *Registration
	outstanding map[string]outstandingTask
	// children are workflow IDs this agent started (accepted start-child
	// commands), so it may signal and cancel them. In memory only: after a
	// proxy restart only child_workflow_only commands reach older children.
	children    map[string]struct{}
	workflowIDs map[string]string // workflow id -> workflow type
	counters    Counters
}

func newAgent(reg *Registration, opts *Options) *Agent {
	return &Agent{
		opts:        opts,
		log:         slog.With("agent_id", reg.AgentID),
		reg:         reg,
		outstanding: map[string]outstandingTask{},
		workflowIDs: map[string]string{},
	}
}

func (a *Agent) ID() string { return a.reg.AgentID }

// Registration returns a copy of the agent's registration.
func (a *Agent) Registration() *Registration {
	a.mu.Lock()
	defer a.mu.Unlock()
	c := *a.reg
	return &c
}

func (a *Agent) updateRegistration(r *Registration) {
	a.mu.Lock()
	a.reg = r
	a.mu.Unlock()
}

// Info returns a snapshot of the agent's state.
func (a *Agent) Info() Info {
	a.mu.Lock()
	defer a.mu.Unlock()
	r := *a.reg
	return Info{Registration: &r, Outstanding: len(a.outstanding), Counters: a.counters}
}

// OnWorkflowTask is called when a workflow task is handed to the agent's
// worker (a poll answer).
func (a *Agent) OnWorkflowTask(resp *workflowservice.PollWorkflowTaskQueueResponse) {
	if len(resp.GetTaskToken()) == 0 {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.dropExpiredLocked()
	a.markOutstandingLocked(resp, a.opts.Now().Add(a.opts.TokenTTL))
	a.trackWorkflowLocked(resp)
}

func (a *Agent) markOutstandingLocked(resp *workflowservice.PollWorkflowTaskQueueResponse, deadline time.Time) {
	a.outstanding[string(resp.GetTaskToken())] = outstandingTask{
		deadline:     deadline,
		query:        resp.GetQuery() != nil,
		workflowType: resp.GetWorkflowType().GetName(),
		workflowID:   resp.GetWorkflowExecution().GetWorkflowId(),
		runID:        resp.GetWorkflowExecution().GetRunId(),
	}
	a.counters.TasksDelivered++
}

func (a *Agent) dropExpiredLocked() {
	now := a.opts.Now()
	for tok, ot := range a.outstanding {
		if now.After(ot.deadline) {
			delete(a.outstanding, tok)
		}
	}
}

// OnRespondCompleted is called after RespondWorkflowTaskCompleted succeeded.
func (a *Agent) OnRespondCompleted(req *workflowservice.RespondWorkflowTaskCompletedRequest, resp *workflowservice.RespondWorkflowTaskCompletedResponse) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.outstanding, string(req.GetTaskToken()))
	a.trackChildrenLocked(req)
	if nt := resp.GetWorkflowTask(); len(nt.GetTaskToken()) > 0 {
		// return_new_workflow_task / force_create: handed back inline.
		a.markOutstandingLocked(nt, a.opts.Now().Add(a.opts.TokenTTL))
		a.trackWorkflowLocked(nt)
	}
}

func (a *Agent) trackChildrenLocked(req *workflowservice.RespondWorkflowTaskCompletedRequest) {
	for _, c := range req.GetCommands() {
		if ch := c.GetStartChildWorkflowExecutionCommandAttributes(); ch.GetWorkflowId() != "" {
			if a.children == nil {
				a.children = map[string]struct{}{}
			}
			if len(a.children) < maxTrackedChildren {
				a.children[ch.GetWorkflowId()] = struct{}{}
			}
		}
	}
}

// maxTrackedChildren bounds the per-agent child set.
const maxTrackedChildren = 10000

// IsChild reports whether this agent started a child with workflowID.
func (a *Agent) IsChild(workflowID string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	_, ok := a.children[workflowID]
	return ok
}

// OnRespondFailed is called after RespondWorkflowTaskFailed, or a failed
// RespondWorkflowTaskCompleted: the token is spent either way.
func (a *Agent) OnRespondFailed(token []byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.outstanding, string(token))
}

// OnQueryCompleted is called after RespondQueryTaskCompleted succeeded. It
// ends a legacy query task; for a query carried inside a workflow task the
// workflow task stays outstanding.
func (a *Agent) OnQueryCompleted(token []byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if ot, ok := a.outstanding[string(token)]; ok && ot.query {
		delete(a.outstanding, string(token))
	}
}

// OnHistoryFetch counts a full-history fetch by the worker (a cache miss).
func (a *Agent) OnHistoryFetch() {
	a.mu.Lock()
	a.counters.HistoryFetches++
	a.mu.Unlock()
	a.opts.Metrics.historyFetches.Inc()
}

// OnCommandDenied counts a denied command.
func (a *Agent) OnCommandDenied() {
	a.mu.Lock()
	a.counters.DeniedCommands++
	a.mu.Unlock()
}

// OwnsWorkflow reports whether the agent may read the history of wfID.
func (a *Agent) OwnsWorkflow(wfID string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if wfID == a.reg.AgentWorkflowID {
		return true
	}
	_, ok := a.workflowIDs[wfID]
	return ok
}

// TaskWorkflow is the workflow run an outstanding task belongs to.
type TaskWorkflow struct {
	Type, WorkflowID, RunID string
}

// WorkflowForToken returns the workflow run of an outstanding task; the zero
// value if the token is not outstanding.
func (a *Agent) WorkflowForToken(token []byte) TaskWorkflow {
	a.mu.Lock()
	defer a.mu.Unlock()
	ot := a.outstanding[string(token)]
	return TaskWorkflow{Type: ot.workflowType, WorkflowID: ot.workflowID, RunID: ot.runID}
}

func (a *Agent) trackWorkflowLocked(resp *workflowservice.PollWorkflowTaskQueueResponse) {
	if id := resp.GetWorkflowExecution().GetWorkflowId(); id != "" {
		a.workflowIDs[id] = resp.GetWorkflowType().GetName()
	}
}
