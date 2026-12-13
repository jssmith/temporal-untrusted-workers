package agents

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	enums "go.temporal.io/api/enums/v1"
	taskqueuepb "go.temporal.io/api/taskqueue/v1"
	"go.temporal.io/api/workflowservice/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/02strich/temporal-untrusted-workers/internal/tokencache"
)

// State is the wake/idle state of one agent's sandbox.
type State int

const (
	StateAwake State = iota
	StateSuspending
	StateSuspended
	StateResuming
)

func (s State) String() string {
	switch s {
	case StateAwake:
		return "awake"
	case StateSuspending:
		return "suspending"
	case StateSuspended:
		return "suspended"
	case StateResuming:
		return "resuming"
	}
	return fmt.Sprintf("state(%d)", int(s))
}

// Poller is the part of the upstream WorkflowService the proxy polls with.
type Poller interface {
	PollWorkflowTaskQueue(ctx context.Context, in *workflowservice.PollWorkflowTaskQueueRequest, opts ...grpc.CallOption) (*workflowservice.PollWorkflowTaskQueueResponse, error)
}

// Options configures every agent. Zero durations take defaults.
type Options struct {
	Upstream  Poller
	Lifecycle Lifecycle
	Tokens    tokencache.Store
	Metrics   *Metrics
	Now       func() time.Time

	WorkerPollTimeout    time.Duration // how long a worker poll is held before an empty answer (60s)
	UpstreamPollTimeout  time.Duration // deadline of each upstream long poll (70s)
	DefaultIdleTimeout   time.Duration // when the registration has none (60s)
	DefaultTaskTimeout   time.Duration // workflow task start-to-close when the registration has none (10s)
	SuspendFailBackoff   time.Duration // stay awake this long after a failed suspend (5m)
	LifecycleCallTimeout time.Duration // total time budget for one suspend or resume, retries included (2m)
	WorkerSilentTimeout  time.Duration // awake, work waiting, no worker poll this long: the sandbox is dead; cycle it (2m)
	MaxHeldPolls         int           // worker polls held per agent (10)
	Tick                 time.Duration // state machine housekeeping period (250ms)
}

func (o *Options) withDefaults() *Options {
	c := *o
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	def(&c.WorkerPollTimeout, 60*time.Second)
	def(&c.UpstreamPollTimeout, 70*time.Second)
	def(&c.DefaultIdleTimeout, 60*time.Second)
	def(&c.DefaultTaskTimeout, 10*time.Second)
	def(&c.SuspendFailBackoff, 5*time.Minute)
	def(&c.LifecycleCallTimeout, 2*time.Minute)
	def(&c.WorkerSilentTimeout, 2*time.Minute)
	def(&c.Tick, 250*time.Millisecond)
	if c.MaxHeldPolls <= 0 {
		c.MaxHeldPolls = 10
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Metrics == nil {
		c.Metrics = NopMetrics()
	}
	return &c
}

type task struct {
	resp          *workflowservice.PollWorkflowTaskQueueResponse
	kind          enums.TaskQueueKind
	receivedAt    time.Time
	deadline      time.Time
	receivedWhile State
}

type waiter struct {
	epoch uint64
	ch    chan *workflowservice.PollWorkflowTaskQueueResponse // buffered(1); nil value = empty answer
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
	Registration   *Registration `json:"registration"`
	State          string        `json:"state"`
	Epoch          uint64        `json:"epoch"`
	Outstanding    int           `json:"outstanding_tokens"`
	InboxDepth     int           `json:"inbox_depth"`
	HeldPolls      int           `json:"held_polls"`
	StickyQueue    string        `json:"sticky_queue,omitempty"`
	LastActivityAt time.Time     `json:"last_activity_at"`
	LastTaskAt     time.Time     `json:"last_task_at"`
	Counters       Counters      `json:"counters"`
}

// Counters are per-agent totals, exposed through GetAgent.
type Counters struct {
	Wakes            int64 `json:"wakes"`
	Suspends         int64 `json:"suspends"`
	SuspendFailures  int64 `json:"suspend_failures"`
	ResumeFailures   int64 `json:"resume_failures"`
	TasksReceived    int64 `json:"tasks_received"`
	TasksDelivered   int64 `json:"tasks_delivered"`
	TasksExpired     int64 `json:"tasks_expired"`
	HistoryFetches   int64 `json:"history_fetches"`
	DeniedCommands   int64 `json:"denied_commands"`
	StickyQueueSwaps int64 `json:"sticky_queue_swaps"`
	// SilentWorkerCycles counts suspend+resume cycles forced because the
	// worker stopped polling while work waited (its sandbox died, e.g. a
	// Substrate actor CRASHED when its node went away; the provider replaces
	// the actor on that suspend).
	SilentWorkerCycles int64 `json:"silent_worker_cycles"`
}

// Agent owns one agent's polls, inbox and wake/idle state. All fields under
// mu; lifecycle calls (suspend/resume) run only on the agent's lifecycle
// goroutine, so at most one is in flight per agent.
type Agent struct {
	opts *Options
	log  *slog.Logger

	mu             sync.Mutex
	reg            *Registration
	state          State
	epoch          uint64
	outstanding    map[string]outstandingTask
	lastActivity   time.Time
	lastTaskAt     time.Time
	inbox          []*task
	waiters        []*waiter
	stickyName     string
	stickyCancel   context.CancelFunc
	lastPoll       *workflowservice.PollWorkflowTaskQueueRequest
	lastWorkerPoll time.Time // last poll from the worker, any queue
	// children are workflow IDs this agent started (accepted start-child
	// commands), so it may signal and cancel them. In memory only: after a
	// proxy restart only child_workflow_only commands reach older children.
	children       map[string]struct{}
	workflowIDs    map[string]string // workflow id -> workflow type
	suspendAfter   time.Time         // no suspend before this (backoff after failure)
	resumeAfter    time.Time         // no resume attempt before this (backoff after failure)
	resumeFailRun  int
	lifecycleSeq   uint64 // one per suspend/resume attempt; part of the update id
	counters       Counters
	stopped        bool
	lastStateEnter time.Time

	ctx    context.Context
	cancel context.CancelFunc
	kick   chan struct{}
	wg     sync.WaitGroup
}

func newAgent(reg *Registration, opts *Options, initial State) *Agent {
	ctx, cancel := context.WithCancel(context.Background())
	now := opts.Now()
	a := &Agent{
		opts:           opts,
		log:            slog.With("agent_id", reg.AgentID),
		reg:            reg,
		state:          initial,
		outstanding:    map[string]outstandingTask{},
		lastActivity:   now,
		workflowIDs:    map[string]string{},
		ctx:            ctx,
		cancel:         cancel,
		kick:           make(chan struct{}, 1),
		lastStateEnter: now,
	}
	a.opts.Metrics.agentState(initial, +1)
	return a
}

func (a *Agent) start() {
	a.wg.Add(2)
	go a.pollLoop(a.ctx, enums.TASK_QUEUE_KIND_NORMAL, a.reg.TaskQueue)
	go a.lifecycleLoop()
}

// stop ends the agent: polls stop, held worker polls get empty answers.
func (a *Agent) stop() {
	a.mu.Lock()
	if a.stopped {
		a.mu.Unlock()
		return
	}
	a.stopped = true
	a.flushLocked(func(*waiter) bool { return true })
	a.opts.Metrics.inbox(-len(a.inbox))
	a.inbox = nil
	a.opts.Metrics.agentState(a.state, -1)
	a.mu.Unlock()
	a.cancel()
	a.wg.Wait()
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

func (a *Agent) idleTimeout() time.Duration {
	if a.reg.IdleTimeout > 0 {
		return a.reg.IdleTimeout
	}
	return a.opts.DefaultIdleTimeout
}

func (a *Agent) taskTimeout() time.Duration {
	if a.reg.WorkflowTaskTimeout > 0 {
		return a.reg.WorkflowTaskTimeout
	}
	return a.opts.DefaultTaskTimeout
}

func (a *Agent) setStateLocked(s State) {
	if s == a.state {
		return
	}
	a.opts.Metrics.agentState(a.state, -1)
	a.opts.Metrics.agentState(s, +1)
	a.log.Debug("agent state", "from", a.state.String(), "to", s.String(), "epoch", a.epoch)
	a.state = s
	a.lastStateEnter = a.opts.Now()
}

func (a *Agent) kickLifecycle() {
	select {
	case a.kick <- struct{}{}:
	default:
	}
}

// Info returns a snapshot of the agent's state.
func (a *Agent) Info() Info {
	a.mu.Lock()
	defer a.mu.Unlock()
	r := *a.reg
	return Info{
		Registration:   &r,
		State:          a.state.String(),
		Epoch:          a.epoch,
		Outstanding:    len(a.outstanding),
		InboxDepth:     len(a.inbox),
		HeldPolls:      len(a.waiters),
		StickyQueue:    a.stickyName,
		LastActivityAt: a.lastActivity,
		LastTaskAt:     a.lastTaskAt,
		Counters:       a.counters,
	}
}

// State returns the current state.
func (a *Agent) State() State {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.state
}

// ---------------------------------------------------------------------------
// Worker-facing side

// Poll answers a PollWorkflowTaskQueue from the sandbox out of the inbox.
// The worker's polls never reach Temporal.
func (a *Agent) Poll(ctx context.Context, req *workflowservice.PollWorkflowTaskQueueRequest) (*workflowservice.PollWorkflowTaskQueueResponse, error) {
	a.mu.Lock()
	if a.stopped {
		a.mu.Unlock()
		return &workflowservice.PollWorkflowTaskQueueResponse{}, nil
	}
	a.lastWorkerPoll = a.opts.Now()
	tq := req.GetTaskQueue()
	if tq.GetKind() == enums.TASK_QUEUE_KIND_STICKY {
		a.setStickyLocked(tq.GetName())
	} else {
		a.lastPoll = proto.Clone(req).(*workflowservice.PollWorkflowTaskQueueRequest)
	}
	if len(a.waiters) >= a.opts.MaxHeldPolls {
		a.mu.Unlock()
		return nil, status.Error(codes.ResourceExhausted, "too many concurrent polls for this agent")
	}
	ep := a.epoch
	if a.state == StateSuspended || a.state == StateResuming {
		// A suspended sandbox cannot send; a poll arriving now comes from the
		// resumed process and belongs to the next epoch.
		ep = a.epoch + 1
	}
	w := &waiter{epoch: ep, ch: make(chan *workflowservice.PollWorkflowTaskQueueResponse, 1)}
	a.waiters = append(a.waiters, w)
	a.opts.Metrics.heldPolls(+1)
	a.dispatchLocked()
	a.mu.Unlock()

	timer := time.NewTimer(a.opts.WorkerPollTimeout)
	defer timer.Stop()
	select {
	case resp := <-w.ch:
		return orEmpty(resp), nil
	case <-ctx.Done():
		if resp := a.abandon(w); resp != nil {
			// A task was handed to this poll just as the caller went away.
			// Put it back at the head of the inbox.
			a.requeue(resp)
		}
		return nil, ctx.Err()
	case <-timer.C:
		return orEmpty(a.abandon(w)), nil
	}
}

func orEmpty(r *workflowservice.PollWorkflowTaskQueueResponse) *workflowservice.PollWorkflowTaskQueueResponse {
	if r == nil {
		return &workflowservice.PollWorkflowTaskQueueResponse{}
	}
	return r
}

// abandon removes w; if a response was already handed to it, returns it.
func (a *Agent) abandon(w *waiter) *workflowservice.PollWorkflowTaskQueueResponse {
	a.mu.Lock()
	defer a.mu.Unlock()
	for i, x := range a.waiters {
		if x == w {
			a.waiters = append(a.waiters[:i], a.waiters[i+1:]...)
			a.opts.Metrics.heldPolls(-1)
			return nil
		}
	}
	select {
	case r := <-w.ch:
		return r
	default:
		return nil
	}
}

func (a *Agent) requeue(resp *workflowservice.PollWorkflowTaskQueueResponse) {
	a.mu.Lock()
	defer a.mu.Unlock()
	key := string(resp.GetTaskToken())
	ot, ok := a.outstanding[key]
	if !ok {
		return
	}
	delete(a.outstanding, key)
	a.inbox = append([]*task{{resp: resp, receivedAt: a.opts.Now(), deadline: ot.deadline, receivedWhile: a.state}}, a.inbox...)
	a.opts.Metrics.inbox(+1)
	a.dispatchLocked()
}

// flushLocked answers (empty) and removes every held poll that pred selects.
func (a *Agent) flushLocked(pred func(*waiter) bool) {
	kept := a.waiters[:0]
	for _, w := range a.waiters {
		if pred(w) {
			w.ch <- nil
			a.opts.Metrics.heldPolls(-1)
		} else {
			kept = append(kept, w)
		}
	}
	a.waiters = kept
}

// dispatchLocked hands inbox tasks to current-epoch polls while awake.
func (a *Agent) dispatchLocked() {
	a.dropExpiredLocked()
	if a.state != StateAwake || a.stopped {
		return
	}
	for len(a.inbox) > 0 {
		wi := -1
		for i, w := range a.waiters {
			if w.epoch == a.epoch {
				wi = i
				break
			}
		}
		if wi < 0 {
			return
		}
		w := a.waiters[wi]
		a.waiters = append(a.waiters[:wi], a.waiters[wi+1:]...)
		a.opts.Metrics.heldPolls(-1)
		t := a.inbox[0]
		a.inbox = a.inbox[1:]
		a.opts.Metrics.inbox(-1)
		a.markOutstandingLocked(t.resp, t.deadline)
		a.opts.Metrics.taskToWorker(t.receivedWhile, a.opts.Now().Sub(t.receivedAt))
		w.ch <- t.resp
	}
}

func (a *Agent) markOutstandingLocked(resp *workflowservice.PollWorkflowTaskQueueResponse, deadline time.Time) {
	a.outstanding[string(resp.GetTaskToken())] = outstandingTask{
		deadline:     deadline,
		query:        resp.GetQuery() != nil,
		workflowType: resp.GetWorkflowType().GetName(),
		workflowID:   resp.GetWorkflowExecution().GetWorkflowId(),
		runID:        resp.GetWorkflowExecution().GetRunId(),
	}
	now := a.opts.Now()
	a.lastActivity = now
	a.lastTaskAt = now
	a.counters.TasksDelivered++
}

func (a *Agent) dropExpiredLocked() {
	now := a.opts.Now()
	kept := a.inbox[:0]
	for _, t := range a.inbox {
		if now.After(t.deadline) {
			a.counters.TasksExpired++
			a.opts.Metrics.tasksExpired.Inc()
			a.opts.Metrics.inbox(-1)
			a.log.Warn("dropping expired task from inbox", "workflow_id", t.resp.GetWorkflowExecution().GetWorkflowId(), "age", now.Sub(t.receivedAt))
			continue
		}
		kept = append(kept, t)
	}
	a.inbox = kept
	for k, ot := range a.outstanding {
		if now.After(ot.deadline) {
			// The worker never answered; the task timed out upstream.
			delete(a.outstanding, k)
		}
	}
}

// OnRespondCompleted is called after a RespondWorkflowTaskCompleted from the
// worker succeeded upstream.
func (a *Agent) OnRespondCompleted(req *workflowservice.RespondWorkflowTaskCompletedRequest, resp *workflowservice.RespondWorkflowTaskCompletedResponse) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.outstanding, string(req.GetTaskToken()))
	a.lastActivity = a.opts.Now()
	if name := req.GetStickyAttributes().GetWorkerTaskQueue().GetName(); name != "" {
		a.setStickyLocked(name)
	}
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
	if nt := resp.GetWorkflowTask(); len(nt.GetTaskToken()) > 0 {
		// return_new_workflow_task / force_create: handed back inline.
		a.markOutstandingLocked(nt, a.opts.Now().Add(a.taskTimeout()))
		a.trackWorkflowLocked(nt)
	}
	a.kickLifecycle()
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

// OnRespondFailed is called after RespondWorkflowTaskFailed succeeded.
func (a *Agent) OnRespondFailed(token []byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.outstanding, string(token))
	a.lastActivity = a.opts.Now()
	a.kickLifecycle()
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
	a.lastActivity = a.opts.Now()
	a.kickLifecycle()
}

// OnShutdownWorker drops the sticky poll loop of a worker that shut down.
func (a *Agent) OnShutdownWorker(sticky string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if sticky != "" && sticky == a.stickyName {
		if a.stickyCancel != nil {
			a.stickyCancel()
		}
		a.stickyName, a.stickyCancel = "", nil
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

func (a *Agent) setStickyLocked(name string) {
	if name == "" || name == a.stickyName || a.stopped {
		return
	}
	if a.stickyCancel != nil {
		a.stickyCancel()
		a.counters.StickyQueueSwaps++
		a.log.Info("sticky queue changed (new worker process)", "old", a.stickyName, "new", name)
	}
	ctx, cancel := context.WithCancel(a.ctx)
	a.stickyName, a.stickyCancel = name, cancel
	a.wg.Add(1)
	go a.pollLoop(ctx, enums.TASK_QUEUE_KIND_STICKY, name)
}

// ---------------------------------------------------------------------------
// Upstream side

func (a *Agent) buildPoll(kind enums.TaskQueueKind, name string) *workflowservice.PollWorkflowTaskQueueRequest {
	a.mu.Lock()
	defer a.mu.Unlock()
	var req *workflowservice.PollWorkflowTaskQueueRequest
	if a.lastPoll != nil {
		req = proto.Clone(a.lastPoll).(*workflowservice.PollWorkflowTaskQueueRequest)
	} else {
		req = &workflowservice.PollWorkflowTaskQueueRequest{Identity: "temporal-proxy/" + a.reg.AgentID}
	}
	req.Namespace = a.reg.Namespace
	req.TaskQueue = &taskqueuepb.TaskQueue{Name: name, Kind: kind}
	if kind == enums.TASK_QUEUE_KIND_STICKY {
		req.TaskQueue.NormalName = a.reg.TaskQueue
	}
	return req
}

func (a *Agent) pollLoop(ctx context.Context, kind enums.TaskQueueKind, name string) {
	defer a.wg.Done()
	backoff := 100 * time.Millisecond
	for ctx.Err() == nil {
		req := a.buildPoll(kind, name)
		pctx, cancel := context.WithTimeout(ctx, a.opts.UpstreamPollTimeout)
		a.opts.Metrics.upstreamPolls.Inc()
		resp, err := a.opts.Upstream.PollWorkflowTaskQueue(pctx, req)
		a.opts.Metrics.upstreamPolls.Dec()
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if status.Code(err) != codes.DeadlineExceeded {
				a.log.Warn("upstream poll failed", "kind", kind.String(), "error", err)
				a.opts.Metrics.upstreamPollErrors.Inc()
				select {
				case <-ctx.Done():
					return
				case <-time.After(backoff):
				}
				backoff = min(backoff*2, 10*time.Second)
			}
			continue
		}
		backoff = 100 * time.Millisecond
		if len(resp.GetTaskToken()) == 0 {
			continue
		}
		a.onUpstreamTask(ctx, resp, kind)
	}
}

func (a *Agent) onUpstreamTask(ctx context.Context, resp *workflowservice.PollWorkflowTaskQueueResponse, kind enums.TaskQueueKind) {
	now := a.opts.Now()
	reg := a.Registration()
	if a.opts.Tokens != nil {
		if err := a.opts.Tokens.Put(ctx, resp.GetTaskToken(), tokencache.Entry{Namespace: reg.Namespace, TaskQueue: reg.TaskQueue}); err != nil {
			a.log.Error("token cache put failed; task will time out", "error", err)
			return
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.stopped {
		return
	}
	a.counters.TasksReceived++
	a.trackWorkflowLocked(resp)
	a.inbox = append(a.inbox, &task{
		resp:          resp,
		kind:          kind,
		receivedAt:    now,
		deadline:      now.Add(a.taskTimeout()),
		receivedWhile: a.state,
	})
	a.opts.Metrics.inbox(+1)
	a.dispatchLocked()
	if a.state != StateAwake {
		a.kickLifecycle()
	}
}

// ---------------------------------------------------------------------------
// Lifecycle (wake/idle)

func (a *Agent) lifecycleLoop() {
	defer a.wg.Done()
	t := time.NewTicker(a.opts.Tick)
	defer t.Stop()
	for {
		select {
		case <-a.ctx.Done():
			return
		case <-t.C:
		case <-a.kick:
		}
		a.step()
	}
}

// step runs one round of the state machine. Exported for tests via Step.
func (a *Agent) step() {
	a.mu.Lock()
	if a.stopped {
		a.mu.Unlock()
		return
	}
	a.dropExpiredLocked()
	now := a.opts.Now()
	switch a.state {
	case StateAwake:
		a.dispatchLocked()
		if len(a.outstanding) == 0 && len(a.inbox) == 0 && !now.Before(a.suspendAfter) &&
			now.Sub(a.lastActivity) >= a.idleTimeout() {
			a.suspendLocked(ReasonIdle) // returns with mu held
		} else if a.workerSilentLocked(now) {
			// A live worker always has a poll in flight; one that has sent
			// none for this long while work waits is gone (its sandbox died).
			// Suspend and resume it: the provider replaces a crashed sandbox,
			// and the inbox makes the next step resume it.
			a.counters.SilentWorkerCycles++
			a.opts.Metrics.silentWorkerCycles.Inc()
			a.log.Warn("worker silent with work waiting; cycling the sandbox",
				"inbox", len(a.inbox), "last_worker_poll", a.lastWorkerPoll, "awake_since", a.lastStateEnter)
			a.suspendLocked(ReasonSilentWorker) // returns with mu held
		}
	case StateSuspended:
		if len(a.inbox) > 0 && !now.Before(a.resumeAfter) {
			a.resumeLocked()
		}
	}
	a.mu.Unlock()
}

// workerSilentLocked: awake, work in the inbox, no poll held, and no worker
// poll since the later of entering AWAKE and the last one, for
// WorkerSilentTimeout. Not while a failed suspend is backing off.
func (a *Agent) workerSilentLocked(now time.Time) bool {
	if len(a.inbox) == 0 || len(a.waiters) > 0 || now.Before(a.suspendAfter) {
		return false
	}
	since := a.lastStateEnter
	if a.lastWorkerPoll.After(since) {
		since = a.lastWorkerPoll
	}
	return now.Sub(since) >= a.opts.WorkerSilentTimeout
}

// suspendLocked: AWAKE → SUSPENDING → SUSPENDED | AWAKE. Called and returns
// with mu held; releases it around the lifecycle call.
func (a *Agent) suspendLocked(reason string) {
	a.setStateLocked(StateSuspending)
	// Nothing may be in flight to the worker while it is frozen.
	a.flushLocked(func(*waiter) bool { return true })
	// Retries inside callLifecycle reuse the id (the update may have landed);
	// a later attempt gets a new id, because Temporal returns a completed
	// update's cached outcome for a reused id.
	a.lifecycleSeq++
	updateID := fmt.Sprintf("proxy-suspend-%s-%d-%d", a.reg.AgentID, a.epoch, a.lifecycleSeq)
	target, lreq := a.reg.Lifecycle, LifecycleRequest{AgentID: a.reg.AgentID, Reason: reason}
	a.mu.Unlock()

	start := a.opts.Now()
	err := a.callLifecycle(a.opts.Lifecycle.Suspend, target, updateID, lreq)

	a.mu.Lock()
	if a.stopped {
		return
	}
	if err != nil {
		a.counters.SuspendFailures++
		a.opts.Metrics.suspendFailures.Inc()
		a.log.Error("suspend failed; staying awake", "error", err, "retry_after", a.opts.SuspendFailBackoff)
		a.suspendAfter = a.opts.Now().Add(a.opts.SuspendFailBackoff)
		a.lastActivity = a.opts.Now()
		a.setStateLocked(StateAwake)
		a.dispatchLocked()
		return
	}
	a.counters.Suspends++
	a.opts.Metrics.suspends.Inc()
	a.opts.Metrics.suspendLatency.Observe(a.opts.Now().Sub(start).Seconds())
	a.setStateLocked(StateSuspended)
	a.dropExpiredLocked()
	if len(a.inbox) > 0 {
		// A task arrived while suspending: finish the suspend, then resume.
		a.resumeLocked()
	}
}

// resumeLocked: SUSPENDED → RESUMING → AWAKE | SUSPENDED. mu held on entry and exit.
func (a *Agent) resumeLocked() {
	a.setStateLocked(StateResuming)
	a.lifecycleSeq++
	updateID := fmt.Sprintf("proxy-resume-%s-%d-%d", a.reg.AgentID, a.epoch+1, a.lifecycleSeq)
	target, lreq := a.reg.Lifecycle, LifecycleRequest{AgentID: a.reg.AgentID, Reason: ReasonWork}
	a.mu.Unlock()

	start := a.opts.Now()
	err := a.callLifecycle(a.opts.Lifecycle.Resume, target, updateID, lreq)

	a.mu.Lock()
	if a.stopped {
		return
	}
	if err != nil {
		a.counters.ResumeFailures++
		a.resumeFailRun++
		a.opts.Metrics.resumeFailures.Inc()
		backoff := min(time.Duration(1<<min(a.resumeFailRun, 6))*250*time.Millisecond, 10*time.Second)
		a.resumeAfter = a.opts.Now().Add(backoff)
		if a.resumeFailRun > 3 {
			a.log.Error("ALERT: repeated resume failures", "consecutive", a.resumeFailRun, "error", err)
		} else {
			a.log.Warn("resume failed; will retry", "error", err, "backoff", backoff)
		}
		a.setStateLocked(StateSuspended)
		a.dropExpiredLocked()
		return
	}
	a.resumeFailRun = 0
	a.epoch++
	a.counters.Wakes++
	a.opts.Metrics.wakes.Inc()
	a.opts.Metrics.resumeLatency.Observe(a.opts.Now().Sub(start).Seconds())
	cur := a.epoch
	// Polls from before the freeze may sit on dead connections.
	a.flushLocked(func(w *waiter) bool { return w.epoch < cur })
	a.lastActivity = a.opts.Now()
	a.setStateLocked(StateAwake)
	a.dispatchLocked()
}

// callLifecycle retries retryable errors within LifecycleCallTimeout.
func (a *Agent) callLifecycle(fn func(context.Context, LifecycleTarget, string, LifecycleRequest) error, target LifecycleTarget, updateID string, req LifecycleRequest) error {
	ctx, cancel := context.WithTimeout(a.ctx, a.opts.LifecycleCallTimeout)
	defer cancel()
	backoff := 200 * time.Millisecond
	for {
		err := fn(ctx, target, updateID, req)
		if err == nil || errors.Is(err, ErrNonRetryable) || ctx.Err() != nil {
			return err
		}
		a.log.Warn("lifecycle call failed; retrying", "update_id", updateID, "error", err)
		select {
		case <-ctx.Done():
			return err
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 5*time.Second)
	}
}

// Step runs one state-machine round synchronously (tests).
func (a *Agent) Step() { a.step() }
