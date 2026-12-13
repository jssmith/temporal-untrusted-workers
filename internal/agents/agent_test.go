package agents

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	commonpb "go.temporal.io/api/common/v1"
	enums "go.temporal.io/api/enums/v1"
	querypb "go.temporal.io/api/query/v1"
	taskqueuepb "go.temporal.io/api/taskqueue/v1"
	"go.temporal.io/api/workflowservice/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/02strich/temporal-untrusted-workers/internal/tokencache"
)

// ---- fakes -----------------------------------------------------------------

type fakeUpstream struct {
	mu     sync.Mutex
	queues map[string]chan *workflowservice.PollWorkflowTaskQueueResponse
	active map[string]int
	reqs   []*workflowservice.PollWorkflowTaskQueueRequest
	n      atomic.Int64
}

func newFakeUpstream() *fakeUpstream {
	return &fakeUpstream{queues: map[string]chan *workflowservice.PollWorkflowTaskQueueResponse{}, active: map[string]int{}}
}

func (f *fakeUpstream) q(name string) chan *workflowservice.PollWorkflowTaskQueueResponse {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.queues[name]
	if !ok {
		c = make(chan *workflowservice.PollWorkflowTaskQueueResponse, 100)
		f.queues[name] = c
	}
	return c
}

func (f *fakeUpstream) PollWorkflowTaskQueue(ctx context.Context, req *workflowservice.PollWorkflowTaskQueueRequest, _ ...grpc.CallOption) (*workflowservice.PollWorkflowTaskQueueResponse, error) {
	name := req.GetTaskQueue().GetName()
	f.mu.Lock()
	f.active[name]++
	f.reqs = append(f.reqs, req)
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		f.active[name]--
		f.mu.Unlock()
	}()
	select {
	case r := <-f.q(name):
		return r, nil
	case <-ctx.Done():
		return nil, status.Error(codes.DeadlineExceeded, "ctx done")
	}
}

func (f *fakeUpstream) activePolls(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.active[name]
}

func (f *fakeUpstream) push(name, wf string, query bool) []byte {
	tok := []byte(fmt.Sprintf("tok-%s-%d", wf, f.n.Add(1)))
	r := &workflowservice.PollWorkflowTaskQueueResponse{
		TaskToken:         tok,
		WorkflowExecution: &commonpb.WorkflowExecution{WorkflowId: wf, RunId: "run"},
		WorkflowType:      &commonpb.WorkflowType{Name: "GeneratedAgentWorkflow"},
	}
	if query {
		r.Query = &querypb.WorkflowQuery{QueryType: "q"}
	}
	f.q(name) <- r
	return tok
}

type fakeLifecycle struct {
	mu           sync.Mutex
	calls        []string
	suspendErrs  []error
	resumeErrs   []error
	suspendGate  chan struct{} // if non-nil, Suspend blocks until closed
	resumeGate   chan struct{}
	resumeCtxErr chan error
	targets      []LifecycleTarget
	reasons      []string
	state        SandboxState // State's answer (default suspended)
}

func (l *fakeLifecycle) note(t LifecycleTarget, req LifecycleRequest) {
	l.mu.Lock()
	l.targets = append(l.targets, t)
	l.reasons = append(l.reasons, req.Reason)
	l.mu.Unlock()
}

func (l *fakeLifecycle) Reasons() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.reasons...)
}

func (l *fakeLifecycle) record(c string) {
	l.mu.Lock()
	l.calls = append(l.calls, c)
	l.mu.Unlock()
}

func (l *fakeLifecycle) Calls() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.calls...)
}

func (l *fakeLifecycle) next(errs *[]error) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(*errs) == 0 {
		return nil
	}
	e := (*errs)[0]
	*errs = (*errs)[1:]
	return e
}

func (l *fakeLifecycle) Suspend(ctx context.Context, t LifecycleTarget, updateID string, req LifecycleRequest) error {
	l.note(t, req)
	l.record("suspend:" + updateID)
	if l.suspendGate != nil {
		select {
		case <-l.suspendGate:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return l.next(&l.suspendErrs)
}

func (l *fakeLifecycle) Resume(ctx context.Context, t LifecycleTarget, updateID string, req LifecycleRequest) error {
	l.note(t, req)
	l.record("resume:" + updateID)
	if l.resumeGate != nil {
		select {
		case <-l.resumeGate:
		case <-ctx.Done():
			if l.resumeCtxErr != nil {
				l.resumeCtxErr <- ctx.Err()
			}
			return ctx.Err()
		}
	}
	return l.next(&l.resumeErrs)
}

func (l *fakeLifecycle) State(ctx context.Context, t LifecycleTarget) (SandboxState, error) {
	if l.state != "" {
		return l.state, nil
	}
	return SandboxSuspended, nil
}

// ---- helpers ---------------------------------------------------------------

const q = "sandbox-q1"

func testReg() *Registration {
	return &Registration{
		AgentID: "a1", StaticKeyHash: HashKey("k1"), Namespace: "default", TaskQueue: q,
		Lifecycle: LifecycleTarget{WorkflowID: "sbx-1"}, AgentWorkflowID: "agent-a1", AllowedNexusEndpoints: []string{"human"},
		IdleTimeout: 80 * time.Millisecond, WorkflowTaskTimeout: 5 * time.Second,
	}
}

func setup(t *testing.T, lc *fakeLifecycle) (*Registry, *Agent, *fakeUpstream) {
	t.Helper()
	up := newFakeUpstream()
	r := NewRegistry(NewMemStore(), Options{
		Upstream: up, Lifecycle: lc, Tokens: tokencache.New(time.Minute, 1000),
		WorkerPollTimeout: 2 * time.Second, Tick: 10 * time.Millisecond,
		SuspendFailBackoff: 300 * time.Millisecond,
	})
	if _, err := r.Register(testReg()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	return r, r.Get("a1"), up
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", what)
}

func pollReq(kind enums.TaskQueueKind, name string) *workflowservice.PollWorkflowTaskQueueRequest {
	tq := &taskqueuepb.TaskQueue{Name: name, Kind: kind}
	if kind == enums.TASK_QUEUE_KIND_STICKY {
		tq.NormalName = q
	}
	return &workflowservice.PollWorkflowTaskQueueRequest{Namespace: "default", TaskQueue: tq, Identity: "worker-1"}
}

type pollResult struct {
	resp *workflowservice.PollWorkflowTaskQueueResponse
	err  error
}

func pollAsync(a *Agent) <-chan pollResult {
	ch := make(chan pollResult, 1)
	go func() {
		r, err := a.Poll(context.Background(), pollReq(enums.TASK_QUEUE_KIND_NORMAL, q))
		ch <- pollResult{r, err}
	}()
	return ch
}

func recv(t *testing.T, ch <-chan pollResult) pollResult {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(5 * time.Second):
		t.Fatal("poll did not return")
	}
	return pollResult{}
}

func complete(a *Agent, tok []byte) {
	a.OnRespondCompleted(&workflowservice.RespondWorkflowTaskCompletedRequest{TaskToken: tok}, &workflowservice.RespondWorkflowTaskCompletedResponse{})
}

// ---- tests -----------------------------------------------------------------

func TestAwakeDeliveryAndOutstanding(t *testing.T) {
	lc := &fakeLifecycle{suspendGate: make(chan struct{})} // never finish suspending
	_, a, up := setup(t, lc)
	p := pollAsync(a)
	tok := up.push(q, "agent-a1", false)
	r := recv(t, p)
	if string(r.resp.GetTaskToken()) != string(tok) {
		t.Fatalf("got %q want %q", r.resp.GetTaskToken(), tok)
	}
	if info := a.Info(); info.Outstanding != 1 || info.Counters.TasksDelivered != 1 {
		t.Fatalf("info %+v", info)
	}
	// While a task is outstanding the agent must not suspend.
	time.Sleep(200 * time.Millisecond)
	if len(lc.Calls()) != 0 {
		t.Fatalf("suspended with an outstanding task: %v", lc.Calls())
	}
	complete(a, tok)
	if a.Info().Outstanding != 0 {
		t.Fatal("outstanding not cleared")
	}
	eventually(t, "suspend called", func() bool { return len(lc.Calls()) == 1 })
}

func TestIdleSuspendFlushesHeldPolls(t *testing.T) {
	lc := &fakeLifecycle{}
	_, a, _ := setup(t, lc)
	p := pollAsync(a)
	r := recv(t, p) // flushed at SUSPENDING entry
	if r.err != nil || len(r.resp.GetTaskToken()) != 0 {
		t.Fatalf("want empty answer, got %+v", r)
	}
	eventually(t, "suspended", func() bool { return a.State() == StateSuspended })
	if c := lc.Calls(); len(c) != 1 || c[0] != "suspend:proxy-suspend-a1-0-1" {
		t.Fatalf("calls %v", c)
	}
}

func TestWakeOnTaskThenDeliverToNewEpochPoll(t *testing.T) {
	lc := &fakeLifecycle{}
	_, a, up := setup(t, lc)
	eventually(t, "suspended", func() bool { return a.State() == StateSuspended })
	tok := up.push(q, "agent-a1", false)
	eventually(t, "awake", func() bool { return a.State() == StateAwake })
	if a.Info().Epoch != 1 {
		t.Fatalf("epoch %d", a.Info().Epoch)
	}
	r := recv(t, pollAsync(a))
	if string(r.resp.GetTaskToken()) != string(tok) {
		t.Fatalf("got %q", r.resp.GetTaskToken())
	}
	if c := lc.Calls(); c[1] != "resume:proxy-resume-a1-1-2" {
		t.Fatalf("calls %v", c)
	}
	if a.Info().Counters.Wakes != 1 {
		t.Fatal("wake not counted")
	}
}

func TestTaskArrivesDuringSuspending(t *testing.T) {
	gate := make(chan struct{})
	lc := &fakeLifecycle{suspendGate: gate}
	_, a, up := setup(t, lc)
	eventually(t, "suspending", func() bool { return a.State() == StateSuspending })
	tok := up.push(q, "agent-a1", false)
	// A poll arriving while suspending is held and gets no task.
	p := pollAsync(a)
	time.Sleep(50 * time.Millisecond)
	select {
	case r := <-p:
		t.Fatalf("poll answered during suspending: %+v", r)
	default:
	}
	close(gate)
	eventually(t, "awake after resume", func() bool { return a.State() == StateAwake })
	// The suspending-era poll belonged to epoch 0 and is flushed empty.
	r := recv(t, p)
	if len(r.resp.GetTaskToken()) != 0 {
		t.Fatal("old-epoch poll got a task")
	}
	r = recv(t, pollAsync(a))
	if string(r.resp.GetTaskToken()) != string(tok) {
		t.Fatalf("new poll got %q", r.resp.GetTaskToken())
	}
	c := lc.Calls()
	if len(c) != 2 || c[0] != "suspend:proxy-suspend-a1-0-1" || c[1] != "resume:proxy-resume-a1-1-2" {
		t.Fatalf("calls %v", c)
	}
}

func TestResumeFailureRetries(t *testing.T) {
	lc := &fakeLifecycle{resumeErrs: []error{fmt.Errorf("x: %w", ErrNonRetryable), fmt.Errorf("y: %w", ErrNonRetryable)}}
	_, a, up := setup(t, lc)
	eventually(t, "suspended", func() bool { return a.State() == StateSuspended })
	up.push(q, "agent-a1", false)
	eventually(t, "awake", func() bool { return a.State() == StateAwake })
	if n := a.Info().Counters.ResumeFailures; n != 2 {
		t.Fatalf("resume failures %d", n)
	}
	// Each new attempt gets a new update id (a reused id would return the
	// cached failed outcome).
	want := []string{"suspend:proxy-suspend-a1-0-1", "resume:proxy-resume-a1-1-2", "resume:proxy-resume-a1-1-3", "resume:proxy-resume-a1-1-4"}
	if fmt.Sprint(lc.Calls()) != fmt.Sprint(want) {
		t.Fatalf("calls %v", lc.Calls())
	}
}

func TestSuspendFailureStaysAwakeWithBackoff(t *testing.T) {
	lc := &fakeLifecycle{suspendErrs: []error{fmt.Errorf("boom: %w", ErrNonRetryable)}}
	_, a, _ := setup(t, lc)
	eventually(t, "suspend attempted", func() bool { return len(lc.Calls()) >= 1 })
	eventually(t, "awake", func() bool { return a.State() == StateAwake })
	time.Sleep(150 * time.Millisecond) // < backoff (300ms)
	if len(lc.Calls()) != 1 {
		t.Fatalf("retried before backoff: %v", lc.Calls())
	}
	eventually(t, "suspended after backoff", func() bool { return a.State() == StateSuspended })
}

func TestDeregisterWhileResuming(t *testing.T) {
	lc := &fakeLifecycle{resumeGate: make(chan struct{}), resumeCtxErr: make(chan error, 1)}
	r, a, up := setup(t, lc)
	eventually(t, "suspended", func() bool { return a.State() == StateSuspended })
	up.push(q, "agent-a1", false)
	eventually(t, "resuming", func() bool { return a.State() == StateResuming })
	done := make(chan struct{})
	go func() { r.Deregister("a1"); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("deregister hung")
	}
	select {
	case err := <-lc.resumeCtxErr:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("resume ctx err %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("resume call not canceled")
	}
	if r.Get("a1") != nil || up.activePolls(q) != 0 {
		t.Fatal("agent state left behind")
	}
}

func TestStickyQueueChange(t *testing.T) {
	lc := &fakeLifecycle{suspendGate: make(chan struct{})}
	_, a, up := setup(t, lc)
	p := pollAsync(a)
	tok := up.push(q, "agent-a1", false)
	recv(t, p)
	a.OnRespondCompleted(&workflowservice.RespondWorkflowTaskCompletedRequest{
		TaskToken:        tok,
		StickyAttributes: &taskqueuepb.StickyExecutionAttributes{WorkerTaskQueue: &taskqueuepb.TaskQueue{Name: "sticky-A", Kind: enums.TASK_QUEUE_KIND_STICKY}},
	}, &workflowservice.RespondWorkflowTaskCompletedResponse{})
	eventually(t, "sticky A polled", func() bool { return up.activePolls("sticky-A") == 1 })
	// A sticky task is delivered to the worker's sticky poll.
	ps := make(chan pollResult, 1)
	go func() {
		r, err := a.Poll(context.Background(), pollReq(enums.TASK_QUEUE_KIND_STICKY, "sticky-A"))
		ps <- pollResult{r, err}
	}()
	stok := up.push("sticky-A", "agent-a1", false)
	if r := recv(t, ps); string(r.resp.GetTaskToken()) != string(stok) {
		t.Fatalf("sticky task not delivered: %+v", r)
	}
	// New worker process: a poll on a new sticky queue replaces the old loop.
	go a.Poll(context.Background(), pollReq(enums.TASK_QUEUE_KIND_STICKY, "sticky-B"))
	eventually(t, "sticky B polled, A dropped", func() bool {
		return up.activePolls("sticky-B") == 1 && up.activePolls("sticky-A") == 0
	})
	if a.Info().StickyQueue != "sticky-B" || a.Info().Counters.StickyQueueSwaps != 1 {
		t.Fatalf("info %+v", a.Info())
	}
}

func TestUpstreamPollCopiesWorkerPollFields(t *testing.T) {
	lc := &fakeLifecycle{suspendGate: make(chan struct{})}
	_, a, up := setup(t, lc)
	eventually(t, "first upstream poll", func() bool { return up.activePolls(q) == 1 })
	pollAsync(a)
	eventually(t, "worker poll held", func() bool { return a.Info().HeldPolls == 1 })
	tok := up.push(q, "agent-a1", false) // completes the first upstream poll
	_ = tok
	eventually(t, "second upstream poll carries worker identity", func() bool {
		up.mu.Lock()
		defer up.mu.Unlock()
		for _, r := range up.reqs {
			if r.GetIdentity() == "worker-1" {
				return true
			}
		}
		return false
	})
	up.mu.Lock()
	first := up.reqs[0]
	up.mu.Unlock()
	if first.GetIdentity() != "temporal-proxy/a1" {
		t.Fatalf("default identity %q", first.GetIdentity())
	}
}

func TestQueryTaskWakesAndCompletesOnQueryResponse(t *testing.T) {
	lc := &fakeLifecycle{}
	_, a, up := setup(t, lc)
	eventually(t, "suspended", func() bool { return a.State() == StateSuspended })
	tok := up.push(q, "agent-a1", true)
	eventually(t, "awake", func() bool { return a.State() == StateAwake })
	r := recv(t, pollAsync(a))
	if r.resp.GetQuery() == nil {
		t.Fatal("not a query task")
	}
	if a.Info().Outstanding != 1 {
		t.Fatal("query task not outstanding")
	}
	a.OnQueryCompleted(tok)
	if a.Info().Outstanding != 0 {
		t.Fatal("query task still outstanding")
	}
	// A query counts as activity, then the agent goes idle again.
	eventually(t, "suspended again", func() bool { return a.State() == StateSuspended && len(lc.Calls()) == 3 })
}

func TestExpiredInboxTaskDropped(t *testing.T) {
	lc := &fakeLifecycle{resumeGate: make(chan struct{})}
	up := newFakeUpstream()
	r := NewRegistry(NewMemStore(), Options{Upstream: up, Lifecycle: lc, Tick: 10 * time.Millisecond, LifecycleCallTimeout: 100 * time.Millisecond})
	reg := testReg()
	reg.WorkflowTaskTimeout = 150 * time.Millisecond
	r.Register(reg)
	defer r.Close()
	a := r.Get("a1")
	eventually(t, "suspended", func() bool { return a.State() == StateSuspended })
	up.push(q, "agent-a1", false)
	eventually(t, "expired", func() bool { return a.Info().Counters.TasksExpired == 1 })
	if a.Info().InboxDepth != 0 {
		t.Fatal("inbox not empty")
	}
}

func TestRegisterIdempotentAndConflict(t *testing.T) {
	r, _, _ := setup(t, &fakeLifecycle{suspendGate: make(chan struct{})})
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
}

func TestRestoreFromStore(t *testing.T) {
	store := NewMemStore()
	store.Put(testReg())
	lc := &fakeLifecycle{}
	r := NewRegistry(store, Options{Upstream: newFakeUpstream(), Lifecycle: lc, Tick: time.Hour})
	if err := r.Restore(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if a := r.Get("a1"); a == nil || a.State() != StateSuspended {
		t.Fatalf("restored agent %+v", a)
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
	s.Put(testReg())
	l, _ := s.List()
	if len(l) != 1 || l[0].AgentID != "a1" || l[0].IdleTimeout != 80*time.Millisecond {
		t.Fatalf("list %+v", l)
	}
	s.Delete("a1")
	if l, _ := s.List(); len(l) != 0 {
		t.Fatal("not deleted")
	}
}

// A sandbox that dies while awake (a Substrate actor CRASHED with its node)
// never polls again; work waiting for it must not wait forever. After
// WorkerSilentTimeout the proxy suspends and resumes it (the provider replaces
// a crashed actor on that suspend), and the resumed worker gets the task.
func TestSilentWorkerWithWorkWaitingIsCycled(t *testing.T) {
	lc := &fakeLifecycle{}
	up := newFakeUpstream()
	r := NewRegistry(NewMemStore(), Options{
		Upstream: up, Lifecycle: lc, Tokens: tokencache.New(time.Minute, 1000),
		WorkerPollTimeout: 2 * time.Second, Tick: 10 * time.Millisecond,
		WorkerSilentTimeout: 300 * time.Millisecond,
	})
	if _, err := r.Register(testReg()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	a := r.Get("a1")
	eventually(t, "idle suspend", func() bool { return a.State() == StateSuspended })
	tok := up.push(q, "agent-a1", false)
	eventually(t, "woken", func() bool { return a.State() == StateAwake })
	// The resumed worker never polls (its sandbox died).
	time.Sleep(150 * time.Millisecond)
	if a.Info().Counters.SilentWorkerCycles != 0 {
		t.Fatal("cycled before WorkerSilentTimeout")
	}
	eventually(t, "cycled", func() bool { return a.Info().Counters.SilentWorkerCycles == 1 })
	if r := lc.Reasons(); len(r) < 3 || r[0] != ReasonIdle || r[1] != ReasonWork || r[2] != ReasonSilentWorker {
		t.Fatalf("lifecycle reasons %v", r)
	}
	eventually(t, "resumed again", func() bool {
		c := lc.Calls()
		return len(c) == 4 && strings.HasPrefix(c[2], "suspend:") && strings.HasPrefix(c[3], "resume:") && a.State() == StateAwake
	})
	res := recv(t, pollAsync(a))
	if string(res.resp.GetTaskToken()) != string(tok) {
		t.Fatalf("got %q", res.resp.GetTaskToken())
	}
	complete(a, tok)
	if n := a.Info().Counters.SilentWorkerCycles; n != 1 {
		t.Fatalf("cycles %d", n)
	}
}

func TestSubjectIdentity(t *testing.T) {
	r := NewRegistry(NewMemStore(), Options{Upstream: newFakeUpstream(), Lifecycle: &fakeLifecycle{}, Tick: time.Hour})
	reg := testReg()
	reg.StaticKeyHash, reg.Subject = "", "actor/ns/sandbox-1"
	if _, err := r.Register(reg); err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if id, ok := r.AuthenticateSubject("actor/ns/sandbox-1"); !ok || id.AgentID != "a1" {
		t.Fatalf("subject identity %+v %v", id, ok)
	}
	if _, ok := r.AuthenticateSubject("actor/ns/other"); ok {
		t.Fatal("unknown subject accepted")
	}
}
