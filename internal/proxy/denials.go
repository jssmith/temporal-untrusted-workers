package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	commandpb "go.temporal.io/api/command/v1"
	commonpb "go.temporal.io/api/common/v1"
	enums "go.temporal.io/api/enums/v1"
	failurepb "go.temporal.io/api/failure/v1"
	taskqueuepb "go.temporal.io/api/taskqueue/v1"
	"go.temporal.io/api/workflowservice/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"
)

const (
	// PolicyDeniedType is the ApplicationFailure type a denied activity call
	// fails with.
	PolicyDeniedType = "PolicyDenied"
	// DenialHeader is the header field of a rewritten ScheduleActivityTask
	// command that carries the Denial, as a json/plain payload.
	DenialHeader = "temporal-proxy-policy-denial"
	// denialsIdentity is the worker identity the proxy polls the denial
	// queue with.
	denialsIdentity = "temporal-proxy/policy-denials"
	// denialScheduleToClose bounds a rewritten activity that is never
	// picked up (the proxy is down), so the workflow still sees a failure.
	denialScheduleToClose = 10 * time.Minute
	// pollTimeout bounds one long poll of the denial queue.
	pollTimeout = 70 * time.Second
)

// Denial is what a workflow learns about a denied tool call: the details of
// its PolicyDenied failure.
type Denial struct {
	Tool       string `json:"tool"`
	Target     string `json:"target"`
	Verdict    string `json:"verdict"`
	DecidedBy  string `json:"decided_by"`
	Rule       string `json:"rule"`
	Message    string `json:"message"`
	PolicyHash string `json:"policy_hash,omitempty"`
	DecisionID string `json:"decision_id,omitempty"`
}

// Denials turns a denied activity call into an ordinary activity failure the
// workflow can handle, instead of rejecting the workflow task (which the
// worker would retry forever).
//
// Rewrite points the denied ScheduleActivityTask command at TaskQueue, which
// only the proxy polls (workers' identities never include it), with a single
// attempt and the Denial in a header. The activity type, ID and input are
// unchanged, so the workflow's history replays: SDKs match a scheduled
// activity by ID and type, not task queue. The call never reaches its own
// task queue. The proxy's poller (Serve) fails each such activity with a
// non-retryable ApplicationFailure of type PolicyDenied, carrying the Denial
// as its details.
type Denials struct {
	// TaskQueue is the queue denied calls are diverted to.
	TaskQueue string
	// Upstream is the proxy's own connection, which polls TaskQueue.
	Upstream workflowservice.WorkflowServiceClient

	mu      sync.Mutex
	ctx     context.Context
	serving map[string]bool
}

// Rewrite diverts the ScheduleActivityTask command cmd, as described on
// Denials.
func (d *Denials) Rewrite(cmd *commandpb.Command, denial Denial) error {
	a := cmd.GetScheduleActivityTaskCommandAttributes()
	if a == nil {
		return errors.New("only activity commands can be diverted")
	}
	data, err := json.Marshal(denial)
	if err != nil {
		return err
	}
	if a.Header == nil {
		a.Header = &commonpb.Header{}
	}
	if a.Header.Fields == nil {
		a.Header.Fields = map[string]*commonpb.Payload{}
	}
	a.Header.Fields[DenialHeader] = &commonpb.Payload{
		Metadata: map[string][]byte{"encoding": []byte("json/plain")},
		Data:     data,
	}
	a.TaskQueue = &taskqueuepb.TaskQueue{Name: d.TaskQueue, Kind: enums.TASK_QUEUE_KIND_NORMAL}
	a.RetryPolicy = &commonpb.RetryPolicy{MaximumAttempts: 1}
	a.RequestEagerExecution = false
	if a.GetScheduleToCloseTimeout().AsDuration() <= 0 && a.GetScheduleToStartTimeout().AsDuration() <= 0 {
		a.ScheduleToStartTimeout = durationpb.New(denialScheduleToClose)
	}
	return nil
}

// Start makes Serve's pollers run until ctx is done; until it is called,
// EnsureServing records namespaces but polls nothing.
func (d *Denials) Start(ctx context.Context, namespaces ...string) {
	d.mu.Lock()
	d.ctx = ctx
	pending := d.serving
	d.serving = map[string]bool{}
	d.mu.Unlock()
	for ns := range pending {
		d.EnsureServing(ns)
	}
	for _, ns := range namespaces {
		d.EnsureServing(ns)
	}
}

// EnsureServing starts the poller of namespace's denial queue, once.
func (d *Denials) EnsureServing(namespace string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.serving == nil {
		d.serving = map[string]bool{}
	}
	if d.serving[namespace] {
		return
	}
	d.serving[namespace] = true
	if d.ctx == nil {
		return
	}
	go d.serve(d.ctx, namespace)
}

func (d *Denials) serve(ctx context.Context, namespace string) {
	slog.Info("serving policy denials", "namespace", namespace, "task_queue", d.TaskQueue)
	backoff := time.Second
	for ctx.Err() == nil {
		// The server needs a deadline on a long poll; it answers empty before this one.
		pollCtx, cancel := context.WithTimeout(ctx, pollTimeout)
		resp, err := d.Upstream.PollActivityTaskQueue(pollCtx, &workflowservice.PollActivityTaskQueueRequest{
			Namespace: namespace,
			TaskQueue: &taskqueuepb.TaskQueue{Name: d.TaskQueue, Kind: enums.TASK_QUEUE_KIND_NORMAL},
			Identity:  denialsIdentity,
		})
		cancel()
		if err != nil && status.Code(err) == codes.DeadlineExceeded && ctx.Err() == nil {
			continue
		}
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			slog.Warn("polling policy denials failed", "namespace", namespace, "error", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff = min(2*backoff, 30*time.Second)
			continue
		}
		backoff = time.Second
		if len(resp.GetTaskToken()) == 0 {
			continue
		}
		if err := d.fail(ctx, namespace, resp); err != nil {
			slog.Error("failing denied activity", "namespace", namespace, "workflow_id", resp.GetWorkflowExecution().GetWorkflowId(), "activity_id", resp.GetActivityId(), "error", err)
		}
	}
}

// fail fails the polled activity task as PolicyDenied.
func (d *Denials) fail(ctx context.Context, namespace string, task *workflowservice.PollActivityTaskQueueResponse) error {
	details := task.GetHeader().GetFields()[DenialHeader]
	var denial Denial
	if details == nil || json.Unmarshal(details.GetData(), &denial) != nil {
		// Not diverted by this proxy; the details can't be trusted.
		denial = Denial{Tool: task.GetActivityType().GetName(), Verdict: "denied", DecidedBy: "proxy-allowlist", Message: "the policy-denial task queue is reserved for the proxy"}
		data, _ := json.Marshal(denial)
		details = &commonpb.Payload{Metadata: map[string][]byte{"encoding": []byte("json/plain")}, Data: data}
	}
	message := fmt.Sprintf("policy denied %s", denial.Tool)
	if denial.Rule != "" {
		message += " (" + denial.Rule + ")"
	}
	if denial.Message != "" {
		message += ": " + denial.Message
	}
	_, err := d.Upstream.RespondActivityTaskFailed(ctx, &workflowservice.RespondActivityTaskFailedRequest{
		Namespace: namespace,
		TaskToken: task.GetTaskToken(),
		Identity:  denialsIdentity,
		Failure: &failurepb.Failure{
			Message: message,
			Source:  "temporal-proxy",
			FailureInfo: &failurepb.Failure_ApplicationFailureInfo{ApplicationFailureInfo: &failurepb.ApplicationFailureInfo{
				Type:         PolicyDeniedType,
				NonRetryable: true,
				Details:      &commonpb.Payloads{Payloads: []*commonpb.Payload{details}},
			}},
		},
	})
	if err == nil {
		slog.Info("denied activity failed as PolicyDenied", "namespace", namespace, "workflow_id", task.GetWorkflowExecution().GetWorkflowId(), "activity_id", task.GetActivityId(), "tool", denial.Tool, "rule", denial.Rule)
	}
	return err
}
