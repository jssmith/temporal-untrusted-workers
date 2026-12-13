package proxy

import (
	"context"
	"testing"
	"time"

	commandpb "go.temporal.io/api/command/v1"
	commonpb "go.temporal.io/api/common/v1"
	"go.temporal.io/api/workflowservice/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/02strich/temporal-untrusted-workers/internal/agents"
	"github.com/02strich/temporal-untrusted-workers/internal/auth"
	"github.com/02strich/temporal-untrusted-workers/internal/tokencache"
)

type idlePoller struct{}

func (idlePoller) PollWorkflowTaskQueue(ctx context.Context, _ *workflowservice.PollWorkflowTaskQueueRequest, _ ...grpc.CallOption) (*workflowservice.PollWorkflowTaskQueueResponse, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func agentSetup(t *testing.T) (grpc.UnaryServerInterceptor, tokencache.Store) {
	t.Helper()
	cache := newFakeTokenStore()
	reg := agents.NewRegistry(agents.NewMemStore(), agents.Options{Upstream: idlePoller{}, Tick: time.Hour})
	t.Cleanup(reg.Close)
	if _, err := reg.Register(&agents.Registration{AgentID: "a1", StaticKeyHash: agents.HashKey("agent-key"), Namespace: "default",
		TaskQueue: "sandbox-1", Lifecycle: agents.LifecycleTarget{WorkflowID: "s1"}, AgentWorkflowID: "agent-a1", AllowedNexusEndpoints: []string{"human"},
		IdleTimeout: time.Hour}); err != nil {
		t.Fatal(err)
	}
	file := &fakeAuthenticator{identities: map[string]auth.Identity{
		"file-key": {Valid: true, Namespace: "default", TaskQueues: []string{"q"}},
	}}
	return NewInterceptorWithOptions(auth.Chain{reg, file}, cache, InterceptorOptions{Agents: reg}), cache
}

func TestAgentIdentityNarrowAllowlist(t *testing.T) {
	ic, _ := agentSetup(t)
	ctx := ctxWithBearer("agent-key")
	for _, m := range []string{"PollActivityTaskQueue", "PollNexusTaskQueue", "RespondActivityTaskCompleted", "RespondNexusTaskCompleted"} {
		_, err, called := callInterceptor(t, ic, ctx, "/temporal.api.workflowservice.v1.WorkflowService/"+m, &workflowservice.PollActivityTaskQueueRequest{}, nil, nil)
		if status.Code(err) != codes.PermissionDenied || called {
			t.Fatalf("%s: err=%v called=%v", m, err, called)
		}
	}
	// File identities keep the base allowlist but cannot read history.
	_, err, _ := callInterceptor(t, ic, ctxWithBearer("file-key"), "/x/GetWorkflowExecutionHistory",
		&workflowservice.GetWorkflowExecutionHistoryRequest{Namespace: "default"}, nil, nil)
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("file identity history: %v", err)
	}
}

func TestAgentHistoryScoped(t *testing.T) {
	ic, _ := agentSetup(t)
	ctx := ctxWithBearer("agent-key")
	req := func(wf string) *workflowservice.GetWorkflowExecutionHistoryRequest {
		return &workflowservice.GetWorkflowExecutionHistoryRequest{Namespace: "default", Execution: &commonpb.WorkflowExecution{WorkflowId: wf}}
	}
	if _, err, called := callInterceptor(t, ic, ctx, "/x/GetWorkflowExecutionHistory", req("agent-a1"), &workflowservice.GetWorkflowExecutionHistoryResponse{}, nil); err != nil || !called {
		t.Fatalf("own history: %v", err)
	}
	if _, err, _ := callInterceptor(t, ic, ctx, "/x/GetWorkflowExecutionHistory", req("someone-else"), nil, nil); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("foreign history: %v", err)
	}
}

func TestAgentCommandDenied(t *testing.T) {
	ic, cache := agentSetup(t)
	putCache(t, cache, []byte("t1"), tokencache.Entry{Namespace: "default", TaskQueue: "sandbox-1"})
	ctx := ctxWithBearer("agent-key")
	mk := func(ep string) *workflowservice.RespondWorkflowTaskCompletedRequest {
		return &workflowservice.RespondWorkflowTaskCompletedRequest{Namespace: "default", TaskToken: []byte("t1"), Commands: []*commandpb.Command{{
			Attributes: &commandpb.Command_ScheduleNexusOperationCommandAttributes{ScheduleNexusOperationCommandAttributes: &commandpb.ScheduleNexusOperationCommandAttributes{Endpoint: ep}}}}}
	}
	if _, err, called := callInterceptor(t, ic, ctx, "/x/RespondWorkflowTaskCompleted", mk("bank"), nil, nil); status.Code(err) != codes.PermissionDenied || called {
		t.Fatalf("disallowed endpoint: err=%v called=%v", err, called)
	}
	if _, err, called := callInterceptor(t, ic, ctx, "/x/RespondWorkflowTaskCompleted", mk("human"), &workflowservice.RespondWorkflowTaskCompletedResponse{}, nil); err != nil || !called {
		t.Fatalf("allowed endpoint: err=%v", err)
	}
}

type recordingValidator struct {
	ctxValue any
	cc       agents.CommandContext
}

type ctxKey struct{}

func (r *recordingValidator) ValidateCommands(ctx context.Context, cc agents.CommandContext, _ []*commandpb.Command) error {
	r.ctxValue, r.cc = ctx.Value(ctxKey{}), cc
	return nil
}

// The validator chain sees the request context and the caller (identity,
// queue), which is what a tool-call verifier (toolpolicy.Caller) needs.
func TestAgentValidatorGetsContextAndCaller(t *testing.T) {
	cache := newFakeTokenStore()
	reg := agents.NewRegistry(agents.NewMemStore(), agents.Options{Upstream: idlePoller{}, Tick: time.Hour})
	t.Cleanup(reg.Close)
	if _, err := reg.Register(&agents.Registration{AgentID: "a1", StaticKeyHash: agents.HashKey("agent-key"), Namespace: "default",
		TaskQueue: "sandbox-1", Lifecycle: agents.LifecycleTarget{WorkflowID: "s1"}, AgentWorkflowID: "agent-a1", IdleTimeout: time.Hour}); err != nil {
		t.Fatal(err)
	}
	rv := &recordingValidator{}
	ic := NewInterceptorWithOptions(reg, cache, InterceptorOptions{Agents: reg, Validator: rv})
	putCache(t, cache, []byte("t1"), tokencache.Entry{Namespace: "default", TaskQueue: "sandbox-1"})
	ctx := context.WithValue(ctxWithBearer("agent-key"), ctxKey{}, "marker")
	req := &workflowservice.RespondWorkflowTaskCompletedRequest{Namespace: "default", TaskToken: []byte("t1")}
	if _, err, _ := callInterceptor(t, ic, ctx, "/x/RespondWorkflowTaskCompleted", req, &workflowservice.RespondWorkflowTaskCompletedResponse{}, nil); err != nil {
		t.Fatal(err)
	}
	if rv.ctxValue != "marker" {
		t.Fatalf("validator did not get the request context: %v", rv.ctxValue)
	}
	if rv.cc.Identity.AgentID != "a1" || rv.cc.TaskQueue != "sandbox-1" || rv.cc.Registration.AgentID != "a1" {
		t.Fatalf("caller: %+v", rv.cc)
	}
}
