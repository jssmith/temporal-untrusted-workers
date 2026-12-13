package proxy

import (
	"context"

	"go.temporal.io/api/workflowservice/v1"

	"github.com/02strich/temporal-untrusted-workers/internal/agents"
)

// Server implements workflowservice.WorkflowServiceServer for exactly the
// RPCs listed in rpcpolicy.Allowed. Every method here is a thin forwarding
// call to the upstream client - all allowlisting, authentication, and
// namespace/task-queue/token scoping happens in the unary interceptor
// (interceptor.go) before any of these methods run. Every other RPC on
// WorkflowServiceServer is satisfied by the embedded
// UnimplementedWorkflowServiceServer, but the interceptor denies those with
// PermissionDenied before they would ever reach it.
type Server struct {
	workflowservice.UnimplementedWorkflowServiceServer

	Upstream workflowservice.WorkflowServiceClient

	// Agents, when set, serves identities of registered generated agents:
	// their workflow polls are answered from the proxy's per-agent inbox
	// instead of being forwarded (the proxy is their only upstream poller),
	// and their responses feed the wake/idle state machine.
	Agents *agents.Registry
}

// agentFor returns the registered agent behind ctx's identity, or nil.
func (s *Server) agentFor(ctx context.Context) *agents.Agent {
	if s.Agents == nil {
		return nil
	}
	id, ok := IdentityFromContext(ctx)
	if !ok || id.AgentID == "" {
		return nil
	}
	return s.Agents.Get(id.AgentID)
}

func (s *Server) PollWorkflowTaskQueue(ctx context.Context, req *workflowservice.PollWorkflowTaskQueueRequest) (*workflowservice.PollWorkflowTaskQueueResponse, error) {
	if a := s.agentFor(ctx); a != nil {
		return a.Poll(ctx, req)
	}
	return s.Upstream.PollWorkflowTaskQueue(ctx, req)
}

// GetWorkflowExecutionHistory is allowed only for agents, scoped by the
// interceptor to workflows the agent owns. Each first-page fetch is a worker
// cache miss and is counted.
func (s *Server) GetWorkflowExecutionHistory(ctx context.Context, req *workflowservice.GetWorkflowExecutionHistoryRequest) (*workflowservice.GetWorkflowExecutionHistoryResponse, error) {
	resp, err := s.Upstream.GetWorkflowExecutionHistory(ctx, req)
	if err == nil && len(req.GetNextPageToken()) == 0 {
		if a := s.agentFor(ctx); a != nil {
			a.OnHistoryFetch()
		}
	}
	return resp, err
}

func (s *Server) PollActivityTaskQueue(ctx context.Context, req *workflowservice.PollActivityTaskQueueRequest) (*workflowservice.PollActivityTaskQueueResponse, error) {
	return s.Upstream.PollActivityTaskQueue(ctx, req)
}

func (s *Server) PollNexusTaskQueue(ctx context.Context, req *workflowservice.PollNexusTaskQueueRequest) (*workflowservice.PollNexusTaskQueueResponse, error) {
	return s.Upstream.PollNexusTaskQueue(ctx, req)
}

func (s *Server) RespondWorkflowTaskCompleted(ctx context.Context, req *workflowservice.RespondWorkflowTaskCompletedRequest) (*workflowservice.RespondWorkflowTaskCompletedResponse, error) {
	resp, err := s.Upstream.RespondWorkflowTaskCompleted(ctx, req)
	if a := s.agentFor(ctx); a != nil {
		if err == nil {
			a.OnRespondCompleted(req, resp)
		} else {
			// The token is spent either way (or will time out); stop
			// counting it as outstanding so idle detection is not blocked.
			a.OnRespondFailed(req.GetTaskToken())
		}
	}
	return resp, err
}

func (s *Server) RespondWorkflowTaskFailed(ctx context.Context, req *workflowservice.RespondWorkflowTaskFailedRequest) (*workflowservice.RespondWorkflowTaskFailedResponse, error) {
	resp, err := s.Upstream.RespondWorkflowTaskFailed(ctx, req)
	if a := s.agentFor(ctx); a != nil {
		a.OnRespondFailed(req.GetTaskToken())
	}
	return resp, err
}

func (s *Server) RecordActivityTaskHeartbeat(ctx context.Context, req *workflowservice.RecordActivityTaskHeartbeatRequest) (*workflowservice.RecordActivityTaskHeartbeatResponse, error) {
	return s.Upstream.RecordActivityTaskHeartbeat(ctx, req)
}

func (s *Server) RespondActivityTaskCompleted(ctx context.Context, req *workflowservice.RespondActivityTaskCompletedRequest) (*workflowservice.RespondActivityTaskCompletedResponse, error) {
	return s.Upstream.RespondActivityTaskCompleted(ctx, req)
}

func (s *Server) RespondActivityTaskFailed(ctx context.Context, req *workflowservice.RespondActivityTaskFailedRequest) (*workflowservice.RespondActivityTaskFailedResponse, error) {
	return s.Upstream.RespondActivityTaskFailed(ctx, req)
}

func (s *Server) RespondActivityTaskCanceled(ctx context.Context, req *workflowservice.RespondActivityTaskCanceledRequest) (*workflowservice.RespondActivityTaskCanceledResponse, error) {
	return s.Upstream.RespondActivityTaskCanceled(ctx, req)
}

func (s *Server) RespondNexusTaskCompleted(ctx context.Context, req *workflowservice.RespondNexusTaskCompletedRequest) (*workflowservice.RespondNexusTaskCompletedResponse, error) {
	return s.Upstream.RespondNexusTaskCompleted(ctx, req)
}

func (s *Server) RespondNexusTaskFailed(ctx context.Context, req *workflowservice.RespondNexusTaskFailedRequest) (*workflowservice.RespondNexusTaskFailedResponse, error) {
	return s.Upstream.RespondNexusTaskFailed(ctx, req)
}

func (s *Server) RespondQueryTaskCompleted(ctx context.Context, req *workflowservice.RespondQueryTaskCompletedRequest) (*workflowservice.RespondQueryTaskCompletedResponse, error) {
	resp, err := s.Upstream.RespondQueryTaskCompleted(ctx, req)
	if a := s.agentFor(ctx); a != nil {
		a.OnQueryCompleted(req.GetTaskToken())
	}
	return resp, err
}

func (s *Server) GetSystemInfo(ctx context.Context, req *workflowservice.GetSystemInfoRequest) (*workflowservice.GetSystemInfoResponse, error) {
	return s.Upstream.GetSystemInfo(ctx, req)
}

func (s *Server) DescribeNamespace(ctx context.Context, req *workflowservice.DescribeNamespaceRequest) (*workflowservice.DescribeNamespaceResponse, error) {
	resp, err := s.Upstream.DescribeNamespace(ctx, req)
	if err != nil {
		return nil, err
	}
	disableWorkerCommandsCapability(resp)
	return resp, nil
}

func (s *Server) ShutdownWorker(ctx context.Context, req *workflowservice.ShutdownWorkerRequest) (*workflowservice.ShutdownWorkerResponse, error) {
	if a := s.agentFor(ctx); a != nil {
		a.OnShutdownWorker(req.GetStickyTaskQueue())
	}
	return s.Upstream.ShutdownWorker(ctx, req)
}

func (s *Server) RecordWorkerHeartbeat(ctx context.Context, req *workflowservice.RecordWorkerHeartbeatRequest) (*workflowservice.RecordWorkerHeartbeatResponse, error) {
	return s.Upstream.RecordWorkerHeartbeat(ctx, req)
}

func disableWorkerCommandsCapability(resp *workflowservice.DescribeNamespaceResponse) {
	if resp == nil || resp.NamespaceInfo == nil || resp.NamespaceInfo.Capabilities == nil {
		return
	}
	resp.NamespaceInfo.Capabilities.WorkerCommands = false
}
