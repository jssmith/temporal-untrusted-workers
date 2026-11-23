package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	commandpb "go.temporal.io/api/command/v1"
	commonpb "go.temporal.io/api/common/v1"
	enums "go.temporal.io/api/enums/v1"
	taskqueuepb "go.temporal.io/api/taskqueue/v1"
	workerpb "go.temporal.io/api/worker/v1"
	"go.temporal.io/api/workflowservice/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/02strich/temporal-untrusted-workers/internal/actions"
	"github.com/02strich/temporal-untrusted-workers/internal/auth"
	"github.com/02strich/temporal-untrusted-workers/internal/tokencache"
	"github.com/02strich/temporal-untrusted-workers/internal/toolpolicy"
)

type fakeAuthenticator struct {
	identities map[string]auth.Identity
}

func (f *fakeAuthenticator) Authenticate(_ context.Context, apiKey string) (auth.Identity, error) {
	if id, ok := f.identities[apiKey]; ok {
		return id, nil
	}
	return auth.Identity{}, nil
}

func ctxWithBearer(key string) context.Context {
	md := metadata.Pairs("authorization", "Bearer "+key)
	return metadata.NewIncomingContext(context.Background(), md)
}

func callInterceptor(t *testing.T, interceptor grpc.UnaryServerInterceptor, ctx context.Context, fullMethod string, req any, resp any, handlerErr error) (any, error, bool) {
	t.Helper()
	handlerCalled := false
	handler := func(ctx context.Context, req any) (any, error) {
		handlerCalled = true
		return resp, handlerErr
	}
	got, err := interceptor(ctx, req, &grpc.UnaryServerInfo{FullMethod: fullMethod}, handler)
	return got, err, handlerCalled
}

func putCache(t *testing.T, cache tokencache.Store, token []byte, entry tokencache.Entry) {
	t.Helper()
	if err := cache.Put(context.Background(), token, entry); err != nil {
		t.Fatalf("cache.Put: %v", err)
	}
}

func getCache(t *testing.T, cache tokencache.Store, token []byte) (tokencache.Entry, bool) {
	t.Helper()
	entry, ok, err := cache.Get(context.Background(), token)
	if err != nil {
		t.Fatalf("cache.Get: %v", err)
	}
	return entry, ok
}

type fakeTokenStore struct {
	entries   map[string]tokencache.Entry
	getErr    error
	putErr    error
	deleteErr error
}

func newFakeTokenStore() *fakeTokenStore {
	return &fakeTokenStore{entries: make(map[string]tokencache.Entry)}
}

func (f *fakeTokenStore) Put(_ context.Context, token []byte, entry tokencache.Entry) error {
	if f.putErr != nil {
		return f.putErr
	}
	f.entries[string(token)] = entry
	return nil
}

func (f *fakeTokenStore) Get(_ context.Context, token []byte) (tokencache.Entry, bool, error) {
	if f.getErr != nil {
		return tokencache.Entry{}, false, f.getErr
	}
	entry, ok := f.entries[string(token)]
	return entry, ok, nil
}

func (f *fakeTokenStore) Delete(_ context.Context, token []byte) error {
	if f.deleteErr != nil {
		return f.deleteErr
	}
	delete(f.entries, string(token))
	return nil
}

func (f *fakeTokenStore) Close() error {
	return nil
}

func TestInterceptor_DeniesUnknownRPC(t *testing.T) {
	authr := &fakeAuthenticator{identities: map[string]auth.Identity{
		"key-a": {Valid: true, Namespace: "ns", TaskQueues: []string{"queue-a"}},
	}}
	cache := tokencache.New(time.Hour, 1000)
	defer cache.Close()
	interceptor := NewInterceptor(authr, cache, nil, nil)

	ctx := ctxWithBearer("key-a")
	_, err, called := callInterceptor(t, interceptor, ctx,
		"/temporal.api.workflowservice.v1.WorkflowService/StartWorkflowExecution",
		&workflowservice.StartWorkflowExecutionRequest{Namespace: "ns", TaskQueue: &taskqueuepb.TaskQueue{Name: "queue-a"}},
		&workflowservice.StartWorkflowExecutionResponse{}, nil)

	if called {
		t.Fatalf("handler must not run for a denied RPC")
	}
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied, got %v", err)
	}
}

func TestInterceptor_DeniesMissingCredentials(t *testing.T) {
	authr := &fakeAuthenticator{identities: map[string]auth.Identity{
		"key-a": {Valid: true, Namespace: "ns", TaskQueues: []string{"queue-a"}},
	}}
	cache := tokencache.New(time.Hour, 1000)
	defer cache.Close()
	interceptor := NewInterceptor(authr, cache, nil, nil)

	req := &workflowservice.PollWorkflowTaskQueueRequest{Namespace: "ns", TaskQueue: &taskqueuepb.TaskQueue{Name: "queue-a"}}
	_, err, called := callInterceptor(t, interceptor, context.Background(),
		"/temporal.api.workflowservice.v1.WorkflowService/PollWorkflowTaskQueue",
		req, &workflowservice.PollWorkflowTaskQueueResponse{}, nil)

	if called {
		t.Fatalf("handler must not run without credentials")
	}
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied, got %v", err)
	}
}

func TestInterceptor_DeniesInvalidAPIKey(t *testing.T) {
	authr := &fakeAuthenticator{identities: map[string]auth.Identity{}}
	cache := tokencache.New(time.Hour, 1000)
	defer cache.Close()
	interceptor := NewInterceptor(authr, cache, nil, nil)

	req := &workflowservice.PollWorkflowTaskQueueRequest{Namespace: "ns", TaskQueue: &taskqueuepb.TaskQueue{Name: "queue-a"}}
	_, err, called := callInterceptor(t, interceptor, ctxWithBearer("nonexistent-key"),
		"/temporal.api.workflowservice.v1.WorkflowService/PollWorkflowTaskQueue",
		req, &workflowservice.PollWorkflowTaskQueueResponse{}, nil)

	if called {
		t.Fatalf("handler must not run with an invalid key")
	}
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied, got %v", err)
	}
}

func TestInterceptor_PollAllowsMatchingQueue(t *testing.T) {
	authr := &fakeAuthenticator{identities: map[string]auth.Identity{
		"key-a": {Valid: true, Namespace: "ns", TaskQueues: []string{"queue-a"}},
	}}
	cache := tokencache.New(time.Hour, 1000)
	defer cache.Close()
	interceptor := NewInterceptor(authr, cache, nil, nil)

	req := &workflowservice.PollWorkflowTaskQueueRequest{Namespace: "ns", TaskQueue: &taskqueuepb.TaskQueue{Name: "queue-a"}}
	resp, err, called := callInterceptor(t, interceptor, ctxWithBearer("key-a"),
		"/temporal.api.workflowservice.v1.WorkflowService/PollWorkflowTaskQueue",
		req, &workflowservice.PollWorkflowTaskQueueResponse{TaskToken: []byte("tok-1")}, nil)

	if !called {
		t.Fatalf("handler should have run for an authorized poll")
	}
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.(*workflowservice.PollWorkflowTaskQueueResponse).GetTaskToken() == nil {
		t.Fatalf("expected response to pass through")
	}

	// The returned task token should now be registered under this identity.
	entry, ok := getCache(t, cache, []byte("tok-1"))
	if !ok || entry.Namespace != "ns" || entry.TaskQueue != "queue-a" {
		t.Fatalf("expected token to be cached for the polling identity, got %+v (found=%v)", entry, ok)
	}
}

func TestInterceptor_PollAllowsMultipleAuthorizedQueues(t *testing.T) {
	authr := &fakeAuthenticator{identities: map[string]auth.Identity{
		"key-a": {Valid: true, Namespace: "ns", TaskQueues: []string{"queue-a", "queue-b"}},
	}}
	cache := tokencache.New(time.Hour, 1000)
	defer cache.Close()
	interceptor := NewInterceptor(authr, cache, nil, nil)

	for _, taskQueue := range []string{"queue-a", "queue-b"} {
		token := []byte("tok-" + taskQueue)
		req := &workflowservice.PollWorkflowTaskQueueRequest{Namespace: "ns", TaskQueue: &taskqueuepb.TaskQueue{Name: taskQueue}}
		_, err, called := callInterceptor(t, interceptor, ctxWithBearer("key-a"),
			"/temporal.api.workflowservice.v1.WorkflowService/PollWorkflowTaskQueue",
			req, &workflowservice.PollWorkflowTaskQueueResponse{TaskToken: token}, nil)

		if !called || err != nil {
			t.Fatalf("expected authorized poll for %s, called=%v err=%v", taskQueue, called, err)
		}
		entry, ok := getCache(t, cache, token)
		if !ok || entry.Namespace != "ns" || entry.TaskQueue != taskQueue {
			t.Fatalf("expected token to be cached for %s, got %+v (found=%v)", taskQueue, entry, ok)
		}
	}
}

const pollNexusMethod = "/temporal.api.workflowservice.v1.WorkflowService/PollNexusTaskQueue"

func TestInterceptor_PollNexusAllowsMatchingQueueAndCachesToken(t *testing.T) {
	authr := &fakeAuthenticator{identities: map[string]auth.Identity{
		"key-a": {Valid: true, Namespace: "ns", TaskQueues: []string{"queue-a", "queue-b"}},
	}}
	cache := tokencache.New(time.Hour, 1000)
	defer cache.Close()
	interceptor := NewInterceptor(authr, cache, nil, nil)

	req := &workflowservice.PollNexusTaskQueueRequest{
		Namespace: "ns",
		TaskQueue: &taskqueuepb.TaskQueue{Name: "queue-b"},
		WorkerHeartbeat: []*workerpb.WorkerHeartbeat{
			{TaskQueue: "queue-a"},
			{TaskQueue: "queue-b"},
		},
	}
	resp, err, called := callInterceptor(t, interceptor, ctxWithBearer("key-a"),
		pollNexusMethod,
		req, &workflowservice.PollNexusTaskQueueResponse{TaskToken: []byte("nexus-tok-1")}, nil)

	if !called {
		t.Fatalf("handler should have run for an authorized nexus poll")
	}
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.(*workflowservice.PollNexusTaskQueueResponse).GetTaskToken() == nil {
		t.Fatalf("expected response to pass through")
	}

	entry, ok := getCache(t, cache, []byte("nexus-tok-1"))
	if !ok || entry.Namespace != "ns" || entry.TaskQueue != "queue-b" {
		t.Fatalf("expected nexus token to be cached for the polling identity, got %+v (found=%v)", entry, ok)
	}
}

func TestInterceptor_PollNexusAllowsEmptyWorkerHeartbeatBatch(t *testing.T) {
	authr := &fakeAuthenticator{identities: map[string]auth.Identity{
		"key-a": {Valid: true, Namespace: "ns", TaskQueues: []string{"queue-a"}},
	}}
	cache := tokencache.New(time.Hour, 1000)
	defer cache.Close()
	interceptor := NewInterceptor(authr, cache, nil, nil)

	req := &workflowservice.PollNexusTaskQueueRequest{
		Namespace: "ns",
		TaskQueue: &taskqueuepb.TaskQueue{Name: "queue-a"},
	}
	_, err, called := callInterceptor(t, interceptor, ctxWithBearer("key-a"),
		pollNexusMethod,
		req, &workflowservice.PollNexusTaskQueueResponse{}, nil)

	if !called {
		t.Fatalf("handler should have run for a nexus poll with no worker heartbeat entries")
	}
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestInterceptor_PollNexusDeniesWrongQueue(t *testing.T) {
	authr := &fakeAuthenticator{identities: map[string]auth.Identity{
		"key-a": {Valid: true, Namespace: "ns", TaskQueues: []string{"queue-a"}},
	}}
	cache := tokencache.New(time.Hour, 1000)
	defer cache.Close()
	interceptor := NewInterceptor(authr, cache, nil, nil)

	req := &workflowservice.PollNexusTaskQueueRequest{Namespace: "ns", TaskQueue: &taskqueuepb.TaskQueue{Name: "queue-b"}}
	_, err, called := callInterceptor(t, interceptor, ctxWithBearer("key-a"),
		pollNexusMethod,
		req, &workflowservice.PollNexusTaskQueueResponse{}, nil)

	if called {
		t.Fatalf("handler must not run for a cross-queue nexus poll")
	}
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied, got %v", err)
	}
}

func TestInterceptor_PollNexusDeniesWrongNamespace(t *testing.T) {
	authr := &fakeAuthenticator{identities: map[string]auth.Identity{
		"key-a": {Valid: true, Namespace: "ns-a", TaskQueues: []string{"queue-a"}},
	}}
	cache := tokencache.New(time.Hour, 1000)
	defer cache.Close()
	interceptor := NewInterceptor(authr, cache, nil, nil)

	req := &workflowservice.PollNexusTaskQueueRequest{Namespace: "ns-b", TaskQueue: &taskqueuepb.TaskQueue{Name: "queue-a"}}
	_, err, called := callInterceptor(t, interceptor, ctxWithBearer("key-a"),
		pollNexusMethod,
		req, &workflowservice.PollNexusTaskQueueResponse{}, nil)

	if called {
		t.Fatalf("handler must not run for a cross-namespace nexus poll")
	}
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied, got %v", err)
	}
}

func TestInterceptor_PollNexusDeniesWrongWorkerHeartbeatQueue(t *testing.T) {
	authr := &fakeAuthenticator{identities: map[string]auth.Identity{
		"key-a": {Valid: true, Namespace: "ns", TaskQueues: []string{"queue-a"}},
	}}
	cache := tokencache.New(time.Hour, 1000)
	defer cache.Close()
	interceptor := NewInterceptor(authr, cache, nil, nil)

	req := &workflowservice.PollNexusTaskQueueRequest{
		Namespace: "ns",
		TaskQueue: &taskqueuepb.TaskQueue{Name: "queue-a"},
		WorkerHeartbeat: []*workerpb.WorkerHeartbeat{
			{TaskQueue: "victim-queue"},
		},
	}
	_, err, called := callInterceptor(t, interceptor, ctxWithBearer("key-a"),
		pollNexusMethod,
		req, &workflowservice.PollNexusTaskQueueResponse{}, nil)

	if called {
		t.Fatalf("handler must not run for a nexus poll reporting another queue's heartbeat")
	}
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied, got %v", err)
	}
}

const shutdownWorkerMethod = "/temporal.api.workflowservice.v1.WorkflowService/ShutdownWorker"

func workerInterceptor(t *testing.T, taskQueues ...string) grpc.UnaryServerInterceptor {
	t.Helper()
	authr := &fakeAuthenticator{identities: map[string]auth.Identity{
		"key-a": {Valid: true, Namespace: "ns", TaskQueues: taskQueues},
	}}
	cache := tokencache.New(time.Hour, 1000)
	t.Cleanup(func() { _ = cache.Close() })
	return NewInterceptor(authr, cache, nil, nil)
}

func shutdownInterceptor(t *testing.T) grpc.UnaryServerInterceptor {
	t.Helper()
	return workerInterceptor(t, "queue-a")
}

func TestInterceptor_ShutdownWorkerAllowsMatchingQueue(t *testing.T) {
	req := &workflowservice.ShutdownWorkerRequest{Namespace: "ns", TaskQueue: "queue-a", StickyTaskQueue: "host:random-uuid"}
	_, err, called := callInterceptor(t, shutdownInterceptor(t), ctxWithBearer("key-a"),
		shutdownWorkerMethod, req, &workflowservice.ShutdownWorkerResponse{}, nil)

	if !called {
		t.Fatalf("handler should have run for an authorized ShutdownWorker")
	}
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestInterceptor_ShutdownWorkerAllowsAnyAuthorizedQueue(t *testing.T) {
	req := &workflowservice.ShutdownWorkerRequest{Namespace: "ns", TaskQueue: "queue-b"}
	_, err, called := callInterceptor(t, workerInterceptor(t, "queue-a", "queue-b"), ctxWithBearer("key-a"),
		shutdownWorkerMethod, req, &workflowservice.ShutdownWorkerResponse{}, nil)

	if !called {
		t.Fatalf("handler should have run for an authorized ShutdownWorker")
	}
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestInterceptor_ShutdownWorkerAllowsEmptyQueue(t *testing.T) {
	// The normal task queue is optional; only the sticky queue is populated.
	req := &workflowservice.ShutdownWorkerRequest{Namespace: "ns", StickyTaskQueue: "host:random-uuid"}
	_, err, called := callInterceptor(t, shutdownInterceptor(t), ctxWithBearer("key-a"),
		shutdownWorkerMethod, req, &workflowservice.ShutdownWorkerResponse{}, nil)

	if !called {
		t.Fatalf("handler should have run for a ShutdownWorker with no normal queue")
	}
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestInterceptor_ShutdownWorkerDeniesOtherQueue(t *testing.T) {
	// A worker must not be able to cancel another queue's outstanding polls.
	req := &workflowservice.ShutdownWorkerRequest{Namespace: "ns", TaskQueue: "victim-queue"}
	_, err, called := callInterceptor(t, shutdownInterceptor(t), ctxWithBearer("key-a"),
		shutdownWorkerMethod, req, &workflowservice.ShutdownWorkerResponse{}, nil)

	if called {
		t.Fatalf("handler must not run for a ShutdownWorker targeting another queue")
	}
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied, got %v", err)
	}
}

func TestInterceptor_ShutdownWorkerDeniesOtherNamespace(t *testing.T) {
	req := &workflowservice.ShutdownWorkerRequest{Namespace: "other-ns", TaskQueue: "queue-a"}
	_, err, called := callInterceptor(t, shutdownInterceptor(t), ctxWithBearer("key-a"),
		shutdownWorkerMethod, req, &workflowservice.ShutdownWorkerResponse{}, nil)

	if called {
		t.Fatalf("handler must not run for a ShutdownWorker in another namespace")
	}
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied, got %v", err)
	}
}

const recordWorkerHeartbeatMethod = "/temporal.api.workflowservice.v1.WorkflowService/RecordWorkerHeartbeat"

func TestInterceptor_RecordWorkerHeartbeatAllowsMatchingQueue(t *testing.T) {
	req := &workflowservice.RecordWorkerHeartbeatRequest{
		Namespace: "ns",
		WorkerHeartbeat: []*workerpb.WorkerHeartbeat{
			{TaskQueue: "queue-a"},
		},
		ResourceId: "worker-group:queue-a",
	}
	_, err, called := callInterceptor(t, shutdownInterceptor(t), ctxWithBearer("key-a"),
		recordWorkerHeartbeatMethod, req, &workflowservice.RecordWorkerHeartbeatResponse{}, nil)

	if !called {
		t.Fatalf("handler should have run for an authorized RecordWorkerHeartbeat")
	}
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestInterceptor_RecordWorkerHeartbeatAllowsMultipleMatchingHeartbeats(t *testing.T) {
	req := &workflowservice.RecordWorkerHeartbeatRequest{
		Namespace: "ns",
		WorkerHeartbeat: []*workerpb.WorkerHeartbeat{
			{TaskQueue: "queue-a", WorkerIdentity: "worker-1"},
			{TaskQueue: "queue-b", WorkerIdentity: "worker-2"},
		},
	}
	_, err, called := callInterceptor(t, workerInterceptor(t, "queue-a", "queue-b"), ctxWithBearer("key-a"),
		recordWorkerHeartbeatMethod, req, &workflowservice.RecordWorkerHeartbeatResponse{}, nil)

	if !called {
		t.Fatalf("handler should have run for matching RecordWorkerHeartbeat entries")
	}
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestInterceptor_RecordWorkerHeartbeatAllowsEmptyBatch(t *testing.T) {
	req := &workflowservice.RecordWorkerHeartbeatRequest{Namespace: "ns"}
	_, err, called := callInterceptor(t, shutdownInterceptor(t), ctxWithBearer("key-a"),
		recordWorkerHeartbeatMethod, req, &workflowservice.RecordWorkerHeartbeatResponse{}, nil)

	if !called {
		t.Fatalf("handler should have run for an empty RecordWorkerHeartbeat batch")
	}
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestInterceptor_RecordWorkerHeartbeatDeniesOtherNamespace(t *testing.T) {
	req := &workflowservice.RecordWorkerHeartbeatRequest{
		Namespace: "other-ns",
		WorkerHeartbeat: []*workerpb.WorkerHeartbeat{
			{TaskQueue: "queue-a"},
		},
	}
	_, err, called := callInterceptor(t, shutdownInterceptor(t), ctxWithBearer("key-a"),
		recordWorkerHeartbeatMethod, req, &workflowservice.RecordWorkerHeartbeatResponse{}, nil)

	if called {
		t.Fatalf("handler must not run for a RecordWorkerHeartbeat in another namespace")
	}
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied, got %v", err)
	}
}

func TestInterceptor_RecordWorkerHeartbeatDeniesOtherQueue(t *testing.T) {
	req := &workflowservice.RecordWorkerHeartbeatRequest{
		Namespace: "ns",
		WorkerHeartbeat: []*workerpb.WorkerHeartbeat{
			{TaskQueue: "queue-a"},
			{TaskQueue: "victim-queue"},
		},
	}
	_, err, called := callInterceptor(t, shutdownInterceptor(t), ctxWithBearer("key-a"),
		recordWorkerHeartbeatMethod, req, &workflowservice.RecordWorkerHeartbeatResponse{}, nil)

	if called {
		t.Fatalf("handler must not run for a RecordWorkerHeartbeat targeting another queue")
	}
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied, got %v", err)
	}
}

func TestInterceptor_RecordWorkerHeartbeatDeniesEmptyQueue(t *testing.T) {
	req := &workflowservice.RecordWorkerHeartbeatRequest{
		Namespace: "ns",
		WorkerHeartbeat: []*workerpb.WorkerHeartbeat{
			{},
		},
	}
	_, err, called := callInterceptor(t, shutdownInterceptor(t), ctxWithBearer("key-a"),
		recordWorkerHeartbeatMethod, req, &workflowservice.RecordWorkerHeartbeatResponse{}, nil)

	if called {
		t.Fatalf("handler must not run for a RecordWorkerHeartbeat with an empty task queue")
	}
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied, got %v", err)
	}
}

func TestInterceptor_PollDeniesWrongQueue(t *testing.T) {
	authr := &fakeAuthenticator{identities: map[string]auth.Identity{
		"key-a": {Valid: true, Namespace: "ns", TaskQueues: []string{"queue-a"}},
	}}
	cache := tokencache.New(time.Hour, 1000)
	defer cache.Close()
	interceptor := NewInterceptor(authr, cache, nil, nil)

	req := &workflowservice.PollWorkflowTaskQueueRequest{Namespace: "ns", TaskQueue: &taskqueuepb.TaskQueue{Name: "queue-b"}}
	_, err, called := callInterceptor(t, interceptor, ctxWithBearer("key-a"),
		"/temporal.api.workflowservice.v1.WorkflowService/PollWorkflowTaskQueue",
		req, &workflowservice.PollWorkflowTaskQueueResponse{}, nil)

	if called {
		t.Fatalf("handler must not run for a cross-queue poll")
	}
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied, got %v", err)
	}
}

func TestInterceptor_PollDeniesWrongNamespace(t *testing.T) {
	authr := &fakeAuthenticator{identities: map[string]auth.Identity{
		"key-a": {Valid: true, Namespace: "ns-a", TaskQueues: []string{"queue-a"}},
	}}
	cache := tokencache.New(time.Hour, 1000)
	defer cache.Close()
	interceptor := NewInterceptor(authr, cache, nil, nil)

	req := &workflowservice.PollWorkflowTaskQueueRequest{Namespace: "ns-b", TaskQueue: &taskqueuepb.TaskQueue{Name: "queue-a"}}
	_, err, called := callInterceptor(t, interceptor, ctxWithBearer("key-a"),
		"/temporal.api.workflowservice.v1.WorkflowService/PollWorkflowTaskQueue",
		req, &workflowservice.PollWorkflowTaskQueueResponse{}, nil)

	if called {
		t.Fatalf("handler must not run for a cross-namespace poll")
	}
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied, got %v", err)
	}
}

func TestInterceptor_TokenScoping(t *testing.T) {
	authr := &fakeAuthenticator{identities: map[string]auth.Identity{
		"key-a": {Valid: true, Namespace: "ns", TaskQueues: []string{"queue-a"}},
		"key-b": {Valid: true, Namespace: "ns", TaskQueues: []string{"queue-b"}},
	}}
	cache := tokencache.New(time.Hour, 1000)
	defer cache.Close()
	interceptor := NewInterceptor(authr, cache, nil, nil)

	// A token registered for queue-a's identity...
	putCache(t, cache, []byte("tok-a"), tokencache.Entry{Namespace: "ns", TaskQueue: "queue-a"})

	// ...must be rejected when presented by queue-b's identity, even though
	// queue-b's own key is otherwise perfectly valid.
	req := &workflowservice.RespondActivityTaskCompletedRequest{Namespace: "ns", TaskToken: []byte("tok-a")}
	_, err, called := callInterceptor(t, interceptor, ctxWithBearer("key-b"),
		"/temporal.api.workflowservice.v1.WorkflowService/RespondActivityTaskCompleted",
		req, &workflowservice.RespondActivityTaskCompletedResponse{}, nil)
	if called {
		t.Fatalf("handler must not run for a token bound to a different identity")
	}
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied, got %v", err)
	}

	// A token never issued at all must also be rejected.
	req2 := &workflowservice.RespondActivityTaskCompletedRequest{Namespace: "ns", TaskToken: []byte("never-issued")}
	_, err, called = callInterceptor(t, interceptor, ctxWithBearer("key-a"),
		"/temporal.api.workflowservice.v1.WorkflowService/RespondActivityTaskCompleted",
		req2, &workflowservice.RespondActivityTaskCompletedResponse{}, nil)
	if called {
		t.Fatalf("handler must not run for an unknown token")
	}
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied, got %v", err)
	}

	// The rightful owner presenting its own token must succeed.
	req3 := &workflowservice.RespondActivityTaskCompletedRequest{Namespace: "ns", TaskToken: []byte("tok-a")}
	_, err, called = callInterceptor(t, interceptor, ctxWithBearer("key-a"),
		"/temporal.api.workflowservice.v1.WorkflowService/RespondActivityTaskCompleted",
		req3, &workflowservice.RespondActivityTaskCompletedResponse{}, nil)
	if !called {
		t.Fatalf("handler should have run for the token's rightful owner")
	}
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestInterceptor_TokenScopingAllowsAnyAuthorizedQueue(t *testing.T) {
	authr := &fakeAuthenticator{identities: map[string]auth.Identity{
		"key-ab": {Valid: true, Namespace: "ns", TaskQueues: []string{"queue-a", "queue-b"}},
	}}
	cache := tokencache.New(time.Hour, 1000)
	defer cache.Close()
	interceptor := NewInterceptor(authr, cache, nil, nil)

	for _, tt := range []struct {
		token     string
		taskQueue string
		wantAllow bool
	}{
		{token: "tok-a", taskQueue: "queue-a", wantAllow: true},
		{token: "tok-b", taskQueue: "queue-b", wantAllow: true},
		{token: "tok-c", taskQueue: "queue-c", wantAllow: false},
	} {
		t.Run(tt.token, func(t *testing.T) {
			putCache(t, cache, []byte(tt.token), tokencache.Entry{Namespace: "ns", TaskQueue: tt.taskQueue})

			req := &workflowservice.RespondActivityTaskCompletedRequest{Namespace: "ns", TaskToken: []byte(tt.token)}
			_, err, called := callInterceptor(t, interceptor, ctxWithBearer("key-ab"),
				"/temporal.api.workflowservice.v1.WorkflowService/RespondActivityTaskCompleted",
				req, &workflowservice.RespondActivityTaskCompletedResponse{}, nil)

			if tt.wantAllow {
				if !called || err != nil {
					t.Fatalf("expected token for %s to be allowed, called=%v err=%v", tt.taskQueue, called, err)
				}
				return
			}
			if called {
				t.Fatalf("handler must not run for token bound to unauthorized queue")
			}
			if status.Code(err) != codes.PermissionDenied {
				t.Fatalf("expected PermissionDenied, got %v", err)
			}
		})
	}
}

func TestInterceptor_TokenCacheGetErrorFailsClosed(t *testing.T) {
	authr := &fakeAuthenticator{identities: map[string]auth.Identity{
		"key-a": {Valid: true, Namespace: "ns", TaskQueues: []string{"queue-a"}},
	}}
	cache := newFakeTokenStore()
	cache.getErr = errors.New("cache read failed")
	interceptor := NewInterceptor(authr, cache, nil, nil)

	req := &workflowservice.RespondActivityTaskCompletedRequest{Namespace: "ns", TaskToken: []byte("tok-a")}
	_, err, called := callInterceptor(t, interceptor, ctxWithBearer("key-a"),
		"/temporal.api.workflowservice.v1.WorkflowService/RespondActivityTaskCompleted",
		req, &workflowservice.RespondActivityTaskCompletedResponse{}, nil)

	if called {
		t.Fatalf("handler must not run when token cache read fails")
	}
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("expected Unavailable, got %v", err)
	}
}

func TestInterceptor_TokenCachePutErrorFailsSuccessfulPoll(t *testing.T) {
	authr := &fakeAuthenticator{identities: map[string]auth.Identity{
		"key-a": {Valid: true, Namespace: "ns", TaskQueues: []string{"queue-a"}},
	}}
	cache := newFakeTokenStore()
	cache.putErr = errors.New("cache write failed")
	interceptor := NewInterceptor(authr, cache, nil, nil)

	req := &workflowservice.PollWorkflowTaskQueueRequest{Namespace: "ns", TaskQueue: &taskqueuepb.TaskQueue{Name: "queue-a"}}
	_, err, called := callInterceptor(t, interceptor, ctxWithBearer("key-a"),
		"/temporal.api.workflowservice.v1.WorkflowService/PollWorkflowTaskQueue",
		req, &workflowservice.PollWorkflowTaskQueueResponse{TaskToken: []byte("tok-a")}, nil)

	if !called {
		t.Fatalf("handler should have run before post-success token cache put")
	}
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("expected Unavailable, got %v", err)
	}
}

func TestInterceptor_TokenCacheDeleteErrorDoesNotFailTerminalRPC(t *testing.T) {
	authr := &fakeAuthenticator{identities: map[string]auth.Identity{
		"key-a": {Valid: true, Namespace: "ns", TaskQueues: []string{"queue-a"}},
	}}
	cache := newFakeTokenStore()
	cache.entries["tok-a"] = tokencache.Entry{Namespace: "ns", TaskQueue: "queue-a"}
	cache.deleteErr = errors.New("cache delete failed")
	interceptor := NewInterceptor(authr, cache, nil, nil)

	req := &workflowservice.RespondActivityTaskCompletedRequest{Namespace: "ns", TaskToken: []byte("tok-a")}
	_, err, called := callInterceptor(t, interceptor, ctxWithBearer("key-a"),
		"/temporal.api.workflowservice.v1.WorkflowService/RespondActivityTaskCompleted",
		req, &workflowservice.RespondActivityTaskCompletedResponse{}, nil)

	if !called {
		t.Fatalf("handler should have run for an authorized terminal RPC")
	}
	if err != nil {
		t.Fatalf("delete failure must not fail terminal RPC, got %v", err)
	}
}

func TestInterceptor_NexusResponsesUseTokenScoping(t *testing.T) {
	authr := &fakeAuthenticator{identities: map[string]auth.Identity{
		"key-a": {Valid: true, Namespace: "ns", TaskQueues: []string{"queue-a"}},
		"key-b": {Valid: true, Namespace: "ns", TaskQueues: []string{"queue-b"}},
	}}
	cache := tokencache.New(time.Hour, 1000)
	defer cache.Close()
	interceptor := NewInterceptor(authr, cache, nil, nil)

	putCache(t, cache, []byte("nexus-tok-a"), tokencache.Entry{Namespace: "ns", TaskQueue: "queue-a"})

	req := &workflowservice.RespondNexusTaskCompletedRequest{Namespace: "ns", TaskToken: []byte("nexus-tok-a")}
	_, err, called := callInterceptor(t, interceptor, ctxWithBearer("key-b"),
		"/temporal.api.workflowservice.v1.WorkflowService/RespondNexusTaskCompleted",
		req, &workflowservice.RespondNexusTaskCompletedResponse{}, nil)
	if called {
		t.Fatalf("handler must not run for a nexus token bound to a different identity")
	}
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied, got %v", err)
	}

	req2 := &workflowservice.RespondNexusTaskFailedRequest{Namespace: "ns", TaskToken: []byte("never-issued")}
	_, err, called = callInterceptor(t, interceptor, ctxWithBearer("key-a"),
		"/temporal.api.workflowservice.v1.WorkflowService/RespondNexusTaskFailed",
		req2, &workflowservice.RespondNexusTaskFailedResponse{}, nil)
	if called {
		t.Fatalf("handler must not run for an unknown nexus token")
	}
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied, got %v", err)
	}
}

func TestInterceptor_NexusResponsesEvictToken(t *testing.T) {
	tests := []struct {
		name   string
		method string
		req    any
		resp   any
	}{
		{
			name:   "completed",
			method: "/temporal.api.workflowservice.v1.WorkflowService/RespondNexusTaskCompleted",
			req:    &workflowservice.RespondNexusTaskCompletedRequest{Namespace: "ns", TaskToken: []byte("nexus-tok-a")},
			resp:   &workflowservice.RespondNexusTaskCompletedResponse{},
		},
		{
			name:   "failed",
			method: "/temporal.api.workflowservice.v1.WorkflowService/RespondNexusTaskFailed",
			req:    &workflowservice.RespondNexusTaskFailedRequest{Namespace: "ns", TaskToken: []byte("nexus-tok-a")},
			resp:   &workflowservice.RespondNexusTaskFailedResponse{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			authr := &fakeAuthenticator{identities: map[string]auth.Identity{
				"key-a": {Valid: true, Namespace: "ns", TaskQueues: []string{"queue-a"}},
			}}
			cache := tokencache.New(time.Hour, 1000)
			defer cache.Close()
			interceptor := NewInterceptor(authr, cache, nil, nil)

			putCache(t, cache, []byte("nexus-tok-a"), tokencache.Entry{Namespace: "ns", TaskQueue: "queue-a"})

			_, err, called := callInterceptor(t, interceptor, ctxWithBearer("key-a"),
				tt.method, tt.req, tt.resp, nil)
			if !called || err != nil {
				t.Fatalf("expected successful call, called=%v err=%v", called, err)
			}

			if _, ok := getCache(t, cache, []byte("nexus-tok-a")); ok {
				t.Fatalf("expected nexus token to be evicted after terminal response")
			}
		})
	}
}

func TestInterceptor_TerminalRPCEvictsToken(t *testing.T) {
	authr := &fakeAuthenticator{identities: map[string]auth.Identity{
		"key-a": {Valid: true, Namespace: "ns", TaskQueues: []string{"queue-a"}},
	}}
	cache := tokencache.New(time.Hour, 1000)
	defer cache.Close()
	interceptor := NewInterceptor(authr, cache, nil, nil)

	putCache(t, cache, []byte("tok-a"), tokencache.Entry{Namespace: "ns", TaskQueue: "queue-a"})

	req := &workflowservice.RespondActivityTaskCompletedRequest{Namespace: "ns", TaskToken: []byte("tok-a")}
	_, err, called := callInterceptor(t, interceptor, ctxWithBearer("key-a"),
		"/temporal.api.workflowservice.v1.WorkflowService/RespondActivityTaskCompleted",
		req, &workflowservice.RespondActivityTaskCompletedResponse{}, nil)
	if !called || err != nil {
		t.Fatalf("expected successful call, called=%v err=%v", called, err)
	}

	if _, ok := getCache(t, cache, []byte("tok-a")); ok {
		t.Fatalf("expected token to be evicted after a terminal Respond call")
	}
}

func TestInterceptor_HeartbeatDoesNotEvictToken(t *testing.T) {
	authr := &fakeAuthenticator{identities: map[string]auth.Identity{
		"key-a": {Valid: true, Namespace: "ns", TaskQueues: []string{"queue-a"}},
	}}
	cache := tokencache.New(time.Hour, 1000)
	defer cache.Close()
	interceptor := NewInterceptor(authr, cache, nil, nil)

	putCache(t, cache, []byte("tok-a"), tokencache.Entry{Namespace: "ns", TaskQueue: "queue-a"})

	req := &workflowservice.RecordActivityTaskHeartbeatRequest{Namespace: "ns", TaskToken: []byte("tok-a")}
	_, err, called := callInterceptor(t, interceptor, ctxWithBearer("key-a"),
		"/temporal.api.workflowservice.v1.WorkflowService/RecordActivityTaskHeartbeat",
		req, &workflowservice.RecordActivityTaskHeartbeatResponse{}, nil)
	if !called || err != nil {
		t.Fatalf("expected successful call, called=%v err=%v", called, err)
	}

	if _, ok := getCache(t, cache, []byte("tok-a")); !ok {
		t.Fatalf("expected token to remain live after a heartbeat")
	}
}

func TestInterceptor_HandlerErrorDoesNotMutateCache(t *testing.T) {
	authr := &fakeAuthenticator{identities: map[string]auth.Identity{
		"key-a": {Valid: true, Namespace: "ns", TaskQueues: []string{"queue-a"}},
	}}
	cache := tokencache.New(time.Hour, 1000)
	defer cache.Close()
	interceptor := NewInterceptor(authr, cache, nil, nil)

	putCache(t, cache, []byte("tok-a"), tokencache.Entry{Namespace: "ns", TaskQueue: "queue-a"})

	req := &workflowservice.RespondActivityTaskCompletedRequest{Namespace: "ns", TaskToken: []byte("tok-a")}
	_, err, called := callInterceptor(t, interceptor, ctxWithBearer("key-a"),
		"/temporal.api.workflowservice.v1.WorkflowService/RespondActivityTaskCompleted",
		req, nil, errors.New("upstream unavailable"))
	if !called {
		t.Fatalf("expected handler to run")
	}
	if err == nil {
		t.Fatalf("expected the handler error to propagate")
	}

	if _, ok := getCache(t, cache, []byte("tok-a")); !ok {
		t.Fatalf("expected token to remain cached when the upstream call fails")
	}
}

func TestInterceptor_EagerDispatchTokensAreRegistered(t *testing.T) {
	authr := &fakeAuthenticator{identities: map[string]auth.Identity{
		"key-a": {Valid: true, Namespace: "ns", TaskQueues: []string{"queue-a", "queue-b"}},
	}}
	cache := tokencache.New(time.Hour, 1000)
	defer cache.Close()
	interceptor := NewInterceptor(authr, cache, nil, nil)

	putCache(t, cache, []byte("wt-tok"), tokencache.Entry{Namespace: "ns", TaskQueue: "queue-b"})

	resp := &workflowservice.RespondWorkflowTaskCompletedResponse{
		WorkflowTask: &workflowservice.PollWorkflowTaskQueueResponse{TaskToken: []byte("new-wt-tok")},
		ActivityTasks: []*workflowservice.PollActivityTaskQueueResponse{
			{TaskToken: []byte("eager-activity-tok")},
		},
	}

	req := &workflowservice.RespondWorkflowTaskCompletedRequest{Namespace: "ns", TaskToken: []byte("wt-tok")}
	_, err, called := callInterceptor(t, interceptor, ctxWithBearer("key-a"),
		"/temporal.api.workflowservice.v1.WorkflowService/RespondWorkflowTaskCompleted",
		req, resp, nil)
	if !called || err != nil {
		t.Fatalf("expected successful call, called=%v err=%v", called, err)
	}

	for _, tok := range [][]byte{[]byte("new-wt-tok"), []byte("eager-activity-tok")} {
		entry, ok := getCache(t, cache, tok)
		if !ok || entry.Namespace != "ns" || entry.TaskQueue != "queue-b" {
			t.Fatalf("expected eager-dispatch token %s to be registered, got %+v (found=%v)", tok, entry, ok)
		}
	}
}

func TestInterceptor_DeniesCommandTargetingDifferentQueue(t *testing.T) {
	authr := &fakeAuthenticator{identities: map[string]auth.Identity{
		"key-a": {Valid: true, Namespace: "ns", TaskQueues: []string{"queue-a", "queue-b"}},
	}}
	cache := tokencache.New(time.Hour, 1000)
	defer cache.Close()
	interceptor := NewInterceptor(authr, cache, nil, nil)

	// The task token itself is legitimately bound to queue-a, but the
	// emitted command tries to schedule an activity on queue-b.
	putCache(t, cache, []byte("wt-tok"), tokencache.Entry{Namespace: "ns", TaskQueue: "queue-a"})

	req := &workflowservice.RespondWorkflowTaskCompletedRequest{
		Namespace: "ns",
		TaskToken: []byte("wt-tok"),
		Commands: []*commandpb.Command{
			{
				Attributes: &commandpb.Command_ScheduleActivityTaskCommandAttributes{
					ScheduleActivityTaskCommandAttributes: &commandpb.ScheduleActivityTaskCommandAttributes{
						TaskQueue: &taskqueuepb.TaskQueue{Name: "queue-b"},
					},
				},
			},
		},
	}

	_, err, called := callInterceptor(t, interceptor, ctxWithBearer("key-a"),
		"/temporal.api.workflowservice.v1.WorkflowService/RespondWorkflowTaskCompleted",
		req, &workflowservice.RespondWorkflowTaskCompletedResponse{}, nil)

	if called {
		t.Fatalf("handler must not run when a command targets a different task queue")
	}
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied, got %v", err)
	}

	// The valid token must still be usable afterwards - a denied call must
	// not have consumed it.
	if _, ok := getCache(t, cache, []byte("wt-tok")); !ok {
		t.Fatalf("expected token to remain cached after a command-validation denial")
	}
}

func TestInterceptor_AllowsCommandTargetingOwnQueue(t *testing.T) {
	authr := &fakeAuthenticator{identities: map[string]auth.Identity{
		"key-a": {Valid: true, Namespace: "ns", TaskQueues: []string{"queue-a"}},
	}}
	cache := tokencache.New(time.Hour, 1000)
	defer cache.Close()
	interceptor := NewInterceptor(authr, cache, nil, nil)

	putCache(t, cache, []byte("wt-tok"), tokencache.Entry{Namespace: "ns", TaskQueue: "queue-a"})

	req := &workflowservice.RespondWorkflowTaskCompletedRequest{
		Namespace: "ns",
		TaskToken: []byte("wt-tok"),
		Commands: []*commandpb.Command{
			{
				Attributes: &commandpb.Command_ScheduleActivityTaskCommandAttributes{
					ScheduleActivityTaskCommandAttributes: &commandpb.ScheduleActivityTaskCommandAttributes{
						TaskQueue: &taskqueuepb.TaskQueue{Name: "queue-a"},
					},
				},
			},
		},
	}

	_, err, called := callInterceptor(t, interceptor, ctxWithBearer("key-a"),
		"/temporal.api.workflowservice.v1.WorkflowService/RespondWorkflowTaskCompleted",
		req, &workflowservice.RespondWorkflowTaskCompletedResponse{}, nil)

	if !called || err != nil {
		t.Fatalf("expected successful call, called=%v err=%v", called, err)
	}
}

type fakeVerifier struct {
	err  error
	reqs []toolpolicy.Request
}

func (f *fakeVerifier) Verify(_ context.Context, req toolpolicy.Request) error {
	f.reqs = append(f.reqs, req)
	return f.err
}

func scheduleActivity(taskQueue string) *commandpb.Command {
	return &commandpb.Command{
		Attributes: &commandpb.Command_ScheduleActivityTaskCommandAttributes{
			ScheduleActivityTaskCommandAttributes: &commandpb.ScheduleActivityTaskCommandAttributes{
				ActivityType: &commonpb.ActivityType{Name: "SendEmail"},
				TaskQueue:    &taskqueuepb.TaskQueue{Name: taskQueue},
			},
		},
	}
}

func scheduleNexus() *commandpb.Command {
	return &commandpb.Command{
		Attributes: &commandpb.Command_ScheduleNexusOperationCommandAttributes{
			ScheduleNexusOperationCommandAttributes: &commandpb.ScheduleNexusOperationCommandAttributes{
				Endpoint: "payments", Service: "billing", Operation: "Charge",
			},
		},
	}
}

func startChild(taskQueue string) *commandpb.Command {
	return &commandpb.Command{
		Attributes: &commandpb.Command_StartChildWorkflowExecutionCommandAttributes{
			StartChildWorkflowExecutionCommandAttributes: &commandpb.StartChildWorkflowExecutionCommandAttributes{
				TaskQueue: &taskqueuepb.TaskQueue{Name: taskQueue},
			},
		},
	}
}

// completeWorkflowTask polls a workflow task for wf-1 on queue-a (so its token
// is registered with the workflow ID) and completes it with commands.
func completeWorkflowTask(t *testing.T, verifier toolpolicy.Verifier, commands ...*commandpb.Command) (error, bool) {
	t.Helper()
	authr := &fakeAuthenticator{identities: map[string]auth.Identity{
		"key-a": {Valid: true, Namespace: "ns", TaskQueues: []string{"queue-a", "queue-b"}, Subject: "fleet-a"},
	}}
	cache := tokencache.New(time.Hour, 1000)
	defer cache.Close()
	interceptor := NewInterceptor(authr, cache, verifier, nil)

	_, err, _ := callInterceptor(t, interceptor, ctxWithBearer("key-a"),
		"/temporal.api.workflowservice.v1.WorkflowService/PollWorkflowTaskQueue",
		&workflowservice.PollWorkflowTaskQueueRequest{Namespace: "ns", TaskQueue: &taskqueuepb.TaskQueue{Name: "queue-a"}},
		&workflowservice.PollWorkflowTaskQueueResponse{TaskToken: []byte("wt-tok"), WorkflowExecution: &commonpb.WorkflowExecution{WorkflowId: "wf-1"}}, nil)
	if err != nil {
		t.Fatalf("poll: %v", err)
	}

	req := &workflowservice.RespondWorkflowTaskCompletedRequest{Namespace: "ns", TaskToken: []byte("wt-tok"), Commands: commands}
	_, err, called := callInterceptor(t, interceptor, ctxWithBearer("key-a"),
		"/temporal.api.workflowservice.v1.WorkflowService/RespondWorkflowTaskCompleted",
		req, &workflowservice.RespondWorkflowTaskCompletedResponse{}, nil)
	return err, called
}

func TestInterceptor_ToolCallsGoToVerifier(t *testing.T) {
	verifier := &fakeVerifier{}
	err, called := completeWorkflowTask(t, verifier, scheduleActivity("queue-a"), scheduleNexus(), scheduleActivity("trusted-tools"))
	if !called || err != nil {
		t.Fatalf("expected the verifier's allow to forward the call, called=%v err=%v", called, err)
	}

	if len(verifier.reqs) != 1 {
		t.Fatalf("expected one verifier call, got %d", len(verifier.reqs))
	}
	got := verifier.reqs[0]
	if got.Identity.Subject != "fleet-a" || got.TaskQueue != "queue-a" || got.WorkflowID != "wf-1" {
		t.Fatalf("unexpected verifier request: %+v", got)
	}
	var names []string
	for _, c := range got.Calls {
		names = append(names, c.Name)
	}
	if want := []string{"payments/billing/Charge", "trusted-tools/SendEmail"}; !slices.Equal(names, want) {
		t.Fatalf("tool calls %v, want %v", names, want)
	}
}

func TestInterceptor_NoToolCallsSkipsVerifier(t *testing.T) {
	verifier := &fakeVerifier{err: toolpolicy.DeniedError{Reason: "must not be asked"}}
	err, called := completeWorkflowTask(t, verifier, scheduleActivity("queue-a"))
	if !called || err != nil {
		t.Fatalf("expected a same-queue activity to pass, called=%v err=%v", called, err)
	}
	if len(verifier.reqs) != 0 {
		t.Fatalf("verifier must not be called without tool calls")
	}
}

func TestInterceptor_LocalRulesApplyRegardlessOfVerifier(t *testing.T) {
	verifier := &fakeVerifier{}
	err, called := completeWorkflowTask(t, verifier, startChild("queue-b"), scheduleNexus())
	if called {
		t.Fatalf("handler must not run for a cross-queue child workflow")
	}
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied, got %v", err)
	}
	if len(verifier.reqs) != 0 {
		t.Fatalf("verifier must not be called when the local rules already deny")
	}
}

func TestInterceptor_DefaultVerifier(t *testing.T) {
	if err, called := completeWorkflowTask(t, nil, scheduleNexus()); !called || err != nil {
		t.Fatalf("default mode must allow Nexus calls, called=%v err=%v", called, err)
	}
	err, called := completeWorkflowTask(t, nil, scheduleActivity("trusted-tools"))
	if called || status.Code(err) != codes.PermissionDenied {
		t.Fatalf("default mode must deny cross-queue activities, called=%v err=%v", called, err)
	}
}

func TestInterceptor_VerifierDenies(t *testing.T) {
	err, called := completeWorkflowTask(t, &fakeVerifier{err: toolpolicy.DeniedError{Reason: "no payments"}}, scheduleNexus())
	if called {
		t.Fatalf("handler must not run when the verifier denies")
	}
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied, got %v", err)
	}
	if got := status.Convert(err).Message(); got != "access denied: no payments" {
		t.Fatalf("unexpected message %q", got)
	}
}

func TestInterceptor_VerifierUnavailableFailsClosed(t *testing.T) {
	err, called := completeWorkflowTask(t, &fakeVerifier{err: toolpolicy.UnavailableError{Err: errors.New("timeout")}}, scheduleNexus())
	if called {
		t.Fatalf("handler must not run when the verifier is unavailable")
	}
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("expected Unavailable, got %v", err)
	}
}

// With Escalations in front of the verifier, an escalated call holds the
// workflow task open: Unavailable (the worker retries) until a human resolves
// it, then the retried task passes, or is denied.
func TestInterceptor_EscalationWaitsThenResolves(t *testing.T) {
	for _, approve := range []bool{true, false} {
		inner := &fakeVerifier{err: toolpolicy.DeniedError{Reason: "pending human review: sensitive table", Escalated: true}}
		escalations := &toolpolicy.Escalations{Inner: inner}

		for range 2 {
			err, called := completeWorkflowTask(t, escalations, scheduleActivity("trusted-tools"))
			if called || status.Code(err) != codes.Unavailable {
				t.Fatalf("pending escalation must be Unavailable, called=%v err=%v", called, err)
			}
			if got := status.Convert(err).Message(); !strings.Contains(got, "awaiting human approval") || !strings.Contains(got, "sensitive table") {
				t.Fatalf("unexpected message %q", got)
			}
		}

		pending := escalations.Decisions(true)
		if len(pending) != 1 || pending[0].WorkflowID != "wf-1" || pending[0].Namespace != "ns" {
			t.Fatalf("unexpected pending decisions: %+v", pending)
		}
		if err := escalations.Resolve(pending[0].ID, approve, "no"); err != nil {
			t.Fatalf("Resolve: %v", err)
		}

		err, called := completeWorkflowTask(t, escalations, scheduleActivity("trusted-tools"))
		if approve {
			if !called || err != nil {
				t.Fatalf("approved call must pass, called=%v err=%v", called, err)
			}
		} else {
			if called || status.Code(err) != codes.PermissionDenied {
				t.Fatalf("denied call must be PermissionDenied, called=%v err=%v", called, err)
			}
			if got := status.Convert(err).Message(); got != "access denied: denied by human reviewer: no" {
				t.Fatalf("unexpected message %q", got)
			}
		}
		if len(inner.reqs) != 1 {
			t.Fatalf("verifier must be asked once, got %d", len(inner.reqs))
		}
	}
}

// Without Escalations an escalation stays an ordinary denial.
func TestInterceptor_EscalationDeniedWithoutEscalations(t *testing.T) {
	err, called := completeWorkflowTask(t, &fakeVerifier{err: toolpolicy.DeniedError{Reason: "pending human review: x", Escalated: true}}, scheduleNexus())
	if called || status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied, called=%v err=%v", called, err)
	}
}

func TestInterceptor_GetSystemInfoNeedsOnlyValidIdentity(t *testing.T) {
	authr := &fakeAuthenticator{identities: map[string]auth.Identity{
		"key-a": {Valid: true, Namespace: "ns", TaskQueues: []string{"queue-a"}},
	}}
	cache := tokencache.New(time.Hour, 1000)
	defer cache.Close()
	interceptor := NewInterceptor(authr, cache, nil, nil)

	_, err, called := callInterceptor(t, interceptor, ctxWithBearer("key-a"),
		"/temporal.api.workflowservice.v1.WorkflowService/GetSystemInfo",
		&workflowservice.GetSystemInfoRequest{}, &workflowservice.GetSystemInfoResponse{}, nil)

	if !called || err != nil {
		t.Fatalf("expected successful call, called=%v err=%v", called, err)
	}
}

// captureLogs swaps the default slog logger for a JSON handler writing to buf
// for the duration of the test, restoring the original afterward.
func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	buf := &bytes.Buffer{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return buf
}

// logLinesWithMsg parses buf as newline-delimited JSON log records and returns
// those whose "msg" equals msg.
func logLinesWithMsg(t *testing.T, buf *bytes.Buffer, msg string) []map[string]any {
	t.Helper()
	var matched []map[string]any
	for _, line := range bytes.Split(bytes.TrimSpace(buf.Bytes()), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var entry map[string]any
		if err := json.Unmarshal(line, &entry); err != nil {
			t.Fatalf("parsing log line %q: %v", line, err)
		}
		if entry["msg"] == msg {
			matched = append(matched, entry)
		}
	}
	return matched
}

func TestInterceptor_LogsCloudActionPerBillableCommand(t *testing.T) {
	authr := &fakeAuthenticator{identities: map[string]auth.Identity{
		"key-a": {Valid: true, Namespace: "ns", TaskQueues: []string{"queue-a"}, Subject: "worker-a"},
	}}
	cache := tokencache.New(time.Hour, 1000)
	defer cache.Close()
	interceptor := NewInterceptor(authr, cache, nil, nil)
	putCache(t, cache, []byte("wt-tok"), tokencache.Entry{Namespace: "ns", TaskQueue: "queue-a"})

	buf := captureLogs(t)

	req := &workflowservice.RespondWorkflowTaskCompletedRequest{
		Namespace: "ns",
		TaskToken: []byte("wt-tok"),
		Commands: []*commandpb.Command{
			{Attributes: &commandpb.Command_ScheduleActivityTaskCommandAttributes{
				ScheduleActivityTaskCommandAttributes: &commandpb.ScheduleActivityTaskCommandAttributes{
					TaskQueue: &taskqueuepb.TaskQueue{Name: "queue-a"},
				},
			}},
			// Not billable - must not produce a line.
			{Attributes: &commandpb.Command_CompleteWorkflowExecutionCommandAttributes{}},
		},
	}

	_, err, called := callInterceptor(t, interceptor, ctxWithBearer("key-a"),
		"/temporal.api.workflowservice.v1.WorkflowService/RespondWorkflowTaskCompleted",
		req, &workflowservice.RespondWorkflowTaskCompletedResponse{}, nil)
	if !called || err != nil {
		t.Fatalf("expected successful call, called=%v err=%v", called, err)
	}

	lines := logLinesWithMsg(t, buf, "cloud action consumed")
	if len(lines) != 1 {
		t.Fatalf("expected 1 cloud action line, got %d: %s", len(lines), buf.String())
	}
	got := lines[0]
	if got["action"] != actions.ScheduleActivity {
		t.Fatalf("action = %v, want %q", got["action"], actions.ScheduleActivity)
	}
	// JSON numbers decode as float64.
	if got["actions"] != float64(1) {
		t.Fatalf("actions = %v, want 1", got["actions"])
	}
	if got["namespace"] != "ns" || got["task_queue"] != "queue-a" || got["subject"] != "worker-a" {
		t.Fatalf("identity fields wrong: %+v", got)
	}
}

func TestInterceptor_PollEmitsNoCloudAction(t *testing.T) {
	authr := &fakeAuthenticator{identities: map[string]auth.Identity{
		"key-a": {Valid: true, Namespace: "ns", TaskQueues: []string{"queue-a"}},
	}}
	cache := tokencache.New(time.Hour, 1000)
	defer cache.Close()
	interceptor := NewInterceptor(authr, cache, nil, nil)

	buf := captureLogs(t)

	req := &workflowservice.PollWorkflowTaskQueueRequest{Namespace: "ns", TaskQueue: &taskqueuepb.TaskQueue{Name: "queue-a"}}
	_, err, called := callInterceptor(t, interceptor, ctxWithBearer("key-a"),
		"/temporal.api.workflowservice.v1.WorkflowService/PollWorkflowTaskQueue",
		req, &workflowservice.PollWorkflowTaskQueueResponse{}, nil)
	if !called || err != nil {
		t.Fatalf("expected successful poll, called=%v err=%v", called, err)
	}

	if lines := logLinesWithMsg(t, buf, "cloud action consumed"); len(lines) != 0 {
		t.Fatalf("expected no cloud action lines for a poll, got %d: %s", len(lines), buf.String())
	}
}

func TestInterceptor_PollAllowsOwnStickyQueue(t *testing.T) {
	authr := &fakeAuthenticator{identities: map[string]auth.Identity{
		"key-a": {Valid: true, Namespace: "ns", TaskQueues: []string{"queue-a"}},
	}}
	cache := tokencache.New(time.Hour, 1000)
	defer cache.Close()
	interceptor := NewInterceptor(authr, cache, nil, nil)

	req := &workflowservice.PollWorkflowTaskQueueRequest{
		Namespace: "ns",
		TaskQueue: &taskqueuepb.TaskQueue{
			Name:       "some-host:some-random-worker-uuid",
			Kind:       enums.TASK_QUEUE_KIND_STICKY,
			NormalName: "queue-a",
		},
	}
	_, err, called := callInterceptor(t, interceptor, ctxWithBearer("key-a"),
		"/temporal.api.workflowservice.v1.WorkflowService/PollWorkflowTaskQueue",
		req, &workflowservice.PollWorkflowTaskQueueResponse{}, nil)

	if !called || err != nil {
		t.Fatalf("expected sticky poll for own normal queue to be allowed, called=%v err=%v", called, err)
	}
}

func TestInterceptor_PollAllowsStickyQueueForAnyAuthorizedNormalQueue(t *testing.T) {
	authr := &fakeAuthenticator{identities: map[string]auth.Identity{
		"key-a": {Valid: true, Namespace: "ns", TaskQueues: []string{"queue-a", "queue-b"}},
	}}
	cache := tokencache.New(time.Hour, 1000)
	defer cache.Close()
	interceptor := NewInterceptor(authr, cache, nil, nil)

	req := &workflowservice.PollWorkflowTaskQueueRequest{
		Namespace: "ns",
		TaskQueue: &taskqueuepb.TaskQueue{
			Name:       "some-host:some-random-worker-uuid",
			Kind:       enums.TASK_QUEUE_KIND_STICKY,
			NormalName: "queue-b",
		},
	}
	_, err, called := callInterceptor(t, interceptor, ctxWithBearer("key-a"),
		"/temporal.api.workflowservice.v1.WorkflowService/PollWorkflowTaskQueue",
		req, &workflowservice.PollWorkflowTaskQueueResponse{TaskToken: []byte("sticky-tok")}, nil)

	if !called || err != nil {
		t.Fatalf("expected sticky poll for authorized normal queue to be allowed, called=%v err=%v", called, err)
	}
	entry, ok := getCache(t, cache, []byte("sticky-tok"))
	if !ok || entry.Namespace != "ns" || entry.TaskQueue != "queue-b" {
		t.Fatalf("expected sticky token to be cached under normal queue, got %+v (found=%v)", entry, ok)
	}
}

func TestInterceptor_PollDeniesStickyQueueForDifferentNormalQueue(t *testing.T) {
	authr := &fakeAuthenticator{identities: map[string]auth.Identity{
		"key-a": {Valid: true, Namespace: "ns", TaskQueues: []string{"queue-a"}},
	}}
	cache := tokencache.New(time.Hour, 1000)
	defer cache.Close()
	interceptor := NewInterceptor(authr, cache, nil, nil)

	// Even if the caller fabricates a NormalName equal to a *different*
	// queue than its own, it must still be denied.
	req := &workflowservice.PollWorkflowTaskQueueRequest{
		Namespace: "ns",
		TaskQueue: &taskqueuepb.TaskQueue{
			Name:       "victim-host:victim-worker-uuid",
			Kind:       enums.TASK_QUEUE_KIND_STICKY,
			NormalName: "queue-b",
		},
	}
	_, err, called := callInterceptor(t, interceptor, ctxWithBearer("key-a"),
		"/temporal.api.workflowservice.v1.WorkflowService/PollWorkflowTaskQueue",
		req, &workflowservice.PollWorkflowTaskQueueResponse{}, nil)

	if called {
		t.Fatalf("handler must not run for a sticky poll declaring a different normal queue")
	}
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied, got %v", err)
	}
}

func TestInterceptor_DescribeNamespaceScopedToOwnNamespace(t *testing.T) {
	authr := &fakeAuthenticator{identities: map[string]auth.Identity{
		"key-a": {Valid: true, Namespace: "ns-a", TaskQueues: []string{"queue-a"}},
	}}
	cache := tokencache.New(time.Hour, 1000)
	defer cache.Close()
	interceptor := NewInterceptor(authr, cache, nil, nil)

	_, err, called := callInterceptor(t, interceptor, ctxWithBearer("key-a"),
		"/temporal.api.workflowservice.v1.WorkflowService/DescribeNamespace",
		&workflowservice.DescribeNamespaceRequest{Namespace: "ns-a"}, &workflowservice.DescribeNamespaceResponse{}, nil)
	if !called || err != nil {
		t.Fatalf("expected successful call for own namespace, called=%v err=%v", called, err)
	}

	_, err, called = callInterceptor(t, interceptor, ctxWithBearer("key-a"),
		"/temporal.api.workflowservice.v1.WorkflowService/DescribeNamespace",
		&workflowservice.DescribeNamespaceRequest{Namespace: "ns-b"}, &workflowservice.DescribeNamespaceResponse{}, nil)
	if called {
		t.Fatalf("handler must not run for a cross-namespace DescribeNamespace call")
	}
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied, got %v", err)
	}
}

// TestInterceptor_DoesNotLeakIdentityIntoOutgoingMetadata guards the
// property that the interceptor only ever attaches the authenticated
// Identity via context.WithValue (consumed via IdentityFromContext for
// logging) - it must never place credentials or identity data into gRPC
// outgoing metadata itself, since only the upstream client interceptor
// (internal/upstream) should ever set outbound auth headers.
func TestInterceptor_DoesNotLeakIdentityIntoOutgoingMetadata(t *testing.T) {
	authr := &fakeAuthenticator{identities: map[string]auth.Identity{
		"key-a": {Valid: true, Namespace: "ns", TaskQueues: []string{"queue-a"}, Subject: "worker-fleet-a"},
	}}
	cache := tokencache.New(time.Hour, 1000)
	defer cache.Close()
	interceptor := NewInterceptor(authr, cache, nil, nil)

	var sawOutgoing bool
	handler := func(ctx context.Context, req any) (any, error) {
		_, sawOutgoing = metadata.FromOutgoingContext(ctx)
		id, ok := IdentityFromContext(ctx)
		if !ok || id.Subject != "worker-fleet-a" {
			t.Fatalf("expected identity to be attached to context, got %+v (ok=%v)", id, ok)
		}
		return &workflowservice.GetSystemInfoResponse{}, nil
	}

	_, err := interceptor(ctxWithBearer("key-a"), &workflowservice.GetSystemInfoRequest{}, &grpc.UnaryServerInfo{
		FullMethod: "/temporal.api.workflowservice.v1.WorkflowService/GetSystemInfo",
	}, handler)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if sawOutgoing {
		t.Fatalf("interceptor must not attach outgoing gRPC metadata itself")
	}
}
