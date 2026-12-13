// Package admin serves the agent-registration API that only the trusted
// agent-host worker can reach. It listens on its own port, separate from the
// worker-facing gRPC listener, and requires its own bearer token.
//
//	POST   /v1/agents        RegisterAgent  (idempotent on agent_id)
//	GET    /v1/agents        ListAgents
//	GET    /v1/agents/{id}   GetAgent
//	DELETE /v1/agents/{id}   DeregisterAgent (unknown id is not an error)
//	GET    /metrics          Prometheus (no auth)
//	GET    /healthz          liveness (no auth)
package admin

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/02strich/temporal-untrusted-workers/internal/agents"
)

// RegisterRequest is the RegisterAgent body. Durations are seconds.
type RegisterRequest struct {
	AgentID   string                 `json:"agent_id"`
	Subject   string                 `json:"subject,omitempty"`
	StaticKey string                 `json:"static_key,omitempty"`
	Namespace string                 `json:"namespace"`
	TaskQueue string                 `json:"task_queue"`
	Lifecycle agents.LifecycleTarget `json:"lifecycle"`
	// SandboxWorkflowID is the older spelling of lifecycle.workflow_id.
	SandboxWorkflowID          string                 `json:"sandbox_workflow_id,omitempty"`
	AgentWorkflowID            string                 `json:"agent_workflow_id"`
	AllowedNexusEndpoints      []string               `json:"allowed_nexus_endpoints"`
	AllowedActivityTaskQueues  []string               `json:"allowed_activity_task_queues,omitempty"`
	AllowedChildWorkflows      []agents.ChildWorkflow `json:"allowed_child_workflows,omitempty"`
	AllowedSearchAttributes    []string               `json:"allowed_search_attributes,omitempty"`
	IdleTimeoutSeconds         float64                `json:"idle_timeout_seconds,omitempty"`
	WorkflowTaskTimeoutSeconds float64                `json:"workflow_task_timeout_seconds,omitempty"`
}

// Handler returns the admin HTTP handler. token is required on the /v1 API.
func Handler(reg *agents.Registry, token string, metrics http.Handler) http.Handler {
	if metrics == nil {
		metrics = promhttp.Handler()
	}
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", metrics)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })
	api := http.NewServeMux()
	api.HandleFunc("POST /v1/agents", func(w http.ResponseWriter, r *http.Request) {
		var req RegisterRequest
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			httpErr(w, http.StatusBadRequest, err)
			return
		}
		rg := &agents.Registration{
			AgentID:                   req.AgentID,
			Subject:                   req.Subject,
			Namespace:                 req.Namespace,
			TaskQueue:                 req.TaskQueue,
			Lifecycle:                 req.Lifecycle,
			AgentWorkflowID:           req.AgentWorkflowID,
			AllowedNexusEndpoints:     req.AllowedNexusEndpoints,
			AllowedActivityTaskQueues: req.AllowedActivityTaskQueues,
			AllowedChildWorkflows:     req.AllowedChildWorkflows,
			AllowedSearchAttributes:   req.AllowedSearchAttributes,
			IdleTimeout:               secs(req.IdleTimeoutSeconds),
			WorkflowTaskTimeout:       secs(req.WorkflowTaskTimeoutSeconds),
		}
		if rg.Lifecycle.WorkflowID == "" {
			rg.Lifecycle.WorkflowID = req.SandboxWorkflowID
		}
		if req.StaticKey != "" {
			rg.StaticKeyHash = agents.HashKey(req.StaticKey)
		}
		created, err := reg.Register(rg)
		if err != nil {
			code := http.StatusBadRequest
			if errors.Is(err, agents.ErrConflict) {
				code = http.StatusConflict
			}
			httpErr(w, code, err)
			return
		}
		code := http.StatusOK
		if created {
			code = http.StatusCreated
		}
		writeJSON(w, code, reg.Get(req.AgentID).Info())
	})
	api.HandleFunc("GET /v1/agents", func(w http.ResponseWriter, _ *http.Request) {
		list := reg.List()
		out := make([]agents.Info, 0, len(list))
		for _, a := range list {
			out = append(out, a.Info())
		}
		writeJSON(w, http.StatusOK, map[string]any{"agents": out})
	})
	api.HandleFunc("GET /v1/agents/{id}", func(w http.ResponseWriter, r *http.Request) {
		a := reg.Get(r.PathValue("id"))
		if a == nil {
			httpErr(w, http.StatusNotFound, errors.New("agent not found"))
			return
		}
		writeJSON(w, http.StatusOK, a.Info())
	})
	api.HandleFunc("DELETE /v1/agents/{id}", func(w http.ResponseWriter, r *http.Request) {
		if err := reg.Deregister(r.PathValue("id")); err != nil {
			httpErr(w, http.StatusInternalServerError, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.Handle("/v1/", requireToken(token, api))
	return mux
}

func secs(f float64) time.Duration { return time.Duration(f * float64(time.Second)) }

func requireToken(token string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if token == "" || subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
			httpErr(w, http.StatusUnauthorized, errors.New("unauthorized"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Warn("admin: write response", "error", err)
	}
}

func httpErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}
