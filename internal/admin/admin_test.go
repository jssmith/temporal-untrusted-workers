package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/02strich/temporal-untrusted-workers/internal/agents"
)

func TestAdminAPI(t *testing.T) {
	reg := agents.NewRegistry(agents.NewMemStore(), agents.Options{})
	defer reg.Close()
	h := Handler(reg, "secret", http.NotFoundHandler())
	do := func(method, path, tok string, body any) *httptest.ResponseRecorder {
		var b bytes.Buffer
		if body != nil {
			json.NewEncoder(&b).Encode(body)
		}
		r := httptest.NewRequest(method, path, &b)
		if tok != "" {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	body := RegisterRequest{AgentID: "a1", StaticKey: "k", Namespace: "default", TaskQueue: "sandbox-1",
		AgentWorkflowID: "agent-a1", AllowedNexusEndpoints: []string{"human"}}
	if w := do("POST", "/v1/agents", "", body); w.Code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", w.Code)
	}
	if w := do("POST", "/v1/agents", "wrong", body); w.Code != http.StatusUnauthorized {
		t.Fatalf("bad token: %d", w.Code)
	}
	if w := do("POST", "/v1/agents", "secret", body); w.Code != http.StatusCreated {
		t.Fatalf("register: %d %s", w.Code, w.Body)
	}
	if w := do("POST", "/v1/agents", "secret", body); w.Code != http.StatusOK {
		t.Fatalf("re-register: %d %s", w.Code, w.Body)
	}
	w := do("GET", "/v1/agents/a1", "secret", nil)
	var info agents.Info
	json.Unmarshal(w.Body.Bytes(), &info)
	if w.Code != 200 || info.Registration.StaticKeyHash == "" || info.Registration.StaticKeyHash == "k" {
		t.Fatalf("get: %d %s", w.Code, w.Body)
	}
	if w := do("GET", "/v1/agents", "secret", nil); w.Code != 200 || !bytes.Contains(w.Body.Bytes(), []byte(`"a1"`)) {
		t.Fatalf("list: %d %s", w.Code, w.Body)
	}
	if w := do("DELETE", "/v1/agents/a1", "secret", nil); w.Code != http.StatusNoContent {
		t.Fatalf("delete: %d", w.Code)
	}
	if w := do("DELETE", "/v1/agents/a1", "secret", nil); w.Code != http.StatusNoContent {
		t.Fatalf("delete again: %d", w.Code)
	}
	if w := do("GET", "/v1/agents/a1", "secret", nil); w.Code != http.StatusNotFound {
		t.Fatalf("get deleted: %d", w.Code)
	}
	if w := do("POST", "/v1/agents", "secret", map[string]any{"agent_id": "x"}); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid: %d", w.Code)
	}
	// The command policy lists.
	w = do("POST", "/v1/agents", "secret", map[string]any{"agent_id": "a2", "static_key": "k2", "namespace": "default",
		"task_queue": "sandbox-2", "agent_workflow_id": "agent-a2", "allowed_activity_task_queues": []string{"tools"},
		"allowed_child_workflows": []map[string]string{{"workflow_type": "SubAgent"}}, "allowed_search_attributes": []string{"SessionTitle"}})
	json.Unmarshal(w.Body.Bytes(), &info)
	if w.Code != http.StatusCreated || info.Registration.AllowedActivityTaskQueues[0] != "tools" ||
		!info.Registration.AllowsChild("SubAgent", "sandbox-2", "sandbox-2") || info.Registration.AllowedSearchAttributes[0] != "SessionTitle" {
		t.Fatalf("policy lists: %d %s", w.Code, w.Body)
	}
	if w := do("GET", "/healthz", "", nil); w.Code != 200 {
		t.Fatalf("healthz: %d", w.Code)
	}
}
