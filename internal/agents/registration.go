package agents

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Registration is what the agent host tells the proxy about one agent
// (RegisterAgent). It is persisted, so a proxy restart does not
// forget agents.
type Registration struct {
	AgentID string `json:"agent_id"`
	// Exactly one of Subject (Substrate actor JWT `sub`, actor/<atespace>/<name>)
	// or StaticKeyHash (sha256 hex of a static bearer key) identifies the
	// sandbox's credential. RegisterAgent accepts a raw static_key and stores
	// only its hash.
	Subject       string `json:"subject,omitempty"`
	StaticKeyHash string `json:"static_key_hash,omitempty"`
	Namespace     string `json:"namespace"`
	TaskQueue     string `json:"task_queue"`
	// Lifecycle is the workflow the proxy calls to suspend and resume the
	// agent's sandbox, and its handler names (see the contract in lifecycle.go).
	Lifecycle LifecycleTarget `json:"lifecycle"`
	// AgentWorkflowID is the agent's main workflow; its history is readable
	// even before the proxy has seen a task of it.
	AgentWorkflowID       string   `json:"agent_workflow_id"`
	AllowedNexusEndpoints []string `json:"allowed_nexus_endpoints"`
	// Command policy beyond Nexus (see AgentPolicy). Empty for generated
	// agents, which may only call Nexus operations.
	AllowedActivityTaskQueues []string        `json:"allowed_activity_task_queues,omitempty"`
	AllowedChildWorkflows     []ChildWorkflow `json:"allowed_child_workflows,omitempty"`
	AllowedSearchAttributes   []string        `json:"allowed_search_attributes,omitempty"`
	IdleTimeout               time.Duration   `json:"idle_timeout"`
	// WorkflowTaskTimeout of the agent workflow (start-to-close). The proxy
	// uses it to expire tasks it handed out and never saw answered.
	WorkflowTaskTimeout time.Duration `json:"workflow_task_timeout"`
	CreatedAt           time.Time     `json:"created_at"`
}

// UnmarshalJSON also reads records stored before the lifecycle target existed
// (top-level sandbox_workflow_id).
func (r *Registration) UnmarshalJSON(b []byte) error {
	type plain Registration
	var v struct {
		plain
		LegacySandboxWorkflowID string `json:"sandbox_workflow_id"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	*r = Registration(v.plain)
	if r.Lifecycle.WorkflowID == "" {
		r.Lifecycle.WorkflowID = v.LegacySandboxWorkflowID
	}
	return nil
}

// HashKey returns the stored form of a static key.
func HashKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

// ChildWorkflow is one allowed child: a workflow type on a task queue. An
// empty TaskQueue means the agent's own queue (the child runs in the sandbox).
type ChildWorkflow struct {
	WorkflowType string `json:"workflow_type"`
	TaskQueue    string `json:"task_queue,omitempty"`
}

// AllowsChild reports whether the agent may start workflowType on taskQueue;
// ownQueue is the agent's task queue.
func (r *Registration) AllowsChild(workflowType, taskQueue, ownQueue string) bool {
	for _, c := range r.AllowedChildWorkflows {
		q := c.TaskQueue
		if q == "" {
			q = ownQueue
		}
		if c.WorkflowType == workflowType && q == taskQueue {
			return true
		}
	}
	return false
}

// AllowsEndpoint reports whether the agent may schedule Nexus operations on ep.
func (r *Registration) AllowsEndpoint(ep string) bool {
	return slices.Contains(r.AllowedNexusEndpoints, ep)
}

// Validate checks required fields.
func (r *Registration) Validate() error {
	switch {
	case r.AgentID == "":
		return errors.New("agent_id is required")
	case r.Namespace == "":
		return errors.New("namespace is required")
	case r.TaskQueue == "":
		return errors.New("task_queue is required")
	case r.Lifecycle.WorkflowID == "":
		return errors.New("lifecycle.workflow_id is required")
	case r.AgentWorkflowID == "":
		return errors.New("agent_workflow_id is required")
	case (r.Subject == "") == (r.StaticKeyHash == ""):
		return errors.New("exactly one of subject or static_key is required")
	}
	return nil
}

// Store persists registrations.
type Store interface {
	Put(r *Registration) error
	Delete(agentID string) error
	List() ([]*Registration, error)
	Close() error
}

var bucket = []byte("agents")

// BoltStore is a Store backed by a local bbolt file.
type BoltStore struct{ db *bolt.DB }

// OpenBoltStore opens (creating if needed) the store at path.
func OpenBoltStore(path string) (*BoltStore, error) {
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("agents: open store %s: %w", path, err)
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists(bucket)
		return err
	}); err != nil {
		db.Close()
		return nil, err
	}
	return &BoltStore{db: db}, nil
}

func (s *BoltStore) Put(r *Registration) error {
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(bucket).Put([]byte(r.AgentID), data) })
}

func (s *BoltStore) Delete(agentID string) error {
	return s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(bucket).Delete([]byte(agentID)) })
}

func (s *BoltStore) List() ([]*Registration, error) {
	var out []*Registration
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucket).ForEach(func(_, v []byte) error {
			r := &Registration{}
			if err := json.Unmarshal(v, r); err != nil {
				return err
			}
			out = append(out, r)
			return nil
		})
	})
	return out, err
}

func (s *BoltStore) Close() error { return s.db.Close() }

// MemStore is an in-memory Store for tests.
type MemStore struct{ m map[string]*Registration }

func NewMemStore() *MemStore { return &MemStore{m: map[string]*Registration{}} }

func (s *MemStore) Put(r *Registration) error {
	c := *r
	s.m[r.AgentID] = &c
	return nil
}
func (s *MemStore) Delete(id string) error { delete(s.m, id); return nil }
func (s *MemStore) List() ([]*Registration, error) {
	var out []*Registration
	for _, r := range s.m {
		c := *r
		out = append(out, &c)
	}
	return out, nil
}
func (s *MemStore) Close() error { return nil }
