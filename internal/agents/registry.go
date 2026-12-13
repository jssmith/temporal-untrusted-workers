package agents

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"

	"github.com/02strich/temporal-untrusted-workers/internal/auth"
)

// ErrConflict is returned when RegisterAgent changes an immutable field.
var ErrConflict = errors.New("conflicting registration")

// Registry holds the live agents. It is the Authenticator for agent
// credentials (static keys or Substrate subjects) and the persistence front.
type Registry struct {
	opts  *Options
	store Store

	mu        sync.RWMutex
	agents    map[string]*Agent
	byKeyHash map[string]*Agent
	bySubject map[string]*Agent
}

// NewRegistry creates an empty registry; call Restore to load the store.
func NewRegistry(store Store, opts Options) *Registry {
	return &Registry{
		opts:      opts.withDefaults(),
		store:     store,
		agents:    map[string]*Agent{},
		byKeyHash: map[string]*Agent{},
		bySubject: map[string]*Agent{},
	}
}

// Options returns the effective options.
func (r *Registry) Options() *Options { return r.opts }

// Register adds an agent or, for an existing agent_id, updates its mutable
// fields (command policy lists, credential).
// Idempotent. Returns true when the agent is new.
func (r *Registry) Register(reg *Registration) (bool, error) {
	if err := reg.Validate(); err != nil {
		return false, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if a, ok := r.agents[reg.AgentID]; ok {
		old := a.Registration()
		if old.Namespace != reg.Namespace || old.TaskQueue != reg.TaskQueue || old.AgentWorkflowID != reg.AgentWorkflowID {
			return false, fmt.Errorf("%w: agent %q is registered with a different queue or workflow ids", ErrConflict, reg.AgentID)
		}
		c := *reg
		c.CreatedAt = old.CreatedAt
		if err := r.store.Put(&c); err != nil {
			return false, err
		}
		r.unindexLocked(a, old)
		a.updateRegistration(&c)
		r.indexLocked(a, &c)
		return false, nil
	}
	for _, other := range r.agents {
		if other.reg.TaskQueue == reg.TaskQueue && other.reg.Namespace == reg.Namespace {
			return false, fmt.Errorf("%w: task queue %q already belongs to agent %q", ErrConflict, reg.TaskQueue, other.reg.AgentID)
		}
	}
	c := *reg
	if c.CreatedAt.IsZero() {
		c.CreatedAt = r.opts.Now()
	}
	if err := r.store.Put(&c); err != nil {
		return false, err
	}
	a := newAgent(&c, r.opts)
	r.agents[c.AgentID] = a
	r.indexLocked(a, &c)
	slog.Info("agent registered", "agent_id", c.AgentID, "task_queue", c.TaskQueue)
	return true, nil
}

func (r *Registry) indexLocked(a *Agent, reg *Registration) {
	if reg.StaticKeyHash != "" {
		r.byKeyHash[reg.StaticKeyHash] = a
	}
	if reg.Subject != "" {
		r.bySubject[reg.Subject] = a
	}
}

func (r *Registry) unindexLocked(a *Agent, reg *Registration) {
	if r.byKeyHash[reg.StaticKeyHash] == a {
		delete(r.byKeyHash, reg.StaticKeyHash)
	}
	if r.bySubject[reg.Subject] == a {
		delete(r.bySubject, reg.Subject)
	}
}

// Deregister removes the agent: its credential stops working and its state
// is deleted. Unknown agents are not an error.
func (r *Registry) Deregister(agentID string) error {
	r.mu.Lock()
	a, ok := r.agents[agentID]
	if ok {
		delete(r.agents, agentID)
		r.unindexLocked(a, a.reg)
	}
	err := r.store.Delete(agentID)
	r.mu.Unlock()
	if ok {
		slog.Info("agent deregistered", "agent_id", agentID)
	}
	return err
}

// Get returns the agent or nil.
func (r *Registry) Get(agentID string) *Agent {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.agents[agentID]
}

// List returns all agents sorted by id.
func (r *Registry) List() []*Agent {
	r.mu.RLock()
	out := make([]*Agent, 0, len(r.agents))
	for _, a := range r.agents {
		out = append(out, a)
	}
	r.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].ID() < out[j].ID() })
	return out
}

// Len returns the number of agents.
func (r *Registry) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.agents)
}

// Restore loads registrations from the store.
func (r *Registry) Restore(context.Context) error {
	regs, err := r.store.List()
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, reg := range regs {
		if _, ok := r.agents[reg.AgentID]; ok {
			continue
		}
		a := newAgent(reg, r.opts)
		r.agents[reg.AgentID] = a
		r.indexLocked(a, reg)
	}
	slog.Info("restored agents", "count", len(regs))
	return nil
}

// Close releases the registry (the store keeps the agents).
func (r *Registry) Close() {}

func identityFor(a *Agent) auth.Identity {
	reg := a.Registration()
	return auth.Identity{
		Valid:      true,
		Namespace:  reg.Namespace,
		TaskQueues: []string{reg.TaskQueue},
		Subject:    "agent:" + reg.AgentID,
		AgentID:    reg.AgentID,
	}
}

// Authenticate implements auth.Authenticator for static per-agent keys.
func (r *Registry) Authenticate(_ context.Context, apiKey string) (auth.Identity, error) {
	r.mu.RLock()
	a := r.byKeyHash[HashKey(apiKey)]
	r.mu.RUnlock()
	if a == nil {
		return auth.Identity{}, nil
	}
	return identityFor(a), nil
}

// AuthenticateSubject resolves a verified Substrate actor subject.
func (r *Registry) AuthenticateSubject(subject string) (auth.Identity, bool) {
	r.mu.RLock()
	a := r.bySubject[subject]
	r.mu.RUnlock()
	if a == nil {
		return auth.Identity{}, false
	}
	return identityFor(a), true
}
