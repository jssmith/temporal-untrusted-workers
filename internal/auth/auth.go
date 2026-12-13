// Package auth defines the pluggable identity model used to authorize
// downstream (worker-facing) calls to the proxy.
package auth

import "context"

// Identity is the result of resolving an API key presented by a downstream
// caller. A valid Identity pins the caller to exactly one namespace and one or
// more task queues; the proxy rejects any call that would touch anything else.
type Identity struct {
	Valid      bool
	Namespace  string
	TaskQueues []string
	// Subject is an optional human-readable identifier for the credential,
	// used only for logging/audit.
	Subject string
	// AgentID is set for identities of live-registered agents (the agent
	// registry). Such identities get the narrower agent RPC allowlist and
	// their agent's command policy.
	AgentID string
}

// Chain tries each Authenticator in order and returns the first valid
// identity. An error from one authenticator does not stop the chain; it is
// returned only if no authenticator yields a valid identity.
type Chain []Authenticator

// Authenticate implements Authenticator.
func (c Chain) Authenticate(ctx context.Context, apiKey string) (Identity, error) {
	var firstErr error
	for _, a := range c {
		id, err := a.Authenticate(ctx, apiKey)
		if err == nil && id.Valid {
			return id, nil
		}
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return Identity{}, firstErr
}

// AllowsTaskQueue reports whether the identity is authorized for taskQueue.
func (i Identity) AllowsTaskQueue(taskQueue string) bool {
	for _, allowed := range i.TaskQueues {
		if allowed == taskQueue {
			return true
		}
	}
	return false
}

// Authenticator resolves an API key extracted from incoming request
// metadata into an Identity. Implementations are free to back this with a
// static config, a database, a secrets manager, etc. - the proxy only
// depends on this interface.
type Authenticator interface {
	Authenticate(ctx context.Context, apiKey string) (Identity, error)
}
