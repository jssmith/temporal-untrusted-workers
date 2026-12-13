package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
)

// staticKeyEntry is the JSON shape of one entry in a static auth file.
type staticKeyEntry struct {
	Namespace  string   `json:"namespace"`
	TaskQueues []string `json:"task_queues"`
	Subject    string   `json:"subject"`
}

// authFileConfig is the JSON shape of the unified auth file. "keys" maps raw
// API keys to their settings (used by StaticAuthenticator); "emails" maps
// verified email addresses to the same settings (used by JWTAuthenticator);
// "actors" maps Substrate actor subjects to the same settings (used by
// SubstrateJWTAuthenticator). All sections are optional, and a deployment
// uses only the ones that match its configured auth mode.
//
//	{
//	  "keys":   {"wk_live_abc123...":        {"namespace": "default", "task_queues": ["my-task-queue"], "subject": "worker-fleet-a"}},
//	  "emails": {"sa@project.iam.gserviceaccount.com": {"namespace": "default", "task_queues": ["my-task-queue"], "subject": "worker-fleet-a"}},
//	  "actors": {"actor/my-atespace/sandbox-1": {"namespace": "default", "task_queues": ["sandbox-1"]}}
//	}
type authFileConfig struct {
	Keys   map[string]staticKeyEntry `json:"keys"`
	Emails map[string]staticKeyEntry `json:"emails"`
	Actors map[string]staticKeyEntry `json:"actors"`
}

// loadAuthFile reads and parses the unified auth file at path.
func loadAuthFile(path string) (authFileConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return authFileConfig{}, fmt.Errorf("auth: reading auth file: %w", err)
	}

	var cfg authFileConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return authFileConfig{}, fmt.Errorf("auth: parsing auth file: %w", err)
	}
	return cfg, nil
}

// buildIdentities turns a section of auth-file entries into resolved
// Identities. The returned map is keyed by sha256(lookupKey) hex when hash is
// true (for secret API keys, so raw keys aren't resident as map keys) and by
// the raw lookup key otherwise (for non-secret email addresses).
func buildIdentities(entries map[string]staticKeyEntry, hash bool) (map[string]Identity, error) {
	identities := make(map[string]Identity, len(entries))
	for lookupKey, entry := range entries {
		if entry.Namespace == "" {
			return nil, fmt.Errorf("auth: auth file: entry %q is missing namespace", lookupKey)
		}
		taskQueues, err := validateTaskQueues(lookupKey, entry.TaskQueues)
		if err != nil {
			return nil, err
		}
		mapKey := lookupKey
		if hash {
			mapKey = hashKey(lookupKey)
		}
		identities[mapKey] = Identity{
			Valid:      true,
			Namespace:  entry.Namespace,
			TaskQueues: taskQueues,
			Subject:    entry.Subject,
		}
	}
	return identities, nil
}

func validateTaskQueues(lookupKey string, taskQueues []string) ([]string, error) {
	if len(taskQueues) == 0 {
		return nil, fmt.Errorf("auth: auth file: entry %q is missing task_queues", lookupKey)
	}
	out := make([]string, len(taskQueues))
	for i, taskQueue := range taskQueues {
		if taskQueue == "" {
			return nil, fmt.Errorf("auth: auth file: entry %q has empty task_queues[%d]", lookupKey, i)
		}
		out[i] = taskQueue
	}
	return out, nil
}

// StaticAuthenticator authenticates API keys against a fixed, file-loaded
// table. It is the Authenticator implementation shipped out of the box;
// production deployments may prefer a database- or secrets-manager-backed
// implementation instead, since this loads the whole key table into memory
// at startup and never refreshes it.
type StaticAuthenticator struct {
	// keyed by sha256(apiKey) hex, so raw keys aren't resident as map keys.
	identities map[string]Identity
}

// NewStaticAuthenticatorFromFile loads the "keys" section of the unified auth
// JSON file.
func NewStaticAuthenticatorFromFile(path string) (*StaticAuthenticator, error) {
	cfg, err := loadAuthFile(path)
	if err != nil {
		return nil, err
	}

	identities, err := buildIdentities(cfg.Keys, true)
	if err != nil {
		return nil, err
	}

	return &StaticAuthenticator{identities: identities}, nil
}

// Authenticate implements Authenticator.
func (s *StaticAuthenticator) Authenticate(_ context.Context, apiKey string) (Identity, error) {
	identity, ok := s.identities[hashKey(apiKey)]
	if !ok {
		return Identity{}, nil
	}
	return identity, nil
}

func hashKey(apiKey string) string {
	sum := sha256.Sum256([]byte(apiKey))
	return hex.EncodeToString(sum[:])
}
