// Package config loads and validates the proxy's environment-variable
// configuration.
package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	// Upstream (proxy -> Temporal server) auth modes.
	AuthModeNone   = "none"
	AuthModeAPIKey = "api-key"

	// Worker-facing auth modes: how downstream workers authenticate to the
	// proxy. Distinct from the upstream AuthMode* values above.
	WorkerAuthModeStatic = "static"
	WorkerAuthModeJWT    = "jwt"
	// WorkerAuthModeSubstrateJWT accepts Substrate actor JWTs (resolved via
	// the auth file's "actors" section) and, chained after them, the file's
	// static keys.
	WorkerAuthModeSubstrateJWT = "substrate-jwt"

	TLSModePlaintext = "plaintext"
	TLSModeTLS       = "tls"

	TokenCacheBackendLocal  = "local"
	TokenCacheBackendValkey = "valkey"
)

// UpstreamConfig configures the proxy's connection to the real Temporal
// server.
type UpstreamConfig struct {
	Addr string

	AuthMode string // AuthModeNone | AuthModeAPIKey
	APIKey   string // required when AuthMode == AuthModeAPIKey

	TLSMode       string // TLSModePlaintext | TLSModeTLS
	TLSCAFile     string
	TLSSkipVerify bool
	TLSServerName string
}

// DownstreamConfig configures the proxy's worker-facing listener.
type DownstreamConfig struct {
	ListenAddr string

	TLSMode  string // TLSModePlaintext | TLSModeTLS
	CertFile string
	KeyFile  string
}

// ValkeyConfig configures the remote token-cache backend.
type ValkeyConfig struct {
	Addrs        []string
	Password     string
	TLSMode      string // TLSModePlaintext | TLSModeTLS
	TLSCAFile    string
	DialTimeout  time.Duration
	ReadTimeout  time.Duration
	WriteTimeout time.Duration
}

// Config is the fully validated proxy configuration.
type Config struct {
	Upstream   UpstreamConfig
	Downstream DownstreamConfig

	// WorkerAuthMode selects how downstream workers authenticate:
	// WorkerAuthModeStatic (API keys), WorkerAuthModeJWT (Google ID tokens)
	// or WorkerAuthModeSubstrateJWT (Substrate actor JWTs, then API keys).
	WorkerAuthMode string
	StaticAuthFile string
	JWTAudience    string
	// SubstrateIssuer is the OIDC discovery base of the actor JWT issuer;
	// SubstrateAudience the audience the egress gateway mints for.
	SubstrateIssuer   string
	SubstrateAudience string

	TokenCacheBackend string
	TokenCacheTTL     time.Duration
	TokenCacheMaxSize int
	Valkey            ValkeyConfig

	// Agents configures live registration of agents, proxy-side polling and
	// wake/idle. Disabled when AdminListenAddr is empty.
	Agents AgentsConfig

	LogLevel string
}

// Agent credential modes.
const (
	AgentAuthStatic       = "static"
	AgentAuthSubstrateJWT = "substrate-jwt"
)

// AgentsConfig configures live agent registration, proxy-side polling and
// wake/idle.
type AgentsConfig struct {
	AdminListenAddr string
	AdminTokenFile  string
	StorePath       string
	// AuthMode is how agents' sandboxes authenticate: a static key per
	// agent, or a Substrate actor JWT whose subject is in the registration
	// (issuer and audience from TEMPORAL_PROXY_SUBSTRATE_*).
	AuthMode string // AgentAuthStatic | AgentAuthSubstrateJWT
	// PolicyMode is "enforce" (default) or "audit": log what the agent
	// command policy would deny and forward it anyway (never in production).
	PolicyMode string
	// Wake/idle: see agents.Options.
	DefaultIdleTimeout time.Duration
	WorkerPollTimeout  time.Duration
	MaxHeldPolls       int
	// WorkerSilentTimeout: an awake agent with work waiting whose worker has
	// not polled for this long is treated as a dead sandbox and cycled.
	WorkerSilentTimeout time.Duration
}

// Enabled reports whether live agent registration is on.
func (a AgentsConfig) Enabled() bool { return a.AdminListenAddr != "" }

// Load reads configuration from environment variables, applies defaults,
// and validates the result. All problems are collected and returned
// together so a misconfigured deployment fails with one clear message
// rather than one env var at a time.
func Load() (Config, error) {
	cfg := Config{
		Upstream: UpstreamConfig{
			Addr:     getEnv("TEMPORAL_PROXY_UPSTREAM_ADDR", "127.0.0.1:7233"),
			AuthMode: getEnv("TEMPORAL_PROXY_UPSTREAM_AUTH_MODE", AuthModeNone),
			APIKey:   os.Getenv("TEMPORAL_PROXY_UPSTREAM_API_KEY"),

			TLSMode:       getEnv("TEMPORAL_PROXY_UPSTREAM_TLS_MODE", TLSModePlaintext),
			TLSCAFile:     os.Getenv("TEMPORAL_PROXY_UPSTREAM_TLS_CA_FILE"),
			TLSServerName: os.Getenv("TEMPORAL_PROXY_UPSTREAM_TLS_SERVER_NAME"),
		},
		Downstream: DownstreamConfig{
			ListenAddr: getEnv("TEMPORAL_PROXY_LISTEN_ADDR", "127.0.0.1:7243"),
			TLSMode:    getEnv("TEMPORAL_PROXY_DOWNSTREAM_TLS_MODE", TLSModePlaintext),
			CertFile:   os.Getenv("TEMPORAL_PROXY_DOWNSTREAM_TLS_CERT_FILE"),
			KeyFile:    os.Getenv("TEMPORAL_PROXY_DOWNSTREAM_TLS_KEY_FILE"),
		},
		WorkerAuthMode:    getEnv("TEMPORAL_PROXY_AUTH_MODE", WorkerAuthModeStatic),
		StaticAuthFile:    getEnv("TEMPORAL_PROXY_STATIC_AUTH_FILE", defaultStaticAuthFile()),
		JWTAudience:       os.Getenv("TEMPORAL_PROXY_JWT_AUDIENCE"),
		SubstrateIssuer:   os.Getenv("TEMPORAL_PROXY_SUBSTRATE_ISSUER"),
		SubstrateAudience: os.Getenv("TEMPORAL_PROXY_SUBSTRATE_AUDIENCE"),
		TokenCacheBackend: getEnv(
			"TEMPORAL_PROXY_TOKEN_CACHE_BACKEND",
			TokenCacheBackendLocal,
		),
		Valkey: ValkeyConfig{
			Addrs:     getEnvList("TEMPORAL_PROXY_VALKEY_ADDRS"),
			Password:  os.Getenv("TEMPORAL_PROXY_VALKEY_PASSWORD"),
			TLSMode:   getEnv("TEMPORAL_PROXY_VALKEY_TLS_MODE", TLSModeTLS),
			TLSCAFile: os.Getenv("TEMPORAL_PROXY_VALKEY_TLS_CA_FILE"),
		},
		LogLevel: getEnv("TEMPORAL_PROXY_LOG_LEVEL", "info"),
		Agents: AgentsConfig{
			AdminListenAddr: os.Getenv("TEMPORAL_PROXY_ADMIN_LISTEN_ADDR"),
			AdminTokenFile:  os.Getenv("TEMPORAL_PROXY_ADMIN_TOKEN_FILE"),
			StorePath:       getEnv("TEMPORAL_PROXY_STORE_PATH", "proxy.db"),
			AuthMode:        getEnv("TEMPORAL_PROXY_AGENT_AUTH_MODE", AgentAuthStatic),
			PolicyMode:      getEnv("TEMPORAL_PROXY_AGENT_POLICY_MODE", "enforce"),
		},
	}

	var errs []error
	var err error

	if cfg.Agents.DefaultIdleTimeout, err = getEnvDuration("TEMPORAL_PROXY_DEFAULT_IDLE_TIMEOUT", 60*time.Second); err != nil {
		errs = append(errs, err)
	}
	if cfg.Agents.WorkerPollTimeout, err = getEnvDuration("TEMPORAL_PROXY_WORKER_POLL_TIMEOUT", 60*time.Second); err != nil {
		errs = append(errs, err)
	}
	if cfg.Agents.MaxHeldPolls, err = getEnvInt("TEMPORAL_PROXY_MAX_HELD_POLLS", 10); err != nil {
		errs = append(errs, err)
	}
	if cfg.Agents.WorkerSilentTimeout, err = getEnvDuration("TEMPORAL_PROXY_WORKER_SILENT_TIMEOUT", 2*time.Minute); err != nil {
		errs = append(errs, err)
	}

	skipVerify, err := getEnvBool("TEMPORAL_PROXY_UPSTREAM_TLS_SKIP_VERIFY", false)
	if err != nil {
		errs = append(errs, err)
	}
	cfg.Upstream.TLSSkipVerify = skipVerify

	ttl, err := getEnvDuration("TEMPORAL_PROXY_TOKEN_CACHE_TTL", time.Hour)
	if err != nil {
		errs = append(errs, err)
	}
	cfg.TokenCacheTTL = ttl

	maxSize, err := getEnvInt("TEMPORAL_PROXY_TOKEN_CACHE_MAX_SIZE", 100_000)
	if err != nil {
		errs = append(errs, err)
	}
	cfg.TokenCacheMaxSize = maxSize

	valkeyDialTimeout, err := getEnvDuration("TEMPORAL_PROXY_VALKEY_DIAL_TIMEOUT", 5*time.Second)
	if err != nil {
		errs = append(errs, err)
	}
	cfg.Valkey.DialTimeout = valkeyDialTimeout

	valkeyReadTimeout, err := getEnvDuration("TEMPORAL_PROXY_VALKEY_READ_TIMEOUT", 2*time.Second)
	if err != nil {
		errs = append(errs, err)
	}
	cfg.Valkey.ReadTimeout = valkeyReadTimeout

	valkeyWriteTimeout, err := getEnvDuration("TEMPORAL_PROXY_VALKEY_WRITE_TIMEOUT", 2*time.Second)
	if err != nil {
		errs = append(errs, err)
	}
	cfg.Valkey.WriteTimeout = valkeyWriteTimeout

	errs = append(errs, cfg.validate()...)

	if len(errs) > 0 {
		return Config{}, errors.Join(errs...)
	}
	return cfg, nil
}

func (c Config) validate() []error {
	var errs []error

	switch c.Upstream.AuthMode {
	case AuthModeNone:
	case AuthModeAPIKey:
		if c.Upstream.APIKey == "" {
			errs = append(errs, errors.New("TEMPORAL_PROXY_UPSTREAM_API_KEY is required when TEMPORAL_PROXY_UPSTREAM_AUTH_MODE=api-key"))
		}
	default:
		errs = append(errs, fmt.Errorf("TEMPORAL_PROXY_UPSTREAM_AUTH_MODE: invalid value %q (want %q or %q)", c.Upstream.AuthMode, AuthModeNone, AuthModeAPIKey))
	}

	switch c.Upstream.TLSMode {
	case TLSModePlaintext, TLSModeTLS:
	default:
		errs = append(errs, fmt.Errorf("TEMPORAL_PROXY_UPSTREAM_TLS_MODE: invalid value %q (want %q or %q)", c.Upstream.TLSMode, TLSModePlaintext, TLSModeTLS))
	}

	switch c.Downstream.TLSMode {
	case TLSModePlaintext:
	case TLSModeTLS:
		if c.Downstream.CertFile == "" || c.Downstream.KeyFile == "" {
			errs = append(errs, errors.New("TEMPORAL_PROXY_DOWNSTREAM_TLS_CERT_FILE and TEMPORAL_PROXY_DOWNSTREAM_TLS_KEY_FILE are required when TEMPORAL_PROXY_DOWNSTREAM_TLS_MODE=tls"))
		}
	default:
		errs = append(errs, fmt.Errorf("TEMPORAL_PROXY_DOWNSTREAM_TLS_MODE: invalid value %q (want %q or %q)", c.Downstream.TLSMode, TLSModePlaintext, TLSModeTLS))
	}

	if c.Agents.Enabled() {
		if c.Agents.AdminTokenFile == "" {
			errs = append(errs, errors.New("TEMPORAL_PROXY_ADMIN_TOKEN_FILE is required when TEMPORAL_PROXY_ADMIN_LISTEN_ADDR is set"))
		}
		switch c.Agents.AuthMode {
		case AgentAuthStatic:
		case AgentAuthSubstrateJWT:
			if c.SubstrateIssuer == "" || c.SubstrateAudience == "" {
				errs = append(errs, errors.New("TEMPORAL_PROXY_SUBSTRATE_ISSUER and TEMPORAL_PROXY_SUBSTRATE_AUDIENCE are required when TEMPORAL_PROXY_AGENT_AUTH_MODE=substrate-jwt"))
			}
		default:
			errs = append(errs, fmt.Errorf("TEMPORAL_PROXY_AGENT_AUTH_MODE: invalid value %q (want %q or %q)", c.Agents.AuthMode, AgentAuthStatic, AgentAuthSubstrateJWT))
		}
		if c.Agents.PolicyMode != "enforce" && c.Agents.PolicyMode != "audit" {
			errs = append(errs, fmt.Errorf("TEMPORAL_PROXY_AGENT_POLICY_MODE must be enforce or audit, got %q", c.Agents.PolicyMode))
		}
	}

	if c.StaticAuthFile == "" && !c.Agents.Enabled() {
		errs = append(errs, errors.New("TEMPORAL_PROXY_STATIC_AUTH_FILE is required (it configures the shipped Authenticators)"))
	}

	switch c.WorkerAuthMode {
	case WorkerAuthModeStatic:
	case WorkerAuthModeJWT:
		if c.JWTAudience == "" {
			errs = append(errs, errors.New("TEMPORAL_PROXY_JWT_AUDIENCE is required when TEMPORAL_PROXY_AUTH_MODE=jwt"))
		}
	case WorkerAuthModeSubstrateJWT:
		if c.SubstrateIssuer == "" || c.SubstrateAudience == "" {
			errs = append(errs, errors.New("TEMPORAL_PROXY_SUBSTRATE_ISSUER and TEMPORAL_PROXY_SUBSTRATE_AUDIENCE are required when TEMPORAL_PROXY_AUTH_MODE=substrate-jwt"))
		}
	default:
		errs = append(errs, fmt.Errorf("TEMPORAL_PROXY_AUTH_MODE: invalid value %q (want %q, %q or %q)", c.WorkerAuthMode, WorkerAuthModeStatic, WorkerAuthModeJWT, WorkerAuthModeSubstrateJWT))
	}

	if c.TokenCacheTTL <= 0 {
		errs = append(errs, errors.New("TEMPORAL_PROXY_TOKEN_CACHE_TTL must be positive"))
	}

	if c.TokenCacheMaxSize <= 0 {
		errs = append(errs, errors.New("TEMPORAL_PROXY_TOKEN_CACHE_MAX_SIZE must be positive"))
	}

	switch c.TokenCacheBackend {
	case TokenCacheBackendLocal:
	case TokenCacheBackendValkey:
		if len(c.Valkey.Addrs) == 0 {
			errs = append(errs, errors.New("TEMPORAL_PROXY_VALKEY_ADDRS is required when TEMPORAL_PROXY_TOKEN_CACHE_BACKEND=valkey"))
		}
	default:
		errs = append(errs, fmt.Errorf("TEMPORAL_PROXY_TOKEN_CACHE_BACKEND: invalid value %q (want %q or %q)", c.TokenCacheBackend, TokenCacheBackendLocal, TokenCacheBackendValkey))
	}

	switch c.Valkey.TLSMode {
	case TLSModePlaintext, TLSModeTLS:
	default:
		errs = append(errs, fmt.Errorf("TEMPORAL_PROXY_VALKEY_TLS_MODE: invalid value %q (want %q or %q)", c.Valkey.TLSMode, TLSModePlaintext, TLSModeTLS))
	}

	if c.Valkey.DialTimeout <= 0 {
		errs = append(errs, errors.New("TEMPORAL_PROXY_VALKEY_DIAL_TIMEOUT must be positive"))
	}
	if c.Valkey.ReadTimeout <= 0 {
		errs = append(errs, errors.New("TEMPORAL_PROXY_VALKEY_READ_TIMEOUT must be positive"))
	}
	if c.Valkey.WriteTimeout <= 0 {
		errs = append(errs, errors.New("TEMPORAL_PROXY_VALKEY_WRITE_TIMEOUT must be positive"))
	}

	return errs
}

// defaultStaticAuthFile returns the path to the static auth file bundled into
// the container image. ko copies cmd/temporal-proxy/kodata into the image and
// sets KO_DATA_PATH to its location at runtime, so the shipped default works
// out of the box; outside a ko image KO_DATA_PATH is unset and the file must be
// provided explicitly via TEMPORAL_PROXY_STATIC_AUTH_FILE.
func defaultStaticAuthFile() string {
	if dir := os.Getenv("KO_DATA_PATH"); dir != "" {
		return filepath.Join(dir, "static-auth.json")
	}
	return ""
}

func getEnv(key, def string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return def
}

func getEnvList(key string) []string {
	v, ok := os.LookupEnv(key)
	if !ok {
		return nil
	}

	parts := strings.Split(v, ",")
	values := make([]string, 0, len(parts))
	for _, part := range parts {
		if value := strings.TrimSpace(part); value != "" {
			values = append(values, value)
		}
	}
	return values
}

func getEnvBool(key string, def bool) (bool, error) {
	v, ok := os.LookupEnv(key)
	if !ok {
		return def, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("%s: invalid boolean value %q", key, v)
	}
	return b, nil
}

func getEnvInt(key string, def int) (int, error) {
	v, ok := os.LookupEnv(key)
	if !ok {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("%s: invalid integer value %q", key, v)
	}
	return n, nil
}

func getEnvDuration(key string, def time.Duration) (time.Duration, error) {
	v, ok := os.LookupEnv(key)
	if !ok {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%s: invalid duration value %q", key, v)
	}
	return d, nil
}
