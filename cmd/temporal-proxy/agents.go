package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.temporal.io/api/workflowservice/v1"
	"go.temporal.io/sdk/client"

	"github.com/02strich/temporal-untrusted-workers/internal/admin"
	"github.com/02strich/temporal-untrusted-workers/internal/agents"
	"github.com/02strich/temporal-untrusted-workers/internal/auth"
	"github.com/02strich/temporal-untrusted-workers/internal/config"
	"github.com/02strich/temporal-untrusted-workers/internal/proxy"
	"github.com/02strich/temporal-untrusted-workers/internal/tokencache"
)

// setupAgents wires live registration, proxy-side polling and wake/idle.
// fileAuth (may be nil) keeps serving identities from the static auth file.
func setupAgents(ctx context.Context, cfg config.Config, up workflowservice.WorkflowServiceClient, cache tokencache.Store, fileAuth auth.Authenticator) (*agents.Registry, auth.Authenticator, proxy.InterceptorOptions, func(), error) {
	fail := func(err error) (*agents.Registry, auth.Authenticator, proxy.InterceptorOptions, func(), error) {
		return nil, nil, proxy.InterceptorOptions{}, nil, err
	}
	tokenBytes, err := os.ReadFile(cfg.Agents.AdminTokenFile)
	if err != nil {
		return fail(fmt.Errorf("reading admin token: %w", err))
	}
	adminToken := strings.TrimSpace(string(tokenBytes))
	if adminToken == "" {
		return fail(errors.New("admin token file is empty"))
	}

	store, err := agents.OpenBoltStore(cfg.Agents.StorePath)
	if err != nil {
		return fail(err)
	}

	tc, err := dialLifecycleClient(cfg.Upstream)
	if err != nil {
		store.Close()
		return fail(fmt.Errorf("dialing lifecycle client: %w", err))
	}

	promReg := prometheus.NewRegistry()
	promReg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	metrics := agents.NewMetrics(promReg)

	var lifecycle agents.Lifecycle = &agents.TemporalLifecycle{Client: tc}
	if os.Getenv("TEMPORAL_PROXY_TEST_NOOP_LIFECYCLE") == "1" {
		// Test only (proxy soak tests): suspend/resume succeed without calling
		// the lifecycle workflow, so agents without sandboxes reach SUSPENDED.
		slog.Warn("TEMPORAL_PROXY_TEST_NOOP_LIFECYCLE=1: sandbox lifecycle calls are NOT made")
		lifecycle = agents.NoopLifecycle{}
	}
	registry := agents.NewRegistry(store, agents.Options{
		Upstream:            up,
		Lifecycle:           lifecycle,
		Tokens:              cache,
		Metrics:             metrics,
		DefaultIdleTimeout:  cfg.Agents.DefaultIdleTimeout,
		WorkerPollTimeout:   cfg.Agents.WorkerPollTimeout,
		MaxHeldPolls:        cfg.Agents.MaxHeldPolls,
		WorkerSilentTimeout: cfg.Agents.WorkerSilentTimeout,
	})
	if err := registry.Restore(ctx); err != nil {
		tc.Close()
		store.Close()
		return fail(fmt.Errorf("restoring agents: %w", err))
	}

	var agentAuth auth.Authenticator = registry
	if cfg.Agents.AuthMode == config.AgentAuthSubstrateJWT {
		agentAuth = auth.NewSubstrateJWTAuthenticator(cfg.SubstrateIssuer, cfg.SubstrateAudience, registry.AuthenticateSubject)
	}
	chain := auth.Chain{agentAuth}
	if fileAuth != nil {
		chain = append(chain, fileAuth)
	}

	srv := &http.Server{
		Addr:              cfg.Agents.AdminListenAddr,
		Handler:           admin.Handler(registry, adminToken, promhttp.HandlerFor(promReg, promhttp.HandlerOpts{})),
		ReadHeaderTimeout: 10 * time.Second,
	}
	ln, err := net.Listen("tcp", cfg.Agents.AdminListenAddr)
	if err != nil {
		registry.Close()
		tc.Close()
		store.Close()
		return fail(fmt.Errorf("admin listen: %w", err))
	}
	go func() {
		slog.Info("admin API listening", "addr", cfg.Agents.AdminListenAddr, "agents", registry.Len())
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("admin server", "error", err)
		}
	}()

	shutdown := func() {
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
		registry.Close()
		tc.Close()
		store.Close()
	}
	var policy agents.CommandValidator = agents.AgentPolicy{}
	if cfg.Agents.PolicyMode == "audit" {
		slog.Warn("agent command policy in AUDIT mode: denials are logged, not enforced")
		policy = agents.AuditOnly{Inner: policy}
	}
	validator := agents.Chain{agents.LogCommands{}, policy}
	return registry, chain, proxy.InterceptorOptions{Agents: registry, Metrics: metrics, Validator: validator}, shutdown, nil
}

// dialLifecycleClient builds the proxy's trusted SDK client for the
// sandbox-suspend / sandbox-resume updates, from the upstream settings.
func dialLifecycleClient(u config.UpstreamConfig) (client.Client, error) {
	opts := client.Options{
		HostPort:  u.Addr,
		Namespace: envOr("TEMPORAL_PROXY_LIFECYCLE_NAMESPACE", "default"),
		Logger:    nil,
	}
	if u.AuthMode == config.AuthModeAPIKey {
		opts.Credentials = client.NewAPIKeyStaticCredentials(u.APIKey)
	}
	if u.TLSMode == config.TLSModeTLS {
		tcfg := &tls.Config{ServerName: u.TLSServerName, InsecureSkipVerify: u.TLSSkipVerify} //nolint:gosec // explicit opt-in
		if u.TLSCAFile != "" {
			pem, err := os.ReadFile(u.TLSCAFile)
			if err != nil {
				return nil, err
			}
			pool := x509.NewCertPool()
			pool.AppendCertsFromPEM(pem)
			tcfg.RootCAs = pool
		}
		opts.ConnectionOptions.TLS = tcfg
	}
	return client.DialContext(context.Background(), opts)
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
