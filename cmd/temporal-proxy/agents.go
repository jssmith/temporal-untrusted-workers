package main

import (
	"context"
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

	"github.com/02strich/temporal-untrusted-workers/internal/admin"
	"github.com/02strich/temporal-untrusted-workers/internal/agents"
	"github.com/02strich/temporal-untrusted-workers/internal/auth"
	"github.com/02strich/temporal-untrusted-workers/internal/config"
	"github.com/02strich/temporal-untrusted-workers/internal/proxy"
)

// setupAgents wires live agent registration: the registry (a second
// authenticator, ahead of fileAuth, which may be nil), the admin API with
// /metrics, and the agents' command policy.
func setupAgents(ctx context.Context, cfg config.Config, fileAuth auth.Authenticator) (*agents.Registry, auth.Authenticator, proxy.InterceptorOptions, func(), error) {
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

	promReg := prometheus.NewRegistry()
	promReg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	metrics := agents.NewMetrics(promReg)

	registry := agents.NewRegistry(store, agents.Options{Metrics: metrics})
	if err := registry.Restore(ctx); err != nil {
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
