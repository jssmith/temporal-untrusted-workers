package agents

import (
	"github.com/prometheus/client_golang/prometheus"
)

// Metrics are aggregated across agents; per-agent counters are in Info.
type Metrics struct {
	historyFetches                          prometheus.Counter
	deniedCommands, deniedRPCs, allowedRPCs *prometheus.CounterVec
}

// NewMetrics creates and registers the proxy's agent metrics on reg.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := newMetrics()
	if reg != nil {
		reg.MustRegister(m.historyFetches, m.deniedCommands, m.deniedRPCs, m.allowedRPCs)
	}
	return m
}

// NopMetrics returns unregistered metrics.
func NopMetrics() *Metrics { return newMetrics() }

func newMetrics() *Metrics {
	c := func(n, h string) prometheus.Counter {
		return prometheus.NewCounter(prometheus.CounterOpts{Namespace: "temporal_proxy", Name: n, Help: h})
	}
	return &Metrics{
		historyFetches: c("history_fetches_total", "GetWorkflowExecutionHistory calls from agent workers (cache misses)."),
		deniedCommands: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: "temporal_proxy", Name: "denied_commands_total",
			Help: "Commands denied by the agent command rules."}, []string{"agent_id", "command"}),
		deniedRPCs: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: "temporal_proxy", Name: "denied_rpcs_total",
			Help: "RPCs denied by the proxy."}, []string{"rpc", "agent"}),
		allowedRPCs: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: "temporal_proxy", Name: "rpcs_total",
			Help: "RPCs accepted from workers, by name and identity kind."}, []string{"rpc", "agent"}),
	}
}

// DeniedCommand records a denied command.
func (m *Metrics) DeniedCommand(agentID, command string) {
	m.deniedCommands.WithLabelValues(agentID, command).Inc()
}

// AllowedRPC records an accepted RPC.
func (m *Metrics) AllowedRPC(rpc string, agent bool) {
	m.allowedRPCs.WithLabelValues(rpc, boolLabel(agent)).Inc()
}

// DeniedRPC records a denied RPC; agent is "true" for agent identities.
func (m *Metrics) DeniedRPC(rpc string, agent bool) {
	m.deniedRPCs.WithLabelValues(rpc, boolLabel(agent)).Inc()
}

func boolLabel(b bool) string {
	if b {
		return "true"
	}
	return "false"
}
