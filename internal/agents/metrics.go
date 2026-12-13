package agents

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// Metrics are aggregated across agents; per-agent counters are in Info.
type Metrics struct {
	wakes, suspends, resumeFailures, suspendFailures prometheus.Counter
	silentWorkerCycles                               prometheus.Counter
	tasksExpired, historyFetches, upstreamPollErrors prometheus.Counter
	deniedCommands, deniedRPCs, allowedRPCs          *prometheus.CounterVec
	taskToWorkerLatency                              *prometheus.HistogramVec
	resumeLatency, suspendLatency                    prometheus.Histogram
	agents                                           *prometheus.GaugeVec
	upstreamPolls, heldWorkerPolls, inboxDepth       prometheus.Gauge
}

// NewMetrics creates and registers the proxy's agent metrics on reg.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := newMetrics()
	if reg != nil {
		reg.MustRegister(m.wakes, m.suspends, m.resumeFailures, m.suspendFailures, m.silentWorkerCycles, m.tasksExpired,
			m.historyFetches, m.upstreamPollErrors, m.deniedCommands, m.deniedRPCs, m.allowedRPCs, m.taskToWorkerLatency,
			m.resumeLatency, m.suspendLatency, m.agents, m.upstreamPolls, m.heldWorkerPolls, m.inboxDepth)
	}
	return m
}

// NopMetrics returns unregistered metrics.
func NopMetrics() *Metrics { return newMetrics() }

func newMetrics() *Metrics {
	c := func(n, h string) prometheus.Counter {
		return prometheus.NewCounter(prometheus.CounterOpts{Namespace: "temporal_proxy", Name: n, Help: h})
	}
	g := func(n, h string) prometheus.Gauge {
		return prometheus.NewGauge(prometheus.GaugeOpts{Namespace: "temporal_proxy", Name: n, Help: h})
	}
	lat := []float64{.001, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 20, 30}
	return &Metrics{
		wakes:              c("wake_total", "Sandbox resumes triggered by the proxy."),
		suspends:           c("suspend_total", "Sandbox suspends triggered by the proxy."),
		resumeFailures:     c("resume_failures_total", "Failed sandbox-resume calls."),
		suspendFailures:    c("suspend_failures_total", "Failed sandbox-suspend calls."),
		silentWorkerCycles: c("silent_worker_cycles_total", "Sandboxes suspended and resumed because their worker stopped polling with work waiting (dead sandbox)."),
		tasksExpired:       c("inbox_tasks_expired_total", "Inbox tasks dropped because their workflow task timeout passed."),
		historyFetches:     c("history_fetches_total", "GetWorkflowExecutionHistory calls from agent workers (cache misses)."),
		upstreamPollErrors: c("upstream_poll_errors_total", "Upstream poll errors other than deadline exceeded."),
		deniedCommands: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: "temporal_proxy", Name: "denied_commands_total",
			Help: "Commands denied by the agent command rules."}, []string{"agent_id", "command"}),
		deniedRPCs: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: "temporal_proxy", Name: "denied_rpcs_total",
			Help: "RPCs denied by the proxy."}, []string{"rpc", "agent"}),
		allowedRPCs: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: "temporal_proxy", Name: "rpcs_total",
			Help: "RPCs accepted from workers, by name and identity kind."}, []string{"rpc", "agent"}),
		taskToWorkerLatency: prometheus.NewHistogramVec(prometheus.HistogramOpts{Namespace: "temporal_proxy", Name: "task_to_worker_latency_seconds",
			Help: "Time from the proxy receiving a task upstream to handing it to the worker.", Buckets: lat}, []string{"state"}),
		resumeLatency:   prometheus.NewHistogram(prometheus.HistogramOpts{Namespace: "temporal_proxy", Name: "resume_latency_seconds", Buckets: lat, Help: "sandbox-resume call latency."}),
		suspendLatency:  prometheus.NewHistogram(prometheus.HistogramOpts{Namespace: "temporal_proxy", Name: "suspend_latency_seconds", Buckets: lat, Help: "sandbox-suspend call latency."}),
		agents:          prometheus.NewGaugeVec(prometheus.GaugeOpts{Namespace: "temporal_proxy", Name: "agents", Help: "Registered agents by state."}, []string{"state"}),
		upstreamPolls:   g("upstream_polls_inflight", "Upstream long polls in flight."),
		heldWorkerPolls: g("held_worker_polls", "Worker polls held by the proxy."),
		inboxDepth:      g("inbox_depth", "Tasks waiting in agent inboxes."),
	}
}

func (m *Metrics) agentState(s State, d float64) { m.agents.WithLabelValues(s.String()).Add(d) }
func (m *Metrics) heldPolls(d float64)           { m.heldWorkerPolls.Add(d) }
func (m *Metrics) inbox(d int)                   { m.inboxDepth.Add(float64(d)) }

func (m *Metrics) taskToWorker(receivedWhile State, d time.Duration) {
	label := "awake"
	if receivedWhile != StateAwake {
		label = "suspended"
	}
	m.taskToWorkerLatency.WithLabelValues(label).Observe(d.Seconds())
}

// DeniedCommand records a denied command.
func (m *Metrics) DeniedCommand(agentID, command string) {
	m.deniedCommands.WithLabelValues(agentID, command).Inc()
}

// AllowedRPC records an accepted RPC.
func (m *Metrics) AllowedRPC(rpc string, agent bool) {
	l := "false"
	if agent {
		l = "true"
	}
	m.allowedRPCs.WithLabelValues(rpc, l).Inc()
}

// DeniedRPC records a denied RPC; agent is "true" for agent identities.
func (m *Metrics) DeniedRPC(rpc string, agent bool) {
	l := "false"
	if agent {
		l = "true"
	}
	m.deniedRPCs.WithLabelValues(rpc, l).Inc()
}
