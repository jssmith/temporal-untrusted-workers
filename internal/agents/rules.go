package agents

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	commandpb "go.temporal.io/api/command/v1"
	commonpb "go.temporal.io/api/common/v1"

	"github.com/02strich/temporal-untrusted-workers/internal/auth"
)

// CommandContext is what a CommandValidator knows about the caller: the
// authenticated identity, the agent's registration, the queue the workflow
// task token was issued on and the workflow run the task belongs to. It
// carries everything toolpolicy.Caller (the tool-call verifier's view of the
// caller) needs, so a verifier can run as a link in a Chain.
type CommandContext struct {
	Identity     auth.Identity
	Registration *Registration
	TaskQueue    string
	// WorkflowID and RunID identify the workflow run whose task is being
	// completed (from the delivered task). Empty if unknown.
	WorkflowID string
	RunID      string
	// WorkflowType is the type of the workflow whose task is being completed,
	// when known (from the delivered task). Empty if unknown.
	WorkflowType string
	// IsChild reports whether a workflow ID is a child this agent started
	// (tracked by the proxy from accepted start-child commands). Nil means
	// none are known.
	IsChild func(workflowID string) bool
}

// CommandValidator decides whether a worker may emit commands. The per-agent
// policy (AgentPolicy) implements it; further policy layers (a tool-call
// verifier) run after it via Chain.
type CommandValidator interface {
	ValidateCommands(ctx context.Context, cc CommandContext, commands []*commandpb.Command) error
}

// CommandDeniedError identifies the offending command for logs and metrics.
type CommandDeniedError struct {
	Index   int
	Command string
	Reason  string
}

func (e *CommandDeniedError) Error() string {
	return fmt.Sprintf("command[%d] %s denied: %s", e.Index, e.Command, e.Reason)
}

func deny(i int, cmd, reason string) error {
	return &CommandDeniedError{Index: i, Command: cmd, Reason: reason}
}

// AgentPolicy is the per-agent command policy. What an agent may do beyond
// its own workflow comes from its registration; empty lists allow only Nexus
// operations on allowed_nexus_endpoints (agents whose code only calls Nexus).
//
//	ScheduleNexusOperation           endpoint in allowed_nexus_endpoints
//	ScheduleActivityTask             task queue in allowed_activity_task_queues,
//	                                 never the agent's own queue (activities do
//	                                 not run in the sandbox)
//	StartChildWorkflowExecution      (type, queue) in allowed_child_workflows,
//	                                 same namespace
//	SignalExternalWorkflowExecution, only to the agent's own children:
//	RequestCancelExternal...         child_workflow_only set (the server checks
//	                                 it), or a child the proxy saw it start
//	UpsertWorkflowSearchAttributes   keys in allowed_search_attributes (also
//	                                 for search attributes on start-child and
//	                                 continue-as-new)
//	ContinueAsNewWorkflowExecution   same task queue and workflow type
//	ModifyWorkflowProperties, timers, markers, cancels of its own activities
//	and operations, complete/fail/cancel, protocol messages: allowed
//	anything else                    denied
type AgentPolicy struct{}

// ValidateCommands implements CommandValidator.
func (AgentPolicy) ValidateCommands(ctx context.Context, cc CommandContext, commands []*commandpb.Command) error {
	reg := cc.Registration
	startedHere := map[string]bool{} // children started earlier in this batch
	ownChild := func(id string) bool {
		return id != "" && (startedHere[id] || (cc.IsChild != nil && cc.IsChild(id)))
	}
	sameNamespace := func(ns string) bool { return ns == "" || ns == reg.Namespace }
	for i, cmd := range commands {
		switch a := cmd.GetAttributes().(type) {
		case *commandpb.Command_ScheduleNexusOperationCommandAttributes:
			ep := a.ScheduleNexusOperationCommandAttributes.GetEndpoint()
			if !reg.AllowsEndpoint(ep) {
				return deny(i, "ScheduleNexusOperation", fmt.Sprintf("endpoint %q not in allowed_nexus_endpoints", ep))
			}
		case *commandpb.Command_ScheduleActivityTaskCommandAttributes:
			act := a.ScheduleActivityTaskCommandAttributes
			tq := act.GetTaskQueue().GetName()
			if tq == "" || tq == cc.TaskQueue {
				return deny(i, "ScheduleActivityTask", "activities do not run on the agent's own task queue")
			}
			if !slices.Contains(reg.AllowedActivityTaskQueues, tq) {
				return deny(i, "ScheduleActivityTask", fmt.Sprintf("task queue %q not in allowed_activity_task_queues", tq))
			}
		case *commandpb.Command_StartChildWorkflowExecutionCommandAttributes:
			ch := a.StartChildWorkflowExecutionCommandAttributes
			if !sameNamespace(ch.GetNamespace()) {
				return deny(i, "StartChildWorkflowExecution", fmt.Sprintf("namespace %q is not the agent's", ch.GetNamespace()))
			}
			tq := ch.GetTaskQueue().GetName()
			if tq == "" {
				tq = cc.TaskQueue
			}
			if !reg.AllowsChild(ch.GetWorkflowType().GetName(), tq, cc.TaskQueue) {
				return deny(i, "StartChildWorkflowExecution", fmt.Sprintf("child %q on %q not in allowed_child_workflows", ch.GetWorkflowType().GetName(), tq))
			}
			if err := checkSearchAttributes(i, "StartChildWorkflowExecution", reg, ch.GetSearchAttributes()); err != nil {
				return err
			}
			startedHere[ch.GetWorkflowId()] = true
		case *commandpb.Command_SignalExternalWorkflowExecutionCommandAttributes:
			sig := a.SignalExternalWorkflowExecutionCommandAttributes
			if !sameNamespace(sig.GetNamespace()) {
				return deny(i, "SignalExternalWorkflowExecution", "other namespace")
			}
			if !sig.GetChildWorkflowOnly() && !ownChild(sig.GetExecution().GetWorkflowId()) {
				return deny(i, "SignalExternalWorkflowExecution", fmt.Sprintf("%q is not a child of this agent", sig.GetExecution().GetWorkflowId()))
			}
		case *commandpb.Command_RequestCancelExternalWorkflowExecutionCommandAttributes:
			c := a.RequestCancelExternalWorkflowExecutionCommandAttributes
			if !sameNamespace(c.GetNamespace()) {
				return deny(i, "RequestCancelExternalWorkflowExecution", "other namespace")
			}
			if !c.GetChildWorkflowOnly() && !ownChild(c.GetWorkflowId()) {
				return deny(i, "RequestCancelExternalWorkflowExecution", fmt.Sprintf("%q is not a child of this agent", c.GetWorkflowId()))
			}
		case *commandpb.Command_UpsertWorkflowSearchAttributesCommandAttributes:
			if err := checkSearchAttributes(i, "UpsertWorkflowSearchAttributes", reg, a.UpsertWorkflowSearchAttributesCommandAttributes.GetSearchAttributes()); err != nil {
				return err
			}
		case *commandpb.Command_ContinueAsNewWorkflowExecutionCommandAttributes:
			can := a.ContinueAsNewWorkflowExecutionCommandAttributes
			if tq := can.GetTaskQueue().GetName(); tq != "" && tq != cc.TaskQueue {
				return deny(i, "ContinueAsNewWorkflowExecution", fmt.Sprintf("task queue %q is not the agent's queue %q", tq, cc.TaskQueue))
			}
			if wt := can.GetWorkflowType().GetName(); wt != "" && cc.WorkflowType != "" && wt != cc.WorkflowType {
				return deny(i, "ContinueAsNewWorkflowExecution", fmt.Sprintf("workflow type %q differs from %q", wt, cc.WorkflowType))
			}
			if err := checkSearchAttributes(i, "ContinueAsNewWorkflowExecution", reg, can.GetSearchAttributes()); err != nil {
				return err
			}
		case *commandpb.Command_RequestCancelNexusOperationCommandAttributes,
			*commandpb.Command_RequestCancelActivityTaskCommandAttributes,
			*commandpb.Command_ModifyWorkflowPropertiesCommandAttributes,
			*commandpb.Command_StartTimerCommandAttributes,
			*commandpb.Command_CancelTimerCommandAttributes,
			*commandpb.Command_RecordMarkerCommandAttributes,
			*commandpb.Command_CompleteWorkflowExecutionCommandAttributes,
			*commandpb.Command_FailWorkflowExecutionCommandAttributes,
			*commandpb.Command_CancelWorkflowExecutionCommandAttributes,
			*commandpb.Command_ProtocolMessageCommandAttributes:
			// allowed: they act on the agent's own workflow
		default:
			return deny(i, cmd.GetCommandType().String(), "unknown command type")
		}
	}
	return nil
}

func checkSearchAttributes(i int, cmd string, reg *Registration, sa *commonpb.SearchAttributes) error {
	for k := range sa.GetIndexedFields() {
		if !slices.Contains(reg.AllowedSearchAttributes, k) {
			return deny(i, cmd, fmt.Sprintf("search attribute %q not in allowed_search_attributes", k))
		}
	}
	return nil
}

// LogCommands logs every agent command batch at debug level (command types
// in order). It never denies. Put it first in a Chain to see what agents emit.
type LogCommands struct{}

// ValidateCommands implements CommandValidator.
func (LogCommands) ValidateCommands(ctx context.Context, cc CommandContext, commands []*commandpb.Command) error {
	if !slog.Default().Enabled(context.Background(), slog.LevelDebug) {
		return nil
	}
	types := make([]string, len(commands))
	for i, c := range commands {
		types[i] = commandName(c)
	}
	slog.Debug("agent commands", "agent_id", cc.Registration.AgentID, "workflow_type", cc.WorkflowType, "commands", types)
	return nil
}

// commandName is the command type, with the target where one matters for the
// policy (activity queue, child type and queue, Nexus endpoint).
func commandName(c *commandpb.Command) string {
	switch a := c.GetAttributes().(type) {
	case *commandpb.Command_ScheduleActivityTaskCommandAttributes:
		return fmt.Sprintf("ScheduleActivityTask(%s@%s)", a.ScheduleActivityTaskCommandAttributes.GetActivityType().GetName(), a.ScheduleActivityTaskCommandAttributes.GetTaskQueue().GetName())
	case *commandpb.Command_StartChildWorkflowExecutionCommandAttributes:
		return fmt.Sprintf("StartChildWorkflowExecution(%s@%s)", a.StartChildWorkflowExecutionCommandAttributes.GetWorkflowType().GetName(), a.StartChildWorkflowExecutionCommandAttributes.GetTaskQueue().GetName())
	case *commandpb.Command_ScheduleNexusOperationCommandAttributes:
		n := a.ScheduleNexusOperationCommandAttributes
		return fmt.Sprintf("ScheduleNexusOperation(%s/%s/%s)", n.GetEndpoint(), n.GetService(), n.GetOperation())
	case *commandpb.Command_ProtocolMessageCommandAttributes:
		return "ProtocolMessage"
	case nil:
		return "Unspecified"
	}
	return strings.TrimPrefix(c.GetCommandType().String(), "COMMAND_TYPE_")
}

// AuditOnly runs Inner but never denies: a denial is logged as "agent
// command policy would deny" and the commands go through. For finding out
// what an agent emits (TEMPORAL_PROXY_AGENT_POLICY_MODE=audit). Never in
// production: it turns the policy off.
type AuditOnly struct{ Inner CommandValidator }

// ValidateCommands implements CommandValidator.
func (a AuditOnly) ValidateCommands(ctx context.Context, cc CommandContext, commands []*commandpb.Command) error {
	if err := a.Inner.ValidateCommands(ctx, cc, commands); err != nil {
		slog.Warn("agent command policy would deny (audit mode: forwarded)", "agent_id", cc.Registration.AgentID, "reason", err.Error())
	}
	return nil
}

// Chain runs validators in order and returns the first error.
type Chain []CommandValidator

// ValidateCommands implements CommandValidator.
func (c Chain) ValidateCommands(ctx context.Context, cc CommandContext, commands []*commandpb.Command) error {
	for _, v := range c {
		if err := v.ValidateCommands(ctx, cc, commands); err != nil {
			return err
		}
	}
	return nil
}
