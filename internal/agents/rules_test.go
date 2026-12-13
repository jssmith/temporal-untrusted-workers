package agents

import (
	"context"
	"errors"
	"testing"
	"time"

	commandpb "go.temporal.io/api/command/v1"
	commonpb "go.temporal.io/api/common/v1"
	taskqueuepb "go.temporal.io/api/taskqueue/v1"
	"go.temporal.io/api/workflowservice/v1"
)

// Command builders for the policy table.
func nexusOp(ep string) *commandpb.Command {
	return &commandpb.Command{Attributes: &commandpb.Command_ScheduleNexusOperationCommandAttributes{ScheduleNexusOperationCommandAttributes: &commandpb.ScheduleNexusOperationCommandAttributes{Endpoint: ep}}}
}
func activity(tq string) *commandpb.Command {
	at := &commandpb.ScheduleActivityTaskCommandAttributes{ActivityType: &commonpb.ActivityType{Name: "model_call"}}
	if tq != "" {
		at.TaskQueue = &taskqueuepb.TaskQueue{Name: tq}
	}
	return &commandpb.Command{Attributes: &commandpb.Command_ScheduleActivityTaskCommandAttributes{ScheduleActivityTaskCommandAttributes: at}}
}
func child(id, wt, tq, ns string, sa map[string]*commonpb.Payload) *commandpb.Command {
	ch := &commandpb.StartChildWorkflowExecutionCommandAttributes{WorkflowId: id, WorkflowType: &commonpb.WorkflowType{Name: wt}, Namespace: ns}
	if tq != "" {
		ch.TaskQueue = &taskqueuepb.TaskQueue{Name: tq}
	}
	if sa != nil {
		ch.SearchAttributes = &commonpb.SearchAttributes{IndexedFields: sa}
	}
	return &commandpb.Command{Attributes: &commandpb.Command_StartChildWorkflowExecutionCommandAttributes{StartChildWorkflowExecutionCommandAttributes: ch}}
}
func signalExt(id string, childOnly bool) *commandpb.Command {
	return &commandpb.Command{Attributes: &commandpb.Command_SignalExternalWorkflowExecutionCommandAttributes{SignalExternalWorkflowExecutionCommandAttributes: &commandpb.SignalExternalWorkflowExecutionCommandAttributes{
		Execution: &commonpb.WorkflowExecution{WorkflowId: id}, SignalName: "close", ChildWorkflowOnly: childOnly}}}
}
func cancelExt(id string, childOnly bool) *commandpb.Command {
	return &commandpb.Command{Attributes: &commandpb.Command_RequestCancelExternalWorkflowExecutionCommandAttributes{RequestCancelExternalWorkflowExecutionCommandAttributes: &commandpb.RequestCancelExternalWorkflowExecutionCommandAttributes{
		WorkflowId: id, ChildWorkflowOnly: childOnly}}}
}
func upsertSA(keys ...string) *commandpb.Command {
	f := map[string]*commonpb.Payload{}
	for _, k := range keys {
		f[k] = &commonpb.Payload{}
	}
	return &commandpb.Command{Attributes: &commandpb.Command_UpsertWorkflowSearchAttributesCommandAttributes{UpsertWorkflowSearchAttributesCommandAttributes: &commandpb.UpsertWorkflowSearchAttributesCommandAttributes{SearchAttributes: &commonpb.SearchAttributes{IndexedFields: f}}}}
}
func can(tq, wt string, sa ...string) *commandpb.Command {
	c := &commandpb.ContinueAsNewWorkflowExecutionCommandAttributes{}
	if tq != "" {
		c.TaskQueue = &taskqueuepb.TaskQueue{Name: tq}
	}
	if wt != "" {
		c.WorkflowType = &commonpb.WorkflowType{Name: wt}
	}
	if len(sa) > 0 {
		c.SearchAttributes = upsertSA(sa...).GetUpsertWorkflowSearchAttributesCommandAttributes().GetSearchAttributes()
	}
	return &commandpb.Command{Attributes: &commandpb.Command_ContinueAsNewWorkflowExecutionCommandAttributes{ContinueAsNewWorkflowExecutionCommandAttributes: c}}
}

var ownCmds = map[string]*commandpb.Command{
	"cancel nexus":    {Attributes: &commandpb.Command_RequestCancelNexusOperationCommandAttributes{RequestCancelNexusOperationCommandAttributes: &commandpb.RequestCancelNexusOperationCommandAttributes{}}},
	"cancel activity": {Attributes: &commandpb.Command_RequestCancelActivityTaskCommandAttributes{RequestCancelActivityTaskCommandAttributes: &commandpb.RequestCancelActivityTaskCommandAttributes{}}},
	"modify props":    {Attributes: &commandpb.Command_ModifyWorkflowPropertiesCommandAttributes{ModifyWorkflowPropertiesCommandAttributes: &commandpb.ModifyWorkflowPropertiesCommandAttributes{UpsertedMemo: &commonpb.Memo{}}}},
	"timer":           {Attributes: &commandpb.Command_StartTimerCommandAttributes{StartTimerCommandAttributes: &commandpb.StartTimerCommandAttributes{}}},
	"cancel timer":    {Attributes: &commandpb.Command_CancelTimerCommandAttributes{CancelTimerCommandAttributes: &commandpb.CancelTimerCommandAttributes{}}},
	"marker":          {Attributes: &commandpb.Command_RecordMarkerCommandAttributes{RecordMarkerCommandAttributes: &commandpb.RecordMarkerCommandAttributes{}}},
	"complete":        {Attributes: &commandpb.Command_CompleteWorkflowExecutionCommandAttributes{CompleteWorkflowExecutionCommandAttributes: &commandpb.CompleteWorkflowExecutionCommandAttributes{}}},
	"fail":            {Attributes: &commandpb.Command_FailWorkflowExecutionCommandAttributes{FailWorkflowExecutionCommandAttributes: &commandpb.FailWorkflowExecutionCommandAttributes{}}},
	"cancel wf":       {Attributes: &commandpb.Command_CancelWorkflowExecutionCommandAttributes{CancelWorkflowExecutionCommandAttributes: &commandpb.CancelWorkflowExecutionCommandAttributes{}}},
	"protocol msg":    {Attributes: &commandpb.Command_ProtocolMessageCommandAttributes{ProtocolMessageCommandAttributes: &commandpb.ProtocolMessageCommandAttributes{}}},
}

func TestAgentPolicyTable(t *testing.T) {
	// "generated" registers no lists: Nexus only (today's behaviour).
	generated := testReg()
	// "kit" is an Agent Kit agent: model-call activities on a trusted queue,
	// a subagent child, one search attribute.
	kit := testReg()
	kit.AllowedActivityTaskQueues = []string{"agent-activities"}
	kit.AllowedChildWorkflows = []ChildWorkflow{{WorkflowType: "SubAgent", TaskQueue: "agent-children"}, {WorkflowType: "Inline"}}
	kit.AllowedSearchAttributes = []string{"AgentSession"}
	known := map[string]bool{"child-from-earlier-task": true}

	type row struct {
		name     string
		cmds     []*commandpb.Command
		gen, kit bool // allowed for generated / kit
	}
	one := func(c *commandpb.Command) []*commandpb.Command { return []*commandpb.Command{c} }
	rows := []row{
		{"nexus allowed endpoint", one(nexusOp("human")), true, true},
		{"nexus other endpoint", one(nexusOp("bank")), false, false},
		{"activity on allowed queue", one(activity("agent-activities")), false, true},
		{"activity on other queue", one(activity("elsewhere")), false, false},
		{"activity on own queue", one(activity(q)), false, false},
		{"activity default queue", one(activity("")), false, false},
		{"child allowed type+queue", one(child("c1", "SubAgent", "agent-children", "", nil)), false, true},
		{"child allowed type, other queue", one(child("c1", "SubAgent", "elsewhere", "", nil)), false, false},
		{"child other type", one(child("c1", "Evil", "agent-children", "", nil)), false, false},
		{"child own queue via empty rule queue", one(child("c1", "Inline", "", "", nil)), false, true},
		{"child own queue explicit", one(child("c1", "Inline", q, "", nil)), false, true},
		{"child other namespace", one(child("c1", "SubAgent", "agent-children", "other", nil)), false, false},
		{"child allowed search attribute", one(child("c1", "SubAgent", "agent-children", "", map[string]*commonpb.Payload{"AgentSession": {}})), false, true},
		{"child other search attribute", one(child("c1", "SubAgent", "agent-children", "", map[string]*commonpb.Payload{"CustomerId": {}})), false, false},
		{"signal child_workflow_only", one(signalExt("anything", true)), true, true},
		{"signal tracked child", one(signalExt("child-from-earlier-task", false)), true, true},
		{"signal unknown workflow", one(signalExt("someone-else", false)), false, false},
		{"signal child started in same batch", []*commandpb.Command{child("c2", "SubAgent", "agent-children", "", nil), signalExt("c2", false)}, false, true},
		{"cancel child_workflow_only", one(cancelExt("anything", true)), true, true},
		{"cancel tracked child", one(cancelExt("child-from-earlier-task", false)), true, true},
		{"cancel unknown workflow", one(cancelExt("someone-else", false)), false, false},
		{"upsert allowed SA", one(upsertSA("AgentSession")), false, true},
		{"upsert other SA", one(upsertSA("AgentSession", "CustomerId")), false, false},
		{"upsert empty", one(upsertSA()), true, true},
		{"CAN same", one(can(q, "GeneratedAgentWorkflow")), true, true},
		{"CAN empty", one(can("", "")), true, true},
		{"CAN other queue", one(can("x", "")), false, false},
		{"CAN other type", one(can("", "Evil")), false, false},
		{"CAN allowed SA", one(can("", "", "AgentSession")), false, true},
		{"empty command", one(&commandpb.Command{}), false, false},
		{"one bad command fails the batch", []*commandpb.Command{nexusOp("human"), nexusOp("bank")}, false, false},
	}
	for name, c := range ownCmds {
		rows = append(rows, row{name, one(c), true, true})
	}
	for _, r := range rows {
		for _, v := range []struct {
			label string
			reg   *Registration
			ok    bool
		}{{"generated", generated, r.gen}, {"kit", kit, r.kit}} {
			t.Run(r.name+"/"+v.label, func(t *testing.T) {
				cc := CommandContext{Registration: v.reg, TaskQueue: q, WorkflowType: "GeneratedAgentWorkflow", IsChild: func(id string) bool { return known[id] }}
				err := AgentPolicy{}.ValidateCommands(context.Background(), cc, r.cmds)
				if v.ok != (err == nil) {
					t.Fatalf("allowed=%v, err=%v", v.ok, err)
				}
				var d *CommandDeniedError
				if err != nil && !errors.As(err, &d) {
					t.Fatalf("error is not CommandDeniedError: %v", err)
				}
			})
		}
	}
}

// The proxy records children from accepted start-child commands.
func TestAgentTracksChildren(t *testing.T) {
	_, a, _ := setup(t, &fakeLifecycle{suspendGate: make(chan struct{})})
	if a.IsChild("c1") {
		t.Fatal("unknown child")
	}
	a.OnRespondCompleted(&workflowservice.RespondWorkflowTaskCompletedRequest{Commands: []*commandpb.Command{child("c1", "SubAgent", "agent-children", "", nil)}}, nil)
	if !a.IsChild("c1") || a.IsChild("c2") {
		t.Fatal("child not tracked")
	}
}

type denyAll struct{}

func (denyAll) ValidateCommands(context.Context, CommandContext, []*commandpb.Command) error {
	return &CommandDeniedError{Command: "any", Reason: "policy"}
}

func TestChainRunsPolicyHookAfterBaseRules(t *testing.T) {
	cc := CommandContext{Registration: testReg(), TaskQueue: q}
	timer := []*commandpb.Command{ownCmds["timer"]}
	if err := (Chain{AgentPolicy{}, denyAll{}}).ValidateCommands(context.Background(), cc, timer); err == nil {
		t.Fatal("policy hook not applied")
	}
}

func TestAuditOnlyForwardsWhatPolicyDenies(t *testing.T) {
	cc := CommandContext{Registration: testReg(), TaskQueue: q}
	bad := []*commandpb.Command{activity("elsewhere")}
	if err := (AgentPolicy{}).ValidateCommands(context.Background(), cc, bad); err == nil {
		t.Fatal("policy should deny")
	}
	if err := (Chain{LogCommands{}, AuditOnly{Inner: AgentPolicy{}}}).ValidateCommands(context.Background(), cc, bad); err != nil {
		t.Fatalf("audit mode denied: %v", err)
	}
	if got := commandName(activity("tq")); got != "ScheduleActivityTask(model_call@tq)" {
		t.Fatalf("commandName %q", got)
	}
}

func TestWorkflowForTokenComesFromDeliveredTask(t *testing.T) {
	_, a, _ := setup(t, &fakeLifecycle{suspendGate: make(chan struct{})})
	a.mu.Lock()
	a.markOutstandingLocked(&workflowservice.PollWorkflowTaskQueueResponse{
		TaskToken:         []byte("tok"),
		WorkflowType:      &commonpb.WorkflowType{Name: "ReactAgent"},
		WorkflowExecution: &commonpb.WorkflowExecution{WorkflowId: "wf-1", RunId: "run-1"},
	}, a.opts.Now().Add(time.Minute))
	a.mu.Unlock()
	if got := a.WorkflowForToken([]byte("tok")); got != (TaskWorkflow{Type: "ReactAgent", WorkflowID: "wf-1", RunID: "run-1"}) {
		t.Fatalf("WorkflowForToken = %+v", got)
	}
	if got := a.WorkflowForToken([]byte("other")); got != (TaskWorkflow{}) {
		t.Fatalf("unknown token = %+v", got)
	}
}
