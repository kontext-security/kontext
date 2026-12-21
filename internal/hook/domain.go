package hook

import "strings"

type HookName string

const (
	HookSessionStart      HookName = "SessionStart"
	HookPreToolUse        HookName = "PreToolUse"
	HookPostToolUse       HookName = "PostToolUse"
	HookPostToolUseFailed HookName = "PostToolUseFailure"
	HookSessionEnd        HookName = "SessionEnd"
	HookUserPromptSubmit  HookName = "UserPromptSubmit"
	HookStop              HookName = "Stop"
	HookSubagentStop      HookName = "SubagentStop"
)

func (h HookName) String() string {
	return string(h)
}

func (h HookName) IsKnown() bool {
	switch h {
	case HookSessionStart, HookPreToolUse, HookPostToolUse, HookPostToolUseFailed, HookSessionEnd, HookUserPromptSubmit, HookStop, HookSubagentStop:
		return true
	default:
		return false
	}
}

func (h HookName) CanBlock() bool {
	return h == HookPreToolUse || h == HookUserPromptSubmit
}

type EventAlias struct {
	Name  HookName
	Alias string
}

var eventAliases = []EventAlias{
	{Name: HookSessionStart, Alias: "session-start"},
	{Name: HookPreToolUse, Alias: "pre-tool-use"},
	{Name: HookPostToolUse, Alias: "post-tool-use"},
	{Name: HookPostToolUseFailed, Alias: "post-tool-use-failure"},
	{Name: HookSessionEnd, Alias: "session-end"},
	{Name: HookUserPromptSubmit, Alias: "user-prompt-submit"},
	{Name: HookStop, Alias: "stop"},
	{Name: HookSubagentStop, Alias: "subagent-stop"},
}

func ParseEventAlias(value string) (HookName, bool) {
	normalized := strings.ToLower(strings.TrimSpace(value))
	for _, event := range eventAliases {
		if normalized == event.Alias {
			return event.Name, true
		}
	}
	return "", false
}

func AliasForEvent(name HookName) (string, bool) {
	for _, event := range eventAliases {
		if event.Name == name {
			return event.Alias, true
		}
	}
	return "", false
}

type Decision string

const (
	DecisionAllow Decision = "allow"
	DecisionDeny  Decision = "deny"
)

func NormalizeDecision(value string) (Decision, bool) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case string(DecisionAllow):
		return DecisionAllow, true
	case string(DecisionDeny):
		return DecisionDeny, true
	default:
		return "", false
	}
}

type Event struct {
	SessionID    string
	Agent        string
	HookName     HookName
	ToolName     string
	ToolInput    map[string]any
	ToolResponse map[string]any
	ToolUseID    string
	CWD          string
	// TranscriptPath is local metadata for usage capture, not tool input.
	TranscriptPath       string
	AgentTranscriptPath  string
	PermissionMode       string
	FullDiskAccess       *bool
	DurationMs           *int64
	Error                string
	IsInterrupt          *bool
	UserRequest          string
	AvailableToolSchemas any
	// ChildSessionID records the provider's delegation target on a tool outcome.
	ChildSessionID string
	// Model is the model the agent's hook input names for the event, where
	// it names one (Codex does).
	Model string
	// Usage contains only model counters and tool references. It stays off
	// the policy, risk and action payloads, just like local transcript paths.
	Usage []MessageUsage
}

// MessageUsage is a completed model response reported by a native hook.
// The daemon supplies its session and turn. Counts exclude their cache and
// reasoning buckets. A missing count means unknown, not zero.
type MessageUsage struct {
	ID         string      `json:"id"`
	Model      string      `json:"model"`
	Created    int64       `json:"created"` // Unix milliseconds
	Input      *int64      `json:"input"`
	Output     *int64      `json:"output"`
	Reasoning  *int64      `json:"reasoning"`
	CacheRead  *int64      `json:"cacheRead"`
	CacheWrite *int64      `json:"cacheWrite"`
	Tools      []UsageTool `json:"tools,omitempty"`
}

type UsageTool struct {
	ID     string `json:"callID"`
	Name   string `json:"tool"`
	Server string `json:"server,omitempty"`
}

type Result struct {
	Decision     Decision
	Reason       string
	ReasonCode   string
	RequestID    string
	EventID      string
	Mode         string
	Epoch        string
	UpdatedInput map[string]any
	// UpdatedToolOutput replaces the tool response the agent sees after a
	// PostToolUse (tool output compaction). Nil leaves the output unchanged.
	UpdatedToolOutput map[string]any
	// CompactToolOutput is the daemon's offer, on its PostToolUse answer, to
	// compact this event's output when the hook asks. Only a daemon that
	// understands the request makes it.
	CompactToolOutput bool
	// FailedOpen marks an allow that Kontext could not decide: the policy
	// daemon was unreachable, late, or unintelligible. Agent encoders emit no
	// permission decision for it, so the agent's own permission flow applies
	// and a broken Kontext neither blocks nor approves the call.
	FailedOpen bool
	// Notice is a message for the person, which the agent shows them however
	// the hook was decided, a failed-open one included; "" says nothing. Only
	// Codex's encoder writes it, as its systemMessage.
	Notice string
	// Stop ends the session at its start, before its first turn, however the
	// hook was decided, and tells the person why; "" lets it run. Only Codex's
	// encoder writes it, on a session start, as continue:false with Stop as
	// its stopReason.
	Stop     string
	metadata any
}

// FailOpen is the result for a hook Kontext could not decide.
func FailOpen(reason string) Result {
	return Result{Decision: DecisionAllow, Reason: reason, FailedOpen: true}
}

func WithMetadata(result Result, metadata any) Result {
	result.metadata = metadata
	return result
}

func (r Result) Metadata() any {
	return r.metadata
}

func (r Result) Allowed() bool {
	return r.Decision == DecisionAllow
}

func (r Result) Blocking() bool {
	return r.Decision == DecisionDeny
}

func (r Result) ClaudeReason() string {
	reason := r.Reason
	if reason == "" && r.Decision == DecisionDeny {
		return "Blocked by Kontext access policy."
	}
	return reason
}
