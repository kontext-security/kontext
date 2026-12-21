package hookruntime

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/kontext-security/kontext/internal/hook"
)

// The plugin sends the same event alias on stdin and argv. The hook runner
// checks they agree. No file paths supplied as tool arguments are transcripts.
func DecodeOpenCodeEvent(input []byte, agentName string) (hook.Event, error) {
	var p struct {
		Event    string         `json:"event"`
		Session  string         `json:"sessionID"`
		CWD      string         `json:"cwd"`
		Model    string         `json:"model"`
		Prompt   string         `json:"prompt"`
		Tool     string         `json:"tool"`
		Server   string         `json:"server"`
		ID       string         `json:"callID"`
		Args     map[string]any `json:"args"`
		Output   string         `json:"output"`
		Error    string         `json:"error"`
		Duration *int64         `json:"durationMs"`
		ChildID  any            `json:"childSessionID"`

		Usage []hook.MessageUsage `json:"usage"`
	}
	if err := decodeUseNumber(input, &p); err != nil {
		return hook.Event{}, fmt.Errorf("opencode: decode hook input: %w", err)
	}
	name, ok := hook.ParseEventAlias(p.Event)
	if !ok || strings.TrimSpace(p.Session) == "" {
		return hook.Event{}, fmt.Errorf("opencode: missing session or invalid event")
	}
	e := hook.Event{SessionID: "opencode-" + p.Session, Agent: agentName, HookName: name, CWD: p.CWD, Model: p.Model}
	switch name {
	case hook.HookSessionStart, hook.HookSubagentStop:
	case hook.HookStop, hook.HookSessionEnd:
		e.Usage = p.Usage
		for _, message := range e.Usage {
			for i, tool := range message.Tools {
				message.Tools[i].Name, _ = openCodeCall(tool.Name, tool.Server, nil)
			}
		}
	case hook.HookUserPromptSubmit:
		e.ToolInput = map[string]any{"prompt": p.Prompt}
	case hook.HookPreToolUse, hook.HookPostToolUse, hook.HookPostToolUseFailed:
		if strings.TrimSpace(p.Tool) == "" || strings.TrimSpace(p.ID) == "" {
			return hook.Event{}, fmt.Errorf("opencode: missing tool or call id")
		}
		e.ToolUseID = p.ID
		e.ToolName, e.ToolInput = openCodeCall(p.Tool, p.Server, p.Args)
		if name != hook.HookPreToolUse {
			e.DurationMs = p.Duration
			if child, ok := p.ChildID.(string); p.Tool == "task" && ok && child != "" && child != p.Session {
				e.ChildSessionID = "opencode-" + child
			}
			if name == hook.HookPostToolUseFailed {
				e.Error = p.Error
			} else {
				e.ToolResponse = map[string]any{"output": p.Output}
			}
		}
	default:
		return hook.Event{}, fmt.Errorf("opencode: unsupported event %q", name)
	}
	return e, nil
}

var openCodeTools = map[string]string{
	"bash": "Bash", "read": "Read", "write": "Write", "edit": "Edit", "multiedit": "MultiEdit",
	"grep": "Grep", "glob": "Glob", "list": "LS", "task": "Task", "webfetch": "WebFetch", "websearch": "WebSearch",
	"todowrite": "TodoWrite", "skill": "Skill",
}

// OpenCode flattens MCP server and tool to one string. Only split on an
// unambiguous configured prefix. A custom tool may itself contain underscores.
func openCodeCall(name, server string, args map[string]any) (string, map[string]any) {
	if args == nil {
		args = map[string]any{}
	}
	canonical, known := openCodeTools[name]
	if !known {
		if tool, ok := strings.CutPrefix(name, server+"_"); ok && server != "" && tool != "" && !strings.Contains(server, "__") {
			return "mcp__" + server + "__" + tool, args
		}
		return name, args
	}
	// The native fields win even if an extra argument uses the canonical key.
	rename := func(from, to string) {
		delete(args, to)
		if v, ok := args[from]; ok {
			args[to] = v
			delete(args, from)
		}
	}
	switch name {
	case "bash":
		// A shell override applies to this command, not the project session.
		rename("workdir", "cwd")
	case "read", "write", "edit", "multiedit":
		rename("filePath", "file_path")
		if name == "edit" {
			rename("oldString", "old_string")
			rename("newString", "new_string")
			rename("replaceAll", "replace_all")
		}
	}
	return canonical, args
}

// A neutral answer preserves OpenCode's own permission flow. Only a blocking
// pre-tool decision can change execution.
func EncodeOpenCodeResult(name hook.HookName, result hook.Result) ([]byte, error) {
	if name != hook.HookPreToolUse || result.FailedOpen || result.Allowed() {
		return []byte("{}"), nil
	}
	return json.Marshal(struct {
		Decision hook.Decision `json:"decision"`
		Reason   string        `json:"reason,omitempty"`
	}{hook.DecisionDeny, result.ClaudeReason()})
}
