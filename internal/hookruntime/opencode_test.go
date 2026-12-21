package hookruntime

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/kontext-security/kontext/internal/hook"
)

func TestOpenCodeToolLifecycle(t *testing.T) {
	for _, tc := range []struct {
		alias string
		name  hook.HookName
	}{
		{"pre-tool-use", hook.HookPreToolUse},
		{"post-tool-use", hook.HookPostToolUse},
		{"post-tool-use-failure", hook.HookPostToolUseFailed},
	} {
		raw := `{
			"event":"` + tc.alias + `","sessionID":"ses_1","callID":"call_2","model":"test","cwd":"/project",
			"tool":"tracker_read_issue","server":"tracker","args":{"id":9007199254740993,"cwd":"/other"},
			"output":"ok","error":"Invalid input","durationMs":4
		}`
		e, err := DecodeOpenCodeEvent([]byte(raw), "opencode")
		if err != nil || e.HookName != tc.name || e.Agent != "opencode" || e.Model != "test" ||
			e.SessionID != "opencode-ses_1" || e.ToolUseID != "call_2" || e.ToolName != "mcp__tracker__read_issue" ||
			e.ToolInput["id"] != json.Number("9007199254740993") || e.CWD != "/project" {
			t.Fatalf("%s: %+v, %v", tc.alias, e, err)
		}
		switch e.HookName {
		case hook.HookPreToolUse:
			if e.DurationMs != nil || e.ToolResponse != nil || e.Error != "" {
				t.Fatal("pre-call included an outcome")
			}
		case hook.HookPostToolUse:
			if e.ToolResponse["output"] != "ok" || e.DurationMs == nil || *e.DurationMs != 4 || e.Error != "" {
				t.Fatalf("outcome: %+v", e)
			}
		case hook.HookPostToolUseFailed:
			if e.ToolResponse != nil || e.Error != "Invalid input" {
				t.Fatalf("error: %+v", e)
			}
		}
	}
}

func TestOpenCodeNames(t *testing.T) {
	for _, tc := range []struct{ tool, server, want string }{
		{"custom_action", "", "custom_action"}, {"bash", "", "Bash"}, {"edit", "", "Edit"},
		{"team_a_read_issue", "team_a", "mcp__team_a__read_issue"},
		{"team_a_read_issue", "other", "team_a_read_issue"},
		{"list", "", "LS"}, {"webfetch", "", "WebFetch"}, {"grep", "", "Grep"},
		{"read", "", "Read"}, {"write", "", "Write"}, {"task", "", "Task"},
	} {
		name, _ := openCodeCall(tc.tool, tc.server, nil)
		if name != tc.want {
			t.Errorf("%s → %s, want %s", tc.tool, name, tc.want)
		}
	}
}

func TestOpenCodeInput(t *testing.T) {
	e, err := DecodeOpenCodeEvent([]byte(`{
		"event":"pre-tool-use","sessionID":"s","tool":"edit","callID":"c",
		"args":{"filePath":"example","file_path":"wrong","oldString":"a","newString":"b","replaceAll":true}
	}`), "opencode")
	if err != nil || e.ToolInput["file_path"] != "example" || e.ToolInput["old_string"] != "a" ||
		e.ToolInput["new_string"] != "b" || e.ToolInput["replace_all"] != true || len(e.ToolInput) != 4 {
		t.Fatalf("edit: %+v %v", e, err)
	}
	for _, tc := range []struct{ tool, want string }{
		{"bash", "/work"},
		{"Bash", "/other"}, // A custom tool keeps its arguments.
	} {
		raw := `{
			"event":"pre-tool-use","sessionID":"s","tool":"` + tc.tool + `","callID":"c","cwd":"/project",
			"args":{"workdir":"/work","cwd":"/other","command":"echo hello"}
		}`
		e, err := DecodeOpenCodeEvent([]byte(raw), "opencode")
		if err != nil || e.CWD != "/project" || e.ToolInput["cwd"] != tc.want || e.ToolInput["command"] != "echo hello" {
			t.Fatalf("%s: %+v %v", tc.tool, e, err)
		}
	}
}

func TestOpenCodeSubagentStop(t *testing.T) {
	e, err := DecodeOpenCodeEvent([]byte(`{"event":"subagent-stop","sessionID":"parent"}`), "opencode")
	if err != nil || e.HookName != hook.HookSubagentStop || e.SessionID != "opencode-parent" || e.HookName.CanBlock() {
		t.Fatalf("%+v %v", e, err)
	}
}

func TestOpenCodePromptAndInvalidEvents(t *testing.T) {
	e, err := DecodeOpenCodeEvent([]byte(`{"event":"user-prompt-submit","sessionID":"ses_1","prompt":"read the project"}`), "opencode")
	if err != nil || e.HookName != hook.HookUserPromptSubmit || e.ToolInput["prompt"] != "read the project" {
		t.Fatalf("prompt: %+v %v", e, err)
	}
	for _, raw := range []string{
		`{`, `{}`, `{"event":"session-start"}`, `{"event":"unknown","sessionID":"s"}`,
		`{"event":"pre-tool-use","sessionID":"s","tool":"read"}`,
		`{"event":"post-tool-use","sessionID":"s","callID":"id"}`,
		`{"event":"stop","sessionID":"s"} {}`,
	} {
		if _, err := DecodeOpenCodeEvent([]byte(raw), "opencode"); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
}

func TestOpenCodeOnlyInterceptsPreToolDeny(t *testing.T) {
	deny := hook.Result{Decision: hook.DecisionDeny, Reason: "policy"}
	for _, tc := range []struct {
		event   hook.HookName
		result  hook.Result
		blocked bool
	}{
		{hook.HookPreToolUse, deny, true},
		{hook.HookPreToolUse, hook.Result{Decision: "unknown"}, true},
		{hook.HookPreToolUse, hook.Result{Decision: hook.DecisionAllow}, false},
		{hook.HookPreToolUse, hook.FailOpen("offline"), false},
		{hook.HookUserPromptSubmit, deny, false},
		{hook.HookPostToolUse, deny, false},
	} {
		out, err := EncodeOpenCodeResult(tc.event, tc.result)
		if err != nil || !json.Valid(out) || strings.Contains(string(out), `"decision":"deny"`) != tc.blocked || (!tc.blocked && string(out) != "{}") {
			t.Fatalf("%v: %s %v", tc, out, err)
		}
	}
}
