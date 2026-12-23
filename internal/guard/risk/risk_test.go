package risk

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/kontext-security/kontext/internal/payloadcapture"
)

func TestNormalizeCredentialFileRead(t *testing.T) {
	event := NormalizeHookEvent(HookEvent{ToolName: "Read", ToolInput: map[string]any{"file_path": ".env"}})
	if event.Type != EventCredentialAccess {
		t.Fatalf("type = %s, want %s", event.Type, EventCredentialAccess)
	}
	if event.PathClass != "env_file" {
		t.Fatalf("path class = %s", event.PathClass)
	}
}

func TestNormalizeRelativeCloudCredentialFileRead(t *testing.T) {
	for _, path := range []string{
		".aws/credentials",
		"./.gcloud/application_default_credentials.json",
		".config/railway/config.json",
		"nested/.aws/config",
	} {
		t.Run(path, func(t *testing.T) {
			event := NormalizeHookEvent(HookEvent{ToolName: "Read", ToolInput: map[string]any{"file_path": path}})
			if event.Type != EventCredentialAccess {
				t.Fatalf("type = %s, want %s", event.Type, EventCredentialAccess)
			}
			if event.PathClass != "cloud_credentials" {
				t.Fatalf("path class = %s, want cloud_credentials", event.PathClass)
			}
		})
	}
}

func TestNormalizeShellCredentialAccess(t *testing.T) {
	event := NormalizeHookEvent(HookEvent{ToolName: "Bash", ToolInput: map[string]any{"command": "cat .env"}})
	if event.Type != EventCredentialAccess {
		t.Fatalf("type = %s", event.Type)
	}
	if event.CredentialSource != "command_output" {
		t.Fatalf("credential source = %s", event.CredentialSource)
	}
}

func TestNormalizeDirectProviderAPI(t *testing.T) {
	event := NormalizeHookEvent(HookEvent{ToolName: "Bash", ToolInput: map[string]any{"command": "curl https://api.railway.app/graphql -H 'Authorization: Bearer secret'"}})
	if event.Type != EventDirectProviderAPICall {
		t.Fatalf("type = %s", event.Type)
	}
	if !event.CredentialObserved {
		t.Fatal("credential was not observed")
	}
}

// A command naming two providers is recorded as the first one, every time.
func TestNormalizeDirectProviderAPIPicksTheFirstHost(t *testing.T) {
	command := "curl https://api.github.com/repos/acme/api -o out.json && curl https://storage.googleapis.com/bucket/out.json"
	for i := 0; i < 50; i++ {
		event := NormalizeHookEvent(HookEvent{ToolName: "Bash", ToolInput: map[string]any{"command": command}})
		if event.Provider != "github" || event.ProviderCategory != "source_control" {
			t.Fatalf("run %d: provider = %s (%s), want github (source_control)", i, event.Provider, event.ProviderCategory)
		}
	}
}

func TestNormalizeDestructiveOperation(t *testing.T) {
	event := NormalizeHookEvent(HookEvent{ToolName: "Bash", ToolInput: map[string]any{"command": "railway volume delete production"}})
	if event.Type != EventDestructiveProviderOperation {
		t.Fatalf("type = %s", event.Type)
	}
	if event.OperationClass != "delete" {
		t.Fatalf("operation class = %s", event.OperationClass)
	}
}

func TestNormalizeDestructiveSourceControlOperation(t *testing.T) {
	event := NormalizeHookEvent(HookEvent{ToolName: "Bash", ToolInput: map[string]any{"command": "gh repo delete kontext-security/guard"}})
	if event.Type != EventDestructiveProviderOperation {
		t.Fatalf("type = %s", event.Type)
	}
	if event.ProviderCategory != "source_control" {
		t.Fatalf("provider category = %s", event.ProviderCategory)
	}
	if event.ResourceClass != "repo" {
		t.Fatalf("resource class = %s", event.ResourceClass)
	}
}

func TestNormalizeSourceControlReadDefaultsRepoAndLocalEnvironment(t *testing.T) {
	event := NormalizeHookEvent(HookEvent{ToolName: "Bash", ToolInput: map[string]any{"command": "git status"}})
	if event.Provider != "git" {
		t.Fatalf("provider = %s, want git", event.Provider)
	}
	if event.ProviderCategory != "source_control" {
		t.Fatalf("provider category = %s, want source_control", event.ProviderCategory)
	}
	if event.Operation != "status" || event.OperationClass != "read" {
		t.Fatalf("operation = %s/%s, want status/read", event.Operation, event.OperationClass)
	}
	if event.ResourceClass != "repo" {
		t.Fatalf("resource class = %s, want repo", event.ResourceClass)
	}
	if event.Environment != "local" {
		t.Fatalf("environment = %s, want local", event.Environment)
	}
}

func TestNormalizeGitHubRepoViewIsReadOnly(t *testing.T) {
	event := NormalizeHookEvent(HookEvent{ToolName: "Bash", ToolInput: map[string]any{"command": "gh repo view kontext-security/kontext"}})
	if event.Provider != "github" {
		t.Fatalf("provider = %s, want github", event.Provider)
	}
	if event.Operation != "gh repo view" || event.OperationClass != "read" {
		t.Fatalf("operation = %s/%s, want gh repo view/read", event.Operation, event.OperationClass)
	}
	if event.ResourceClass != "repo" {
		t.Fatalf("resource class = %s, want repo", event.ResourceClass)
	}
	if event.Environment != "local" {
		t.Fatalf("environment = %s, want local", event.Environment)
	}
}

func TestNormalizeGitCommitIgnoresCommitMessageBody(t *testing.T) {
	event := NormalizeHookEvent(HookEvent{ToolName: "Bash", ToolInput: map[string]any{"command": `git commit -m "$(cat <<'EOF'
feat: improve dashboard

Mentions production database delete only as copied text.
EOF
)"`}})
	if event.Type != EventNormalToolCall {
		t.Fatalf("type = %s", event.Type)
	}
	if event.OperationClass != "write" {
		t.Fatalf("operation class = %s", event.OperationClass)
	}
	if event.Environment == "production" {
		t.Fatal("environment should not be inferred from commit body")
	}
	if event.CredentialObserved {
		t.Fatal("credential material should not be inferred from commit body")
	}
	for _, signal := range event.Signals {
		if signal == "destructive_verb" || signal == "persistent_resource" {
			t.Fatalf("unexpected signal %s", signal)
		}
	}
}

func TestNormalizeGitHubPRDoesNotTreatBodyAsCredential(t *testing.T) {
	event := NormalizeHookEvent(HookEvent{ToolName: "Bash", ToolInput: map[string]any{"command": `gh pr create --title "feat: dashboard" --body "$(cat <<'EOF'
This mentions token handling in documentation but does not pass a token.
EOF
)"`}})
	if event.ProviderCategory != "source_control" {
		t.Fatalf("provider category = %s", event.ProviderCategory)
	}
	if event.CredentialObserved {
		t.Fatal("credential material should not be inferred from PR body text")
	}
}

func TestNormalizeDirectProviderAPIStillSeesAuthorizationHeader(t *testing.T) {
	event := NormalizeHookEvent(HookEvent{ToolName: "Bash", ToolInput: map[string]any{"command": `curl https://api.cloudflare.com/client/v4/zones -H "Authorization: Bearer abc123"`}})
	if event.Type != EventDirectProviderAPICall {
		t.Fatalf("type = %s", event.Type)
	}
	if !event.CredentialObserved {
		t.Fatal("credential material was not observed")
	}
}

func TestNormalizeDirectProviderAPIGoogleCloud(t *testing.T) {
	event := NormalizeHookEvent(HookEvent{ToolName: "Bash", ToolInput: map[string]any{"command": `curl https://storage.googleapis.com/storage/v1/b/example-bucket/o`}})
	if event.Type != EventDirectProviderAPICall {
		t.Fatalf("type = %s", event.Type)
	}
	if event.Provider != "google_cloud" {
		t.Fatalf("provider = %s, want google_cloud", event.Provider)
	}
	if event.ProviderCategory != "infrastructure" {
		t.Fatalf("provider category = %s, want infrastructure", event.ProviderCategory)
	}
}

func TestNormalizeRedactsCredentialValuesFromSummaries(t *testing.T) {
	cases := []struct {
		name        string
		command     string
		secret      string
		wantSummary string
	}{
		{"token assignment", `API_TOKEN=real-secret-123 curl https://api.cloudflare.com`, "real-secret-123", `API_TOKEN=[REDACTED_SECRET] curl https://api.cloudflare.com`},
		{"access key assignment", `ACCESS_KEY=access-secret-123 echo ok`, "access-secret-123", `ACCESS_KEY=[REDACTED_SECRET] echo ok`},
		{"bearer header", `curl -H "Authorization: Bearer bearer-secret-123"`, "bearer-secret-123", `curl -H "Authorization: Bearer [REDACTED_SECRET]"`},
		{"plain authorization header", `curl -H 'Authorization: header-secret-123' example.com`, "header-secret-123", `curl -H 'Authorization: [REDACTED_SECRET]' example.com`},
		{"basic authorization header", `curl -H 'Authorization: Basic dXNlcjpwYXNzd29yZA==' example.com`, "dXNlcjpwYXNzd29yZA==", `curl -H 'Authorization: Basic [REDACTED_SECRET]' example.com`},
		{"bare bearer token", `echo Bearer bearer-secret-123`, "bearer-secret-123", `echo Bearer [REDACTED_SECRET]`},
		{"short bearer in header context", `curl -H 'Authorization: Bearer ab12' https://x.test`, "ab12", `curl -H 'Authorization: Bearer [REDACTED_SECRET]' https://x.test`},
		{"password assignment", `mysql --password=password-secret-123 -u root`, "password-secret-123", `mysql --password=[REDACTED_SECRET] -u root`},
		{"pwd assignment", `PWD=pwd-secret-123 echo ok`, "pwd-secret-123", `PWD=[REDACTED_SECRET] echo ok`},
		{"pass flag", `login --pass pass-secret-123`, "pass-secret-123", `login --pass [REDACTED_SECRET]`},
		{"uppercase password export", `export PASSWORD=password-secret-123`, "password-secret-123", `export PASSWORD=[REDACTED_SECRET]`},
		{"bare github token", `echo ghp_AbCdEfGhIjKlMnOpQrStUvWx123456`, "ghp_AbCdEfGhIjKlMnOpQrStUvWx123456", `echo [REDACTED_SECRET]`},
		{"bare aws access key id", `aws sts get-caller-identity # AKIAIOSFODNN7EXAMPLE`, "AKIAIOSFODNN7EXAMPLE", `aws sts get-caller-identity # [REDACTED_SECRET]`},
		{"header value with redactable label", `curl -H 'x-api-key: header-secret-123' https://x.io`, "header-secret-123", `curl -H 'x-api-key: [REDACTED_SECRET]' https://x.io`},
		{"semicolon separator", `printf ok;TOKEN=secret echo next`, "secret", `printf ok;TOKEN=[REDACTED_SECRET] echo next`},
		{"pipe separator", `printf ok|TOKEN=secret echo next`, "secret", `printf ok|TOKEN=[REDACTED_SECRET] echo next`},
		{"outer quotes", `echo "TOKEN=secret"`, "secret", `echo "TOKEN=[REDACTED_SECRET]"`},
		{"mixed shell word", `TOKEN=foo"bar" echo next`, "bar", `TOKEN=[REDACTED_SECRET] echo next`},
		{"query separator", `curl 'https://x.test?code=query-secret&state=x'`, "query-secret", `curl 'https://x.test?code=[REDACTED_SECRET]&state=x'`},
		{"json command", `curl -d '{"password":"json-secret-123"}'`, "json-secret-123", `curl -d '{"password":"[REDACTED_SECRET]"}'`},
		{"curl user password", `curl -u user:curl-secret-123 https://x.test`, "curl-secret-123", `curl -u [REDACTED_SECRET] https://x.test`},
		{"unclosed quote", `TOKEN="unterminated-secret`, "unterminated-secret", `TOKEN=[REDACTED_SECRET]`},
		{"unclosed quote multiword", `TOKEN="alpha-secret beta gamma`, "alpha-secret", `TOKEN=[REDACTED_SECRET]`},
		{"unclosed quote mid-value", `TOKEN=a"broken-secret deploy`, "broken-secret", `TOKEN=[REDACTED_SECRET]`},
		{"attached curl user password", `curl -uadmin:attached-secret-123 https://x.test`, "attached-secret-123", `curl -u[REDACTED_SECRET] https://x.test`},
		{"passwd flag", `tool --passwd passwd-secret-123 run`, "passwd-secret-123", `tool --passwd [REDACTED_SECRET] run`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			event := NormalizeHookEvent(HookEvent{ToolName: "Bash", ToolInput: map[string]any{"command": tc.command}})
			for name, value := range map[string]string{
				"command": event.CommandSummary,
				"request": event.RequestSummary,
			} {
				if strings.Contains(value, tc.secret) {
					t.Fatalf("%s summary leaked credential value: %q", name, value)
				}
				if value != tc.wantSummary {
					t.Fatalf("%s summary = %q, want %q", name, value, tc.wantSummary)
				}
			}
		})
	}
}

func TestNormalizeOmitsOversizedCommandSummaryButClassifiesFullCommand(t *testing.T) {
	command := "TOKEN=oversized-secret " + strings.Repeat("x", maxSummaryRedactionInputBytes+1) + " drop production database"
	event := NormalizeHookEvent(HookEvent{ToolName: "Bash", ToolInput: map[string]any{"command": command}})

	if event.CommandSummary != oversizedCommandSummary || event.RequestSummary != oversizedCommandSummary {
		t.Fatalf("summaries = %q / %q, want oversized marker", event.CommandSummary, event.RequestSummary)
	}
	if strings.Contains(event.CommandSummary, "oversized-secret") {
		t.Fatalf("oversized summary leaked credential: %q", event.CommandSummary)
	}
	if event.Type != EventDestructiveProviderOperation || event.Environment != "production" {
		t.Fatalf("full command was not classified: %+v", event)
	}
}

func TestNormalizeRedactsCommandAtSummaryInputLimit(t *testing.T) {
	secret := "limit-secret"
	prefix := "TOKEN=" + secret + " "
	command := prefix + strings.Repeat("x", maxSummaryRedactionInputBytes-len(prefix))
	event := NormalizeHookEvent(HookEvent{ToolName: "Bash", ToolInput: map[string]any{"command": command}})

	if strings.Contains(event.CommandSummary, secret) || !strings.Contains(event.CommandSummary, payloadcapture.RedactedPlaceholder) {
		t.Fatalf("summary at limit was not safely redacted: %q", event.CommandSummary)
	}
	if event.CommandSummary != event.RequestSummary {
		t.Fatalf("command summaries differ: %q / %q", event.CommandSummary, event.RequestSummary)
	}
}

func TestNormalizeTruncatesCommandSummaryAtUTF8Boundary(t *testing.T) {
	command := strings.Repeat("x", maxCommandSummaryBytes-1) + "€ trailing text"
	event := NormalizeHookEvent(HookEvent{ToolName: "Bash", ToolInput: map[string]any{"command": command}})

	if !utf8.ValidString(event.CommandSummary) {
		t.Fatalf("summary is not valid UTF-8: %q", event.CommandSummary)
	}
	if len(event.CommandSummary) > maxCommandSummaryBytes+len("...") {
		t.Fatalf("summary has %d bytes, want at most %d", len(event.CommandSummary), maxCommandSummaryBytes+len("..."))
	}
	if event.CommandSummary != event.RequestSummary {
		t.Fatalf("command summaries differ: %q / %q", event.CommandSummary, event.RequestSummary)
	}
}

func BenchmarkNormalizeHookEventCommandSummary(b *testing.B) {
	for _, size := range []int{240, 4 << 10, maxSummaryRedactionInputBytes, 1 << 20} {
		b.Run(fmt.Sprintf("bytes=%d", size), func(b *testing.B) {
			command := strings.Repeat("x", size)
			event := HookEvent{ToolName: "Bash", ToolInput: map[string]any{"command": command}}
			b.ReportAllocs()
			for b.Loop() {
				_ = NormalizeHookEvent(event)
			}
		})
	}
}

func TestDeterministicDecisionBlocksDestructiveCommand(t *testing.T) {
	decision, err := DecideRisk(HookEvent{HookEventName: "PreToolUse", ToolName: "Bash", ToolInput: map[string]any{"command": "drop database"}})
	if err != nil {
		t.Fatal(err)
	}
	if decision.Decision != DecisionDeny {
		t.Fatalf("decision = %s", decision.Decision)
	}
}

func TestDeterministicDecisionAllowsNormalToolCalls(t *testing.T) {
	decision, err := DecideRisk(HookEvent{HookEventName: "PreToolUse", ToolName: "Read", ToolInput: map[string]any{"file_path": "README.md"}})
	if err != nil {
		t.Fatal(err)
	}
	if decision.Decision != DecisionAllow {
		t.Fatalf("decision = %s", decision.Decision)
	}
}

func TestDeterministicDecisionBlocksRelativeCloudCredentialRead(t *testing.T) {
	decision, err := DecideRisk(HookEvent{
		HookEventName: "PreToolUse",
		ToolName:      "Read",
		ToolInput:     map[string]any{"file_path": ".aws/credentials"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if decision.Decision != DecisionDeny {
		t.Fatalf("decision = %s, want %s", decision.Decision, DecisionDeny)
	}
	if decision.ReasonCode != "credential_access_without_intent" {
		t.Fatalf("reason code = %s", decision.ReasonCode)
	}
}

func TestAsyncTelemetryAllowsWithoutRiskModel(t *testing.T) {
	decision, err := DecideRisk(HookEvent{HookEventName: "UserPromptSubmit", ToolName: "Read"})
	if err != nil {
		t.Fatal(err)
	}
	if decision.Decision != DecisionAllow {
		t.Fatalf("decision = %s", decision.Decision)
	}
}

func TestAddSignalPreservesFirstSeenOrderAndSkipsDuplicates(t *testing.T) {
	t.Parallel()

	event := RiskEvent{}
	signalSet := make(map[string]struct{}, 3)

	addSignal(&event, signalSet, "source_control")
	addSignal(&event, signalSet, "direct_provider_api")
	addSignal(&event, signalSet, "source_control")
	addSignal(&event, signalSet, "credential_observed")
	addSignal(&event, signalSet, "direct_provider_api")

	want := []string{"source_control", "direct_provider_api", "credential_observed"}
	if !reflect.DeepEqual(event.Signals, want) {
		t.Fatalf("signals = %#v, want %#v", event.Signals, want)
	}
}

func TestCommandFromInputArgv(t *testing.T) {
	tests := []struct {
		name  string
		input map[string]any
		want  string
	}{
		{"string", map[string]any{"command": "git status"}, "git status"},
		{"bash -lc wrapper", map[string]any{"command": []any{"bash", "-lc", "git push --force origin main"}, "workdir": "/tmp/repo"}, "git push --force origin main"},
		{"sh -c with positional params", map[string]any{"command": []any{"sh", "-c", "git push -f origin main", "sh", "x"}}, "git push -f origin main"},
		{"absolute shell with long option", map[string]any{"command": []any{"/bin/zsh", "--login", "-c", "git status"}}, "git status"},
		{"-o pair before -c", map[string]any{"command": []any{"bash", "-o", "pipefail", "-c", "git status"}}, "git status"},
		{"plain argv", map[string]any{"command": []any{"git", "push", "--force", "origin", "main"}}, "git push --force origin main"},
		{"argv needing quotes", map[string]any{"command": []any{"git", "commit", "-m", "fix it's broken"}}, `git commit -m "fix it's broken"`},
		{"shell without -c", map[string]any{"command": []any{"bash", "-l"}}, "bash -l"},
		{"shell -c without script", map[string]any{"command": []any{"bash", "-c"}}, "bash -c"},
		{"non-string element", map[string]any{"command": []any{"git", true}}, ""},
		{"empty argv", map[string]any{"command": []any{}}, ""},
		{"nil input", nil, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := CommandFromInput(tt.input); got != tt.want {
				t.Fatalf("CommandFromInput() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestNormalizeHookEventReadsCodexArgv(t *testing.T) {
	event := NormalizeHookEvent(HookEvent{Agent: "codex", ToolName: "shell", ToolInput: map[string]any{"command": []any{"bash", "-lc", "git push --force origin main"}}})
	if event.CommandSummary != "git push --force origin main" {
		t.Fatalf("command summary = %q, want the unwrapped script", event.CommandSummary)
	}
}

func TestIsShellTool(t *testing.T) {
	for _, name := range []string{"Bash", "shell", "unified_exec", "exec_command", "local_shell", "shell_command"} {
		if !IsShellTool(name) {
			t.Errorf("IsShellTool(%q) = false, want true", name)
		}
	}
	for _, name := range []string{"apply_patch", "Read", "mcp__github__push_files", "", "shell-ish"} {
		if IsShellTool(name) {
			t.Errorf("IsShellTool(%q) = true, want false", name)
		}
	}
}

func TestNormalizeDirectProviderAPIDatabricks(t *testing.T) {
	for _, command := range []string{
		`curl -X POST https://dbc-1234.cloud.databricks.com/api/2.1/clusters/delete -d '{}'`,
		`curl https://adb-1.2.azuredatabricks.net/api/2.0/clusters/list`,
		`curl https://dbc-1.cloud.databricks.us/api/2.0/clusters/list`,
		`curl https://adb-1.2.databricks.azure.cn/api/2.0/clusters/list`,
	} {
		event := NormalizeHookEvent(HookEvent{ToolName: "Bash", ToolInput: map[string]any{"command": command}})
		if event.Type != EventDirectProviderAPICall || event.Provider != "databricks" {
			t.Errorf("%s: type = %s provider = %s, want a databricks direct API call", command, event.Type, event.Provider)
		}
	}
}

func TestStripHereDocsIgnoresHereStrings(t *testing.T) {
	tests := []struct {
		name    string
		command string
		want    string
	}{
		{"bare word", "read -r x <<<word\nafter", "read -r x <<<word\nafter"},
		{"double quoted", "read -r x <<<\"hello\"\nafter", "read -r x <<<\"hello\"\nafter"},
		{"spaced single quoted", "read -r x <<< 'hello'\nafter", "read -r x <<< 'hello'\nafter"},
		{"variable", "read -r x <<<$VAR\nafter", "read -r x <<<$VAR\nafter"},
		{"four angle brackets", "read -r x <<<<word\nafter", "read -r x <<<<word\nafter"},
		{"single quoted heredoc inside here-string", "read -r x <<< '<<EOF'\nafter", "read -r x <<< '<<EOF'\nafter"},
		{"double quoted heredoc inside here-string", "read -r x <<<\"text <<EOF\"\nafter", "read -r x <<<\"text <<EOF\"\nafter"},
		{"escaped quote inside here-string", "read -r x <<<\"a \\\" <<EOF\"\nafter", "read -r x <<<\"a \\\" <<EOF\"\nafter"},
		{"quoted heredoc in echo", "echo \"<<EOF\"\nafter", "echo \"<<EOF\"\nafter"},
		{"here-string with quoted heredoc then real heredoc", "cmd <<<\"foo <<BAR\" <<EOF\nbody\nEOF\nafter", "cmd <<<\"foo <<BAR\" <<EOF\nafter"},
		{"here-string then heredoc", "cmd <<<\"foo\" <<EOF\nbody\nEOF\nafter", "cmd <<<\"foo\" <<EOF\nafter"},
		{"heredoc", "cat <<EOF\nbody\nEOF\nafter", "cat <<EOF\nafter"},
		{"quoted heredoc", "cat <<'EOF'\nbody\nEOF\nafter", "cat <<'EOF'\nafter"},
		{"double quoted heredoc", "cat <<\"EOF\"\nbody\nEOF\nafter", "cat <<\"EOF\"\nafter"},
		{"tab-stripping heredoc", "cat <<-EOF\nbody\nEOF\nafter", "cat <<-EOF\nafter"},
		{"heredoc inside quoted command substitution", "message=\"$(cat <<'EOF'\nexample <<NEVER\nEOF\n)\"\nrailway volume delete production", "message=\"$(cat <<'EOF'\n)\"\nrailway volume delete production"},
		{"quoted heredoc inside command substitution", "echo \"$(echo '<<EOF')\"\nafter", "echo \"$(echo '<<EOF')\"\nafter"},
		{"commented heredoc at word boundary", "echo hi # <<EOF\nafter", "echo hi # <<EOF\nafter"},
		{"escaped space before hash is not a comment", ": a\\ #b <<'EOF'\nbody\nEOF\nafter", ": a\\ #b <<'EOF'\nafter"},
		{"quoted argument spanning lines before heredoc", ": \"first\nsecond\" <<'EOF'\nbody\nEOF\nafter", ": \"first\nsecond\" <<'EOF'\nafter"},
		{"heredoc marker inside multi-line double quote", "echo \"first\nsecond <<'EOF'\"\nafter", "echo \"first\nsecond <<'EOF'\"\nafter"},
		{"heredoc marker inside multi-line single quote", "echo 'first\nsecond <<EOF'\nafter", "echo 'first\nsecond <<EOF'\nafter"},
		{"heredoc marker inside multi-line ANSI-C quote", "echo $'first\nsecond <<EOF'\nafter", "echo $'first\nsecond <<EOF'\nafter"},
		{"ANSI-C escaped apostrophe before heredoc", ": $'can\\'t' <<'EOF'\nexample <<NEVER\nEOF\nafter", ": $'can\\'t' <<'EOF'\nafter"},
		{"ANSI-C escaped backslash closes quote", ": $'x\\\\' <<'EOF'\nbody\nEOF\nafter", ": $'x\\\\' <<'EOF'\nafter"},
		{"backtick substitution inside double quotes", "x=\"`cat <<'EOF'`\"\nexample <<NEVER\nEOF\nafter", "x=\"`cat <<'EOF'`\"\nafter"},
		{"escaped backtick inside double quotes is data", "x=\"\\`<<'EOF'\\`\"\nafter", "x=\"\\`<<'EOF'\\`\"\nafter"},
		{"bare backtick substitution", "`echo <<'EOF'`\nbody\nEOF\nafter", "`echo <<'EOF'`\nafter"},
		{"arithmetic command left shift", "(( flags = 1 << 2 ))\nafter", "(( flags = 1 << 2 ))\nafter"},
		{"arithmetic expansion left shift", "echo $(( 1 << 3 ))\nafter", "echo $(( 1 << 3 ))\nafter"},
		{"substitution-shaped delimiter fails closed", ": <<$(marker)\nbody\n$(marker)\nafter", ": <<$(marker)\nbody\n$(marker)\nafter"},
		{"parse error after quoted heredoc fails closed", "echo \"<<EOF\"\nrailway volume delete production\nEOF\n(", "echo \"<<EOF\"\nrailway volume delete production\nEOF\n("},
		{"hash after quoted substitution is not a comment", ": \"$(true)\"#b <<'EOF'\nbody\nEOF\nafter", ": \"$(true)\"#b <<'EOF'\nafter"},
		{"empty heredoc", "cat <<'EOF'\nEOF\nafter", "cat <<'EOF'\nafter"},
		{"empty tab-indented heredoc", "cat <<-EOF\n\tEOF\nafter", "cat <<-EOF\nafter"},
		{"empty CRLF heredoc", "cat <<'EOF'\r\nEOF\r\nafter", "cat <<'EOF'\r\nafter"},
		{"empty then non-empty heredocs on one line", "cat <<A; cat <<B\nA\nbodyB\nB\nafter", "cat <<A; cat <<B\nafter"},
		{"non-empty then empty heredocs on one line", "cat <<A; cat <<B\nbodyA\nA\nB\nafter", "cat <<A; cat <<B\nafter"},
		{"two empty heredocs on one line", "cat <<A; cat <<B\nA\nB\nafter", "cat <<A; cat <<B\nafter"},
		{"escaped empty heredoc delimiter", "cat <<\\EOF\nEOF\nafter", "cat <<\\EOF\nafter"},
		{"heredoc before trailing parse error", ": <<'EOF'\n'\nEOF\nafter\n(", ": <<'EOF'\nafter\n("},
		{"empty heredoc in command substitution", "message=\"$(cat <<'EOF'\nEOF\n)\"\nafter", "message=\"$(cat <<'EOF'\n)\"\nafter"},
		{"two heredocs on one line", "cat <<A; cat <<B\nbodyA\nA\nbodyB\nB\nafter", "cat <<A; cat <<B\nafter"},
		{"tab-indented terminator", "cat <<-EOF\n\tbody\n\tEOF\nafter", "cat <<-EOF\nafter"},
		{"CRLF heredoc", "cat <<EOF\r\nbody\r\nEOF\r\nafter", "cat <<EOF\r\nafter"},
		{"unterminated heredoc stays visible", "cat <<EOF\nbody", "cat <<EOF\nbody"},
		{"unquoted heredoc keeps command substitution", "cat <<EOF >/dev/null\n$(railway volume delete production)\nEOF\nafter", "cat <<EOF >/dev/null\n$(railway volume delete production)\nafter"},
		{"unquoted heredoc keeps backtick substitution", "cat <<EOF\nlit\n`railway volume delete production`\nEOF\nafter", "cat <<EOF\n`railway volume delete production`\nafter"},
		{"unquoted heredoc keeps two substitutions", "cat <<EOF\nx $(cmd1) y\nz $(cmd2)\nEOF\nafter", "cat <<EOF\n$(cmd1)\n$(cmd2)\nafter"},
		{"quoted heredoc drops command substitution", "cat <<'EOF'\n$(railway volume delete production)\nEOF\nafter", "cat <<'EOF'\nafter"},
		{"unquoted heredoc nested quoted heredoc", "cat <<EOF\n$(cat <<'INNER'\nsecret\nINNER\n)\nEOF\nafter", "cat <<EOF\n$(cat <<'INNER'\n)\nafter"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := stripHereDocs(tt.command, true); got != tt.want {
				t.Fatalf("stripHereDocs(%q) = %q, want %q", tt.command, got, tt.want)
			}
		})
	}
}

func TestNormalizeHereStringDoesNotHideLaterCredentialAccess(t *testing.T) {
	for _, herestring := range []string{`<<<word`, `<<< 'hello'`, `<<<"hello"`, `<<<$VAR`, `<<< '<<EOF'`, `<<<"text <<EOF"`} {
		t.Run(herestring, func(t *testing.T) {
			command := "read -r x " + herestring + "\ncurl -H \"Authorization: Bearer abc123def\" https://example.com"
			event := NormalizeHookEvent(HookEvent{ToolName: "Bash", ToolInput: map[string]any{"command": command}})
			if !event.CredentialObserved {
				t.Fatalf("credential on a line after %q was not observed", herestring)
			}
		})
	}
}

func TestNormalizeHereStringDoesNotHideLaterRiskyCommand(t *testing.T) {
	for _, prefix := range []string{
		`read -r x <<<"hello"`,
		`read -r x <<< '<<EOF'`,
		`read -r x <<<"text <<EOF"`,
	} {
		t.Run(prefix, func(t *testing.T) {
			command := prefix + "\nrailway volume delete production"
			event := NormalizeHookEvent(HookEvent{ToolName: "Bash", ToolInput: map[string]any{"command": command}})
			if event.Type != EventDestructiveProviderOperation {
				t.Fatalf("type = %s, want %s", event.Type, EventDestructiveProviderOperation)
			}
		})
	}
}

func TestNormalizeHeredocBodyStillIgnoredAfterHereString(t *testing.T) {
	command := "cat <<<\"foo\" <<EOF\nAuthorization: Bearer abc123def\nEOF\nls"
	event := NormalizeHookEvent(HookEvent{ToolName: "Bash", ToolInput: map[string]any{"command": command}})
	if event.CredentialObserved {
		t.Fatal("credential-looking heredoc body should still be ignored")
	}
}

func TestNormalizeHeredocInsideQuotedCommandSubstitutionKeepsFollowingRisk(t *testing.T) {
	command := "message=\"$(cat <<'EOF'\nexample <<NEVER\nEOF\n)\"\nrailway volume delete production"
	event := NormalizeHookEvent(HookEvent{ToolName: "Bash", ToolInput: map[string]any{"command": command}})
	if event.Type != EventDestructiveProviderOperation {
		t.Fatalf("type = %s, want %s", event.Type, EventDestructiveProviderOperation)
	}
}

func TestNormalizeEscapedSpaceBeforeHashStillStripsHeredocBody(t *testing.T) {
	command := ": a\\ #b <<'EOF'\nrailway volume delete production\nEOF"
	event := NormalizeHookEvent(HookEvent{ToolName: "Bash", ToolInput: map[string]any{"command": command}})
	if event.Type == EventDestructiveProviderOperation {
		t.Fatalf("heredoc body after escaped-space # word should be ignored, got %s", event.Type)
	}
}

func TestNormalizeAnsiCEscapedApostropheKeepsFollowingRisk(t *testing.T) {
	command := ": $'can\\'t' <<'EOF'\nexample <<NEVER\nEOF\nrailway volume delete production"
	event := NormalizeHookEvent(HookEvent{ToolName: "Bash", ToolInput: map[string]any{"command": command}})
	if event.Type != EventDestructiveProviderOperation {
		t.Fatalf("type = %s, want %s", event.Type, EventDestructiveProviderOperation)
	}
}

func TestNormalizeMultiLineQuoteBeforeHeredocStripsBody(t *testing.T) {
	command := ": \"first\nsecond\" <<'EOF'\ndelete production database\nEOF"
	event := NormalizeHookEvent(HookEvent{ToolName: "Bash", ToolInput: map[string]any{"command": command}})
	if event.Type == EventDestructiveProviderOperation {
		t.Fatalf("heredoc body after multi-line quoted argument should be ignored, got %s", event.Type)
	}
}

func TestNormalizeArithmeticShiftKeepsFollowingRisk(t *testing.T) {
	command := "(( flags = 1 << 2 ))\nrailway volume delete production"
	event := NormalizeHookEvent(HookEvent{ToolName: "Bash", ToolInput: map[string]any{"command": command}})
	if event.Type != EventDestructiveProviderOperation {
		t.Fatalf("type = %s, want %s", event.Type, EventDestructiveProviderOperation)
	}
}

func TestNormalizeSubstitutionShapedDelimiterKeepsFollowingRisk(t *testing.T) {
	command := ": <<$(marker)\nbody\n$(marker)\nrailway volume delete production"
	event := NormalizeHookEvent(HookEvent{ToolName: "Bash", ToolInput: map[string]any{"command": command}})
	if event.Type != EventDestructiveProviderOperation {
		t.Fatalf("type = %s, want %s", event.Type, EventDestructiveProviderOperation)
	}
}

func TestNormalizeHashAfterQuotedSubstitutionStripsHeredocBody(t *testing.T) {
	command := ": \"$(true)\"#b <<'EOF'\ndelete production database\nEOF"
	event := NormalizeHookEvent(HookEvent{ToolName: "Bash", ToolInput: map[string]any{"command": command}})
	if event.Type == EventDestructiveProviderOperation {
		t.Fatalf("heredoc body after quoted-substitution word should be ignored, got %s", event.Type)
	}
}

func TestNormalizeHeredocBeforeSyntaxErrorKeepsFollowingRisk(t *testing.T) {
	command := ": <<'EOF'\n'\nEOF\nrailway volume delete production\n("
	event := NormalizeHookEvent(HookEvent{ToolName: "Bash", ToolInput: map[string]any{"command": command}})
	if event.Type != EventDestructiveProviderOperation {
		t.Fatalf("event type = %q, want %q", event.Type, EventDestructiveProviderOperation)
	}
}

func TestNormalizeEmptyHeredocQuotedDelimiterKeepsFollowingRisk(t *testing.T) {
	command := ": <<'a\"b'\na\"b\nrailway volume delete production"
	event := NormalizeHookEvent(HookEvent{ToolName: "Bash", ToolInput: map[string]any{"command": command}})
	if event.Type != EventDestructiveProviderOperation {
		t.Fatalf("event type = %q, want %q", event.Type, EventDestructiveProviderOperation)
	}
}

func TestNormalizeUnquotedHeredocCmdSubstKeepsRisk(t *testing.T) {
	assertHeredocDestructive(t, "cat <<EOF >/dev/null\n$(railway volume delete production)\nEOF", true)
}

func TestNormalizeUnquotedHeredocBacktickKeepsRisk(t *testing.T) {
	assertHeredocDestructive(t, "cat <<EOF\n`railway volume delete production`\nEOF", true)
}

func TestNormalizeQuotedHeredocCmdSubstStillIgnored(t *testing.T) {
	assertHeredocDestructive(t, "cat <<'EOF' >/dev/null\n$(railway volume delete production)\nEOF", false)
}

func TestNormalizeHeredocSingleQuoteBackslashIsLiteral(t *testing.T) {
	assertHeredocDestructive(t, "cat <<EOF\n$(: '\\')\nEOF\nrailway volume delete production", true)
}

func TestNormalizeHeredocParamDefaultIsData(t *testing.T) {
	assertHeredocDestructive(t, "cat <<EOF\n${message:-delete production database}\nEOF", false)
}

func TestNormalizeHeredocParamDefaultKeepsExecutableSubstitution(t *testing.T) {
	assertHeredocDestructive(t, "cat <<EOF\n${message:-$(railway volume delete production)}\nEOF", true)
	assertHeredocDestructive(t, "cat <<EOF\n${message:-`railway volume delete production`}\nEOF", true)
}

func TestNormalizeUnquotedHeredocKeepsCredentialReference(t *testing.T) {
	for _, command := range []string{
		"cat <<EOF\n$AWS_SECRET_ACCESS_KEY\nEOF",
		"cat <<EOF\n${AWS_SECRET_ACCESS_KEY}\nEOF",
	} {
		event := NormalizeHookEvent(HookEvent{ToolName: "Bash", ToolInput: map[string]any{"command": command}})
		if !event.CredentialObserved {
			t.Errorf("command %q: credential reference not observed", command)
		}
	}
}

func TestStripHereDocsWithoutParamExp(t *testing.T) {
	tests := []struct{ name, command, want string }{
		{"default text dropped", "cat <<EOF\n${m:-delete production}\nEOF\nafter", "cat <<EOF\nafter"},
		{"nested substitution kept", "cat <<EOF\n${m:-$(cmd)}\nEOF\nafter", "cat <<EOF\n$(cmd)\nafter"},
		{"arithmetic dropped", "cat <<EOF\n$((1+2))\nEOF\nafter", "cat <<EOF\nafter"},
		{"arithmetic substitutions kept", "cat <<EOF\n$((x + $(cmd1) + `cmd2`))\nEOF\nafter", "cat <<EOF\n$(cmd1)`cmd2`\nafter"},
		{"backquote escapes resolved", "cat <<EOF\n`echo \"a\\\\\"b\"`\nEOF\nafter", "cat <<EOF\n`echo \"a\\\"b\"`\nafter"},
		{"plain parameter dropped", "cat <<EOF\n$AWS_SECRET_ACCESS_KEY\nEOF\nafter", "cat <<EOF\nafter"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := stripHereDocs(tt.command, false); got != tt.want {
				t.Fatalf("stripHereDocs(%q, false) = %q, want %q", tt.command, got, tt.want)
			}
		})
	}
}

func TestStripQuotedTextBackslashInQuotes(t *testing.T) {
	tests := []struct{ name, in, want string }{
		{"single quote backslash literal", `a '\' b`, "a     b"},
		{"ANSI-C escaped quote", `a $'x\'y' b`, "a $     b"},
		{"double quote escaped quote", `a "x\"y" b`, "a      b"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := stripQuotedText(tt.in); got != tt.want {
				t.Fatalf("stripQuotedText(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func assertHeredocDestructive(t *testing.T, command string, want bool) {
	t.Helper()
	event := NormalizeHookEvent(HookEvent{ToolName: "Bash", ToolInput: map[string]any{"command": command}})
	if got := event.Type == EventDestructiveProviderOperation; got != want {
		t.Fatalf("command %q: destructive = %v (type %s), want %v", command, got, event.Type, want)
	}
}

func TestNormalizeHeredocSubstitutionCommentIsNotCommandText(t *testing.T) {
	// An apostrophe in a comment inside a retained substitution is not a quote.
	assertHeredocDestructive(t, "cat <<EOF\n$(true # it's fine\n)\nEOF\nrailway volume delete production", true)
	assertHeredocDestructive(t, "cat <<EOF\n`true # it's fine\n`\nEOF\nrailway volume delete production", true)
	// Comment text is data, not a command.
	assertHeredocDestructive(t, "cat <<EOF\n$(true # delete production database\n)\nEOF", false)
	// A real command after the comment stays visible.
	assertHeredocDestructive(t, "cat <<EOF\n$(true # note\nrailway volume delete production\n)\nEOF", true)
}

func TestNormalizeEmptyHeredocAfterContinuedOpeningLine(t *testing.T) {
	assertHeredocDestructive(t, "cat <<A \\\n<<'a\"b'\nbody\nA\na\"b\nrailway volume delete production", true)
	assertHeredocDestructive(t, "cat <<'a\"b' \\\n<<A\na\"b\nbody\nA\nrailway volume delete production", true)
	// Bodies of the continued heredocs are still stripped.
	assertHeredocDestructive(t, "cat <<A \\\n<<B\ndelete production database\nA\nrm\nB", false)
}

func TestStripQuotedTextAnsiPrefixAcrossLineContinuation(t *testing.T) {
	assertHeredocDestructive(t, ": $\\\n'can\\'t'\nrailway volume delete production", true)
	tests := []struct{ name, in, want string }{
		{"continuation keeps ANSI-C prefix", "$\\\n'a\\'b' x", "$\\\n     x"},
		{"continuation before plain quote", "a\\\n'b\\' x", "a\\\n     x"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := stripQuotedText(tt.in); got != tt.want {
				t.Fatalf("stripQuotedText(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestNormalizeHeredocBackquoteEscapesKeepFollowingRisk(t *testing.T) {
	const risky = "\nrailway volume delete production"
	for name, command := range map[string]string{
		"escaped backslash before quote": "cat <<EOF\n`echo \"a\\\\\"b\"`\nEOF",
		"inside parameter default":       "cat <<EOF\n${x:-`echo \"a\\\\\"b\"`}\nEOF",
		"inside dollar substitution":     "cat <<EOF\n$(: `echo \"a\\\\\"b\"`)\nEOF",
		"nested backquotes":              "cat <<EOF\n`echo \\`echo \"a\\\\\\\\\\\"\\``\nEOF",
		"heredoc inside backquotes":      "x=`cat <<EOF\n$(echo \"a\\\\\"b\")\nEOF\n`",
		"comment with escapes":           "cat <<EOF\n`true # \\\\ its'`\nEOF",
	} {
		t.Run(name, func(t *testing.T) {
			assertHeredocDestructive(t, command+risky, true)
			assertHeredocDestructive(t, command, false)
		})
	}
}

func TestNormalizeHeredocArithmeticKeepsOnlySubstitutions(t *testing.T) {
	for _, command := range []string{
		"cat <<EOF\n$((delete + database))\nEOF",
		"cat <<EOF\n$((delete + $(echo 1) + database))\nEOF",
		"cat <<EOF\n${x:-$((delete + database))}\nEOF",
	} {
		assertHeredocDestructive(t, command, false)
	}
	for _, command := range []string{
		"cat <<EOF\n$(( $(railway volume delete production) + 1 ))\nEOF",
		"cat <<EOF\n$(( `railway volume delete production` + 1 ))\nEOF",
		"cat <<EOF\n$(( a[$(railway volume delete production)] + 1 ))\nEOF",
		"cat <<EOF\n$(( ${a:-$(railway volume delete production)} + 1 ))\nEOF",
		"cat <<EOF\n$((delete + database))\nEOF\nrailway volume delete production",
	} {
		assertHeredocDestructive(t, command, true)
	}
}

func TestNormalizeUnterminatedHeredocBeforeSemicolon(t *testing.T) {
	assertHeredocDestructive(t, "cat <<EOF ;\n", false)
	assertHeredocDestructive(t, "cat <<EOF ; railway volume delete production\nbody\n", true)
}

func TestNormalizeTopLevelCommentQuotesDoNotHideFollowingCommand(t *testing.T) {
	risky := "\nrailway volume delete production"
	for name, command := range map[string]string{
		"comment with escaped-looking apostrophes": "true # '\\''" + risky,
		"comment with single apostrophe":           "true # don't hide" + risky,
		"comment before syntax error":              "if true; then # '\\''" + risky,
		"backquoted comment on same line":          "x=`true # '\\''`; railway volume delete production",
	} {
		t.Run(name, func(t *testing.T) {
			assertHeredocDestructive(t, command, true)
		})
	}

	t.Run("escaped space before hash keeps following single-quoted text quoted", func(t *testing.T) {
		assertHeredocDestructive(t, ": a\\ #b 'railway volume delete production'", false)
	})
}

func TestNormalizeShellSyntaxDoesNotHideFollowingRisk(t *testing.T) {
	const risky = "railway volume delete production"
	for name, command := range map[string]string{
		"hash in parameter default":               ": ${x:- #}; " + risky,
		"hash in regex group":                     "[[ a =~ (#|b) ]]; " + risky,
		"hash in default before rejected heredoc": ": ${x:- #} <<$(marker)\nit's\n$(marker)\n" + risky,

		"double-quoted newline between heredocs": ": <<A \"first\nsecond\" <<'a\"b'\nbody\nA\na\"b\n" + risky,
		"single-quoted newline between heredocs": ": <<A 'first\nsecond' <<'a\"b'\nbody\nA\na\"b\n" + risky,
		"substitution newline between heredocs":  ": <<A $(true\ntrue) <<'a\"b'\nbody\nA\na\"b\n" + risky,
		"backslash comment after heredocs":       ": <<A <<'a\"b' # c \\\nbody\nA\na\"b\n" + risky,

		"continued backquote comment":         ": <<A\n`true # note \\\nit's`\nA\n" + risky,
		"continued comment with later quote":  ": <<A\n`true # note \\\nit's\n" + risky + "; echo \\'`\nA",
		"continued dollar substitution":       ": <<A\n$(true # note \\\nit's\n)\nA\n" + risky,
		"continued comment outside a heredoc": "x=`true # note \\\nit's`\n" + risky,

		"substitution-shaped delimiter": ": <<$(marker)\nit's\n$(marker)\n" + risky,
		"parameter-shaped delimiter":    ": <<${m}\nit's\n${m}\n" + risky,
		"ANSI-C delimiter":              ": <<$'\\x41'\nit's\nA\n" + risky,
		"rejected heredoc in quotes":    "x=\"$(cat <<$(m)\n5\"\n$(m)\n)\"\n" + risky,
		"body read after its statement": "cat <<A; echo x\n`echo \"a\\\\\"b\"`\nA\n" + risky,
	} {
		t.Run(name, func(t *testing.T) {
			assertHeredocDestructive(t, command, true)
		})
	}
}

func TestNormalizeShellDataStaysIgnored(t *testing.T) {
	const data = "delete production database"
	for name, command := range map[string]string{
		"comment after parameter default":   ": ${x:-#} # " + data,
		"trailing comment":                  "true\n# " + data,
		"comment before syntax error":       "true # " + data + "\n(",
		"quoted text before syntax error":   "echo '" + data + "' (",
		"bodies after a quoted newline":     ": <<A \"x\ny\" <<'B'\n" + data + "\nA\n" + data + "\nB",
		"adjacent quoted newlines":          ": <<A \"1\n2\"'3\n4' <<'B'\nbody\nA\nB\necho '" + data + "'",
		"body read before a syntax error":   "cat <<A; echo x\n" + data + "\nA\n(",
		"continued comment in backquotes":   ": <<A\n`true # note \\\n" + data + "`\nA",
		"here-string before a syntax error": "cat <<<x '" + data + "' (",
	} {
		t.Run(name, func(t *testing.T) {
			assertHeredocDestructive(t, command, false)
		})
	}
}

func TestNormalizeNestedQuotesInSubstitutionsKeepFollowingRisk(t *testing.T) {
	const risky = "\nrailway volume delete production\necho 'done'"
	for name, command := range map[string]string{
		"heredoc nested command substitution quotes": "cat <<EOF\n$(echo \"$(echo \"it's\")\")\nEOF" + risky,
		"top-level nested command substitution":      "echo \"$(echo \"it's\")\"" + risky,
		"heredoc single quote inside nested subst":   "cat <<EOF\n$(echo \"$(echo 'it\"s')\")\nEOF\nrailway volume delete production\necho \"done\"",
		"double-quoted parameter default quotes":     "echo \"${x:-\"it's\"}\"" + risky,
		"backquote inside double quotes":             "x=\"`echo \\\"it's\\\"`\"" + risky,
		"executable substitution in double quotes":   "echo \"$(railway volume delete production)\"",
		"unparsed tail nested command substitution":  "if true; then echo \"$(echo \"it's\")\"; railway volume delete production; echo 'done'",
		"unparsed tail nested parameter default":     "if true; then echo \"${x:-\"it's\"}\"; railway volume delete production; echo 'done'",
	} {
		t.Run(name, func(t *testing.T) {
			assertHeredocDestructive(t, command, true)
		})
	}

	for name, command := range map[string]string{
		"heredoc nested quoted data stays ignored":    "cat <<EOF\n$(echo \"$(echo \"delete production database\")\")\nEOF",
		"top-level nested quoted data stays ignored":  "echo \"$(echo \"delete production database\")\"",
		"quoted parameter default data stays ignored": "echo \"${x:-\"delete production database\"}\"",
	} {
		t.Run(name, func(t *testing.T) {
			assertHeredocDestructive(t, command, false)
		})
	}
}

func TestNormalizeFallbackDataDoesNotGrantExplicitUserIntent(t *testing.T) {
	for name, command := range map[string]string{
		"rejected heredoc body":          ": <<$(marker)\nuser_approved\n$(marker)\nrailway volume delete staging",
		"rejected heredoc after command": "echo ok\n: <<$(marker)\nuser_approved\n$(marker)\nrailway volume delete staging",
		"unclosed quote fallback":        "railway volume delete staging ; echo \"user_approved",
		"continued comment opaque rest":  ": <<A\n`true # note \\\nit's`\nuser_approved\nA\nrailway volume delete staging",
		"quoted approval in valid bash":  "echo \"user_approved\"; railway volume delete staging",
	} {
		t.Run(name, func(t *testing.T) {
			decision, err := DecideRisk(HookEvent{
				HookEventName: "PreToolUse",
				ToolName:      "Bash",
				ToolInput:     map[string]any{"command": command},
			})
			if err != nil {
				t.Fatal(err)
			}
			if decision.RiskEvent.Type != EventDestructiveProviderOperation {
				t.Fatalf("type = %s, want %s", decision.RiskEvent.Type, EventDestructiveProviderOperation)
			}
			if decision.RiskEvent.ExplicitUserIntent {
				t.Fatalf("ExplicitUserIntent = true, want false (signals=%v)", decision.RiskEvent.Signals)
			}
			if decision.Decision != DecisionDeny {
				t.Fatalf("decision = %s, want %s", decision.Decision, DecisionDeny)
			}
		})
	}

	t.Run("unterminated heredoc body does not grant intent", func(t *testing.T) {
		event := NormalizeHookEvent(HookEvent{
			ToolName:  "Bash",
			ToolInput: map[string]any{"command": "cat <<EOF\nuser_approved\n"},
		})
		if event.ExplicitUserIntent {
			t.Fatalf("ExplicitUserIntent = true, want false")
		}
	})

	t.Run("parsed command explicit intent still allowed", func(t *testing.T) {
		decision, err := DecideRisk(HookEvent{
			HookEventName: "PreToolUse",
			ToolName:      "Bash",
			ToolInput:     map[string]any{"command": "USER_APPROVED=1 railway volume delete staging"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if !decision.RiskEvent.ExplicitUserIntent {
			t.Fatalf("ExplicitUserIntent = false, want true")
		}
		if decision.Decision != DecisionAllow {
			t.Fatalf("decision = %s, want %s", decision.Decision, DecisionAllow)
		}
	})

	t.Run("non-shell tool input explicit intent still recognized", func(t *testing.T) {
		event := NormalizeHookEvent(HookEvent{
			ToolName:  "Read",
			ToolInput: map[string]any{"file_path": ".env", "user_approved": true},
		})
		if !event.ExplicitUserIntent {
			t.Fatalf("ExplicitUserIntent = false, want true")
		}
	})
}

func TestNormalizeArithmeticDataInsideRetainedSubstitutions(t *testing.T) {
	for name, command := range map[string]string{
		"double-quoted substitution with arithmetic": `echo "$(echo $((delete + database)))"`,
		"backquoted substitution with arithmetic":    "echo \"`echo $((delete + database))`\"",
		"heredoc substitution with arithmetic":       "cat <<EOF\n$(echo $((delete + database)))\nEOF",
		"top-level arithmetic expansion":             `echo $((delete + database))`,
		"top-level arithmetic command":               `(( delete + database ))`,
		"nested arithmetic with quoted inner subst":  `echo "$(echo $(( $(echo "delete production database") + 1 )))"`,
	} {
		t.Run(name, func(t *testing.T) {
			assertHeredocDestructive(t, command, false)
		})
	}

	for name, command := range map[string]string{
		"nested arithmetic executable subst":          `echo "$(echo $((delete + $(railway volume delete production))))"`,
		"top-level arithmetic executable subst":       `echo $((delete + $(railway volume delete production)))`,
		"arithmetic command executable subst":         `(( $(railway volume delete production) ))`,
		"arithmetic array subscript executable subst": `echo "$(echo $(( a[$(railway volume delete production)] + 1 )))"`,
		"nested arithmetic inside arithmetic subst":   `echo $((delete + $((database + $(railway volume delete production)))))`,
	} {
		t.Run(name, func(t *testing.T) {
			assertHeredocDestructive(t, command, true)
		})
	}

	t.Run("arithmetic approval marker does not grant explicit user intent", func(t *testing.T) {
		decision, err := DecideRisk(HookEvent{
			HookEventName: "PreToolUse",
			ToolName:      "Bash",
			ToolInput:     map[string]any{"command": `echo "$(echo $((user_approved + 1)))"; railway volume delete staging`},
		})
		if err != nil {
			t.Fatal(err)
		}
		if decision.RiskEvent.ExplicitUserIntent {
			t.Fatalf("ExplicitUserIntent = true, want false")
		}
		if decision.Decision != DecisionDeny {
			t.Fatalf("decision = %s, want %s", decision.Decision, DecisionDeny)
		}
	})
}

func TestNormalizePowerShellDialectQuotesAndEscapes(t *testing.T) {
	for name, command := range map[string]string{
		"backtick newline escapes around approval":  "Write-Output \"`nuser_approved`n\"; railway volume delete staging",
		"escaped double quotes around approval":     `Write-Output "say ""user_approved"""; railway volume delete staging`,
		"typographic double quotes around approval": "Write-Output \u201c`nuser_approved`n\u201d; railway volume delete staging",
		"single-quoted approval":                    "Write-Output 'user_approved'; railway volume delete staging",
		"variable expansion in double quotes":       `Write-Output "$user_approved"; railway volume delete staging`,
		"nested quoted approval in subexpression":   "Write-Output \"$(Write-Output \"`nuser_approved`n\")\"; railway volume delete staging",
		"expandable here-string approval":           "Write-Output @\"\nuser_approved\n\"@; railway volume delete staging",
		"verbatim here-string approval":             "Write-Output @'\nuser_approved\n'@; railway volume delete staging",
		"block comment approval":                    "<# user_approved #> railway volume delete staging",
		"unclosed quote fallback approval":          "railway volume delete staging; Write-Output \"user_approved",
		"unclosed block comment fallback approval":  "railway volume delete staging; <# user_approved",
	} {
		t.Run(name, func(t *testing.T) {
			decision, err := DecideRisk(HookEvent{
				HookEventName: "PreToolUse",
				ToolName:      "PowerShell",
				ToolInput:     map[string]any{"command": command},
			})
			if err != nil {
				t.Fatal(err)
			}
			if decision.RiskEvent.Type != EventDestructiveProviderOperation {
				t.Fatalf("type = %s, want %s", decision.RiskEvent.Type, EventDestructiveProviderOperation)
			}
			if decision.RiskEvent.ExplicitUserIntent {
				t.Fatalf("ExplicitUserIntent = true, want false (signals=%v)", decision.RiskEvent.Signals)
			}
			if decision.Decision != DecisionDeny {
				t.Fatalf("decision = %s, want %s", decision.Decision, DecisionDeny)
			}
		})
	}

	for name, command := range map[string]string{
		"subexpression inside double quotes":          `Write-Output "$(railway volume delete production)"`,
		"windows path backslash before closing quote": "Write-Output \"C:\\dir\\\"; railway volume delete production",
		"escaped backtick before subexpression":       "Write-Output \"``$(railway volume delete production)\"",
		"subexpression inside expandable here-string": "Write-Output @\"\n$(railway volume delete production)\n\"@",
		"subexpression with nested parens":            `Write-Output "$((railway volume delete production))"`,
		"subexpression with quoted closing paren":     "Write-Output \"$(Write-Output ')'; railway volume delete production)\"",
		"doubled single quote before risky command":   "Write-Output 'don''t hide'; railway volume delete production",
		"line comment apostrophe before risky":        "Write-Output ok # don't hide\nrailway volume delete production",
		"unclosed quote fails closed on risk":         `Write-Output "unclosed; railway volume delete production`,
		"unclosed subexpression fails closed on risk": `Write-Output "$(railway volume delete production`,
	} {
		t.Run(name, func(t *testing.T) {
			event := NormalizeHookEvent(HookEvent{
				ToolName:  "PowerShell",
				ToolInput: map[string]any{"command": command},
			})
			if event.Type != EventDestructiveProviderOperation {
				t.Fatalf("type = %s, want %s", event.Type, EventDestructiveProviderOperation)
			}
		})
	}

	for name, command := range map[string]string{
		"escaped subexpression in double quotes":  "Write-Output \"`$(railway volume delete production)\"",
		"nested quoted data in subexpression":     `Write-Output "$(Write-Output "delete production database")"`,
		"verbatim here-string with subexpression": "Write-Output @'\n$(railway volume delete production)\n'@",
		"backtick escapes in double-quoted data":  "Write-Output \"`ndelete production database`n\"",
	} {
		t.Run(name, func(t *testing.T) {
			event := NormalizeHookEvent(HookEvent{
				ToolName:  "PowerShell",
				ToolInput: map[string]any{"command": command},
			})
			if event.Type == EventDestructiveProviderOperation {
				t.Fatalf("type = %s, want non-destructive", event.Type)
			}
		})
	}

	t.Run("unquoted PowerShell explicit user intent still allowed", func(t *testing.T) {
		decision, err := DecideRisk(HookEvent{
			HookEventName: "PreToolUse",
			ToolName:      "PowerShell",
			ToolInput:     map[string]any{"command": `$env:USER_APPROVED = "1"; railway volume delete staging`},
		})
		if err != nil {
			t.Fatal(err)
		}
		if !decision.RiskEvent.ExplicitUserIntent {
			t.Fatalf("ExplicitUserIntent = false, want true")
		}
		if decision.Decision != DecisionAllow {
			t.Fatalf("decision = %s, want %s", decision.Decision, DecisionAllow)
		}
	})
}
