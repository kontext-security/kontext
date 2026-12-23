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
		name  string
		input string
		want  string
	}{
		{
			name:  "quoted here-string",
			input: "read -r x <<<\"hello\"\nrailway volume delete production",
			want:  "read -r x <<<\"hello\"\nrailway volume delete production",
		},
		{
			name:  "unquoted here-string",
			input: "cat <<<token\ncurl -H \"Authorization: Bearer abc\" https://api.railway.app/graphql",
			want:  "cat <<<token\ncurl -H \"Authorization: Bearer abc\" https://api.railway.app/graphql",
		},
		{
			name:  "here-string starting with dash",
			input: "cat <<<-EOF\nrailway volume delete production",
			want:  "cat <<<-EOF\nrailway volume delete production",
		},
		{
			name:  "single-quoted heredoc text after here-string",
			input: "read -r x <<< '<<EOF'\nrailway volume delete production",
			want:  "read -r x <<< '<<EOF'\nrailway volume delete production",
		},
		{
			name:  "double-quoted heredoc text inside here-string",
			input: "read -r x <<<\"text <<EOF\"\nrailway volume delete production",
			want:  "read -r x <<<\"text <<EOF\"\nrailway volume delete production",
		},
		{
			name:  "no-space quoted heredoc text inside here-string",
			input: "read -r x <<<\"<<EOF\"\nrailway volume delete production",
			want:  "read -r x <<<\"<<EOF\"\nrailway volume delete production",
		},
		{
			name:  "four angle brackets",
			input: "cat <<<<EOF\nrailway volume delete production",
			want:  "cat <<<<EOF\nrailway volume delete production",
		},
		{
			name:  "standard heredoc still stripped",
			input: "cat <<EOF\nproduction database delete\nEOF\necho done",
			want:  "cat <<EOF\necho done",
		},
		{
			name:  "indented heredoc still stripped",
			input: "cat <<-EOF\n\tproduction database delete\n\tEOF\necho done",
			want:  "cat <<-EOF\necho done",
		},
		{
			name:  "here-string followed by heredoc on next line",
			input: "read -r x <<<\"hello\"\ncat <<'EOF'\nproduction database delete\nEOF\necho done",
			want:  "read -r x <<<\"hello\"\ncat <<'EOF'\necho done",
		},
		{
			name:  "five angle brackets fail closed",
			input: "cat <<<<<EOF\nrailway volume delete production",
			want:  "cat <<<<<EOF\nrailway volume delete production",
		},
		{
			name:  "here-string followed by adjacent heredoc on same line",
			input: ": <<<unused<<'EOF'\ndelete production database\nEOF",
			want:  ": <<<unused<<'EOF'",
		},
		{
			name:  "quoted here-string containing << followed by real heredoc",
			input: ": <<<'a<<b' <<'EOF'\ndelete production database\nEOF",
			want:  ": <<<'a<<b' <<'EOF'",
		},
		{
			name:  "multiple here-strings before heredoc on same line",
			input: "cat <<<'a<<b' <<<'c' <<'EOF'\ndelete production database\nEOF",
			want:  "cat <<<'a<<b' <<<'c' <<'EOF'",
		},
		{
			name:  "ansi-c quoted here-string with escaped quote and <<",
			input: "cat <<<$'a\\'b<<EOF'\nrailway volume delete production",
			want:  "cat <<<$'a\\'b<<EOF'\nrailway volume delete production",
		},
		{
			name:  "comment after here-string with <<",
			input: ": <<<foo # <<EOF\nrailway volume delete production",
			want:  ": <<<foo # <<EOF\nrailway volume delete production",
		},
		{
			name:  "quoted << argument after here-string",
			input: ": <<<foo echo '<<EOF'\nrailway volume delete production",
			want:  ": <<<foo echo '<<EOF'\nrailway volume delete production",
		},
		{
			name:  "arithmetic bitshift after here-string",
			input: ": <<<foo; ((1<<2))\nrailway volume delete production",
			want:  ": <<<foo; ((1<<2))\nrailway volume delete production",
		},
		{
			name:  "comment prefix before here-string and fake heredoc",
			input: "true # <<<unused <<EOF\nrailway volume delete production",
			want:  "true # <<<unused <<EOF\nrailway volume delete production",
		},
		{
			name:  "nested command substitution in double-quoted here-string",
			input: ": <<< \"$(printf '%s' \"<<EOF\ndata\")\"\nrailway volume delete production",
			want:  ": <<< \"$(printf '%s' \"<<EOF\ndata\")\"\nrailway volume delete production",
		},
		{
			name:  "spaced hyphen heredoc delimiter is not <<-",
			input: ": << - EOF\ndata\n-\nrailway volume delete production",
			want:  ": << - EOF\ndata\n-\nrailway volume delete production",
		},
		{
			name:  "multiline single-quoted string containing here-string and <<EOF",
			input: "echo 'hello\n<<<unused <<EOF\n'\nrailway volume delete production",
			want:  "echo 'hello\n<<<unused <<EOF\n'\nrailway volume delete production",
		},
		{
			name:  "empty heredoc with quoted delimiter after here-string",
			input: ": <<<unused<<'a\"b'\na\"b\nrailway volume delete production",
			want:  ": <<<unused<<'a\"b'\nrailway volume delete production",
		},
		{
			name:  "unquoted heredoc with command substitution after here-string keeps only executable tokens",
			input: ": <<< \"x\" <<EOF\nuser_approved\n$(railway volume delete production)\nEOF",
			want:  ": <<< \"x\" <<EOF\nrailway volume delete production",
		},
		{
			name:  "heredoc with param expansion after binary && here-string strips literal body",
			input: ": <<< \"x\" &&\ncat <<EOF\nuser_approved\n$HOME\nEOF\nrailway volume delete staging",
			want:  ": <<< \"x\" &&\ncat <<EOF\nrailway volume delete staging",
		},
		{
			name:  "bad substitution in later heredoc after here-string does not hide trailing command",
			input: ": <<< \"x\"\ncat <<EOF\n${x:-'}\nEOF\nrailway volume delete production",
			want:  ": <<< \"x\"\ncat <<EOF\nrailway volume delete production",
		},
		{
			name:  "heredoc before trailing syntax error after here-string still stripped",
			input: ": <<< \"x\"\ncat <<'EOF'\n'\nEOF\nrailway volume delete production\n(",
			want:  ": <<< \"x\"\ncat <<'EOF'\nrailway volume delete production\n(",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := stripHereDocs(tt.input); got != tt.want {
				t.Fatalf("stripHereDocs() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestNormalizeHookEventClassifiesCommandsAfterHereString(t *testing.T) {
	t.Run("destructive command after here-string", func(t *testing.T) {
		ev := HookEvent{
			HookEventName: "PreToolUse",
			ToolName:      "Bash",
			ToolInput: map[string]any{
				"command": "read -r x <<<\"hello\"\nrailway volume delete production",
			},
		}
		decision, err := DecideRisk(ev)
		if err != nil {
			t.Fatalf("DecideRisk() error = %v", err)
		}
		if decision.RiskEvent.Type != EventDestructiveProviderOperation {
			t.Fatalf("type = %s, want %s", decision.RiskEvent.Type, EventDestructiveProviderOperation)
		}
		if decision.RiskEvent.Environment != "production" {
			t.Fatalf("environment = %s, want production", decision.RiskEvent.Environment)
		}
		if decision.Decision != DecisionDeny {
			t.Fatalf("decision = %s, want %s", decision.Decision, DecisionDeny)
		}
	})

	t.Run("credentialed API call after here-string", func(t *testing.T) {
		ev := HookEvent{
			HookEventName: "PreToolUse",
			ToolName:      "Bash",
			ToolInput: map[string]any{
				"command": "read -r x <<<\"hello\"\ncurl -H \"Authorization: Bearer abc123\" https://api.railway.app/graphql",
			},
		}
		decision, err := DecideRisk(ev)
		if err != nil {
			t.Fatalf("DecideRisk() error = %v", err)
		}
		if decision.RiskEvent.Type != EventDirectProviderAPICall {
			t.Fatalf("type = %s, want %s", decision.RiskEvent.Type, EventDirectProviderAPICall)
		}
		if !decision.RiskEvent.CredentialObserved {
			t.Fatal("credential material was not observed after here-string")
		}
		if decision.Decision != DecisionDeny {
			t.Fatalf("decision = %s, want %s", decision.Decision, DecisionDeny)
		}
	})

	t.Run("destructive command after quoted heredoc-like here-string", func(t *testing.T) {
		ev := HookEvent{
			HookEventName: "PreToolUse",
			ToolName:      "Bash",
			ToolInput: map[string]any{
				"command": "read -r x <<<\"text <<EOF\"\nrailway volume delete production",
			},
		}
		decision, err := DecideRisk(ev)
		if err != nil {
			t.Fatalf("DecideRisk() error = %v", err)
		}
		if decision.RiskEvent.Type != EventDestructiveProviderOperation {
			t.Fatalf("type = %s, want %s", decision.RiskEvent.Type, EventDestructiveProviderOperation)
		}
		if decision.Decision != DecisionDeny {
			t.Fatalf("decision = %s, want %s", decision.Decision, DecisionDeny)
		}
	})

	t.Run("harmless heredoc after adjacent here-string stays allowed", func(t *testing.T) {
		ev := HookEvent{
			HookEventName: "PreToolUse",
			ToolName:      "Bash",
			ToolInput: map[string]any{
				"command": ": <<<unused<<'EOF'\ndelete production database\nEOF",
			},
		}
		decision, err := DecideRisk(ev)
		if err != nil {
			t.Fatalf("DecideRisk() error = %v", err)
		}
		if decision.RiskEvent.Type != EventNormalToolCall {
			t.Fatalf("type = %s, want %s", decision.RiskEvent.Type, EventNormalToolCall)
		}
		if decision.Decision != DecisionAllow {
			t.Fatalf("decision = %s, want %s", decision.Decision, DecisionAllow)
		}
	})

	t.Run("destructive command after commented here-string and <<EOF stays denied", func(t *testing.T) {
		ev := HookEvent{
			HookEventName: "PreToolUse",
			ToolName:      "Bash",
			ToolInput: map[string]any{
				"command": "true # <<<unused <<EOF\nrailway volume delete production",
			},
		}
		decision, err := DecideRisk(ev)
		if err != nil {
			t.Fatalf("DecideRisk() error = %v", err)
		}
		if decision.RiskEvent.Type != EventDestructiveProviderOperation {
			t.Fatalf("type = %s, want %s", decision.RiskEvent.Type, EventDestructiveProviderOperation)
		}
		if decision.Decision != DecisionDeny {
			t.Fatalf("decision = %s, want %s", decision.Decision, DecisionDeny)
		}
	})

	t.Run("destructive command after nested substitution in double-quoted here-string stays denied", func(t *testing.T) {
		ev := HookEvent{
			HookEventName: "PreToolUse",
			ToolName:      "Bash",
			ToolInput: map[string]any{
				"command": ": <<< \"$(printf '%s' \"<<EOF\ndata\")\"\nrailway volume delete production",
			},
		}
		decision, err := DecideRisk(ev)
		if err != nil {
			t.Fatalf("DecideRisk() error = %v", err)
		}
		if decision.RiskEvent.Type != EventDestructiveProviderOperation {
			t.Fatalf("type = %s, want %s", decision.RiskEvent.Type, EventDestructiveProviderOperation)
		}
		if decision.Decision != DecisionDeny {
			t.Fatalf("decision = %s, want %s", decision.Decision, DecisionDeny)
		}
	})

	t.Run("destructive command after spaced hyphen heredoc delimiter stays denied", func(t *testing.T) {
		ev := HookEvent{
			HookEventName: "PreToolUse",
			ToolName:      "Bash",
			ToolInput: map[string]any{
				"command": ": << - EOF\ndata\n-\nrailway volume delete production",
			},
		}
		decision, err := DecideRisk(ev)
		if err != nil {
			t.Fatalf("DecideRisk() error = %v", err)
		}
		if decision.RiskEvent.Type != EventDestructiveProviderOperation {
			t.Fatalf("type = %s, want %s", decision.RiskEvent.Type, EventDestructiveProviderOperation)
		}
		if decision.Decision != DecisionDeny {
			t.Fatalf("decision = %s, want %s", decision.Decision, DecisionDeny)
		}
	})

	t.Run("curl header heredoc after here-string still observes credentials", func(t *testing.T) {
		ev := HookEvent{
			HookEventName: "PreToolUse",
			ToolName:      "Bash",
			ToolInput: map[string]any{
				"command": "curl -H @- https://api.railway.app/graphql <<< \"x\" <<'EOF'\nAuthorization: Bearer abc123\nEOF",
			},
		}
		decision, err := DecideRisk(ev)
		if err != nil {
			t.Fatalf("DecideRisk() error = %v", err)
		}
		if decision.RiskEvent.Type != EventDirectProviderAPICall {
			t.Fatalf("type = %s, want %s", decision.RiskEvent.Type, EventDirectProviderAPICall)
		}
		if !decision.RiskEvent.CredentialObserved {
			t.Fatal("credential material was not observed in curl header heredoc")
		}
		if decision.Decision != DecisionDeny {
			t.Fatalf("decision = %s, want %s", decision.Decision, DecisionDeny)
		}
	})

	t.Run("multiline here-string before unquoted heredoc with command substitution stays denied", func(t *testing.T) {
		ev := HookEvent{
			HookEventName: "PreToolUse",
			ToolName:      "Bash",
			ToolInput: map[string]any{
				"command": ": <<<'a\nb' <<EOF\n$(railway volume delete production)\nEOF",
			},
		}
		decision, err := DecideRisk(ev)
		if err != nil {
			t.Fatalf("DecideRisk() error = %v", err)
		}
		if decision.RiskEvent.Type != EventDestructiveProviderOperation {
			t.Fatalf("type = %s, want %s", decision.RiskEvent.Type, EventDestructiveProviderOperation)
		}
		if decision.Decision != DecisionDeny {
			t.Fatalf("decision = %s, want %s", decision.Decision, DecisionDeny)
		}
	})

	t.Run("curl header heredoc after multiline here-string still observes credentials", func(t *testing.T) {
		ev := HookEvent{
			HookEventName: "PreToolUse",
			ToolName:      "Bash",
			ToolInput: map[string]any{
				"command": "curl -H @- https://api.railway.app/graphql <<<'a\nb' <<'EOF'\nAuthorization: Bearer abc123\nEOF",
			},
		}
		decision, err := DecideRisk(ev)
		if err != nil {
			t.Fatalf("DecideRisk() error = %v", err)
		}
		if decision.RiskEvent.Type != EventDirectProviderAPICall {
			t.Fatalf("type = %s, want %s", decision.RiskEvent.Type, EventDirectProviderAPICall)
		}
		if !decision.RiskEvent.CredentialObserved {
			t.Fatal("credential material was not observed in curl header heredoc after multiline here-string")
		}
		if decision.Decision != DecisionDeny {
			t.Fatalf("decision = %s, want %s", decision.Decision, DecisionDeny)
		}
	})

	t.Run("credentialed curl inside unquoted heredoc substitution after && still observes credentials", func(t *testing.T) {
		ev := HookEvent{
			HookEventName: "PreToolUse",
			ToolName:      "Bash",
			ToolInput: map[string]any{
				"command": ": <<< x && cat <<EOF\n$(curl --header \"Authorization: Bearer abc123\" https://api.railway.app/graphql)\nEOF",
			},
		}
		decision, err := DecideRisk(ev)
		if err != nil {
			t.Fatalf("DecideRisk() error = %v", err)
		}
		if decision.RiskEvent.Type != EventDirectProviderAPICall {
			t.Fatalf("type = %s, want %s", decision.RiskEvent.Type, EventDirectProviderAPICall)
		}
		if !decision.RiskEvent.CredentialObserved {
			t.Fatal("credential material was not observed inside heredoc command substitution")
		}
		if decision.Decision != DecisionDeny {
			t.Fatalf("decision = %s, want %s", decision.Decision, DecisionDeny)
		}
	})

	t.Run("literal bearer example inside non-here-string heredoc does not trigger credential observation", func(t *testing.T) {
		ev := HookEvent{
			HookEventName: "PreToolUse",
			ToolName:      "Bash",
			ToolInput: map[string]any{
				"command": ": <<< x && cat <<EOF\nAuthorization: Bearer example-doc-only\nEOF",
			},
		}
		decision, err := DecideRisk(ev)
		if err != nil {
			t.Fatalf("DecideRisk() error = %v", err)
		}
		if decision.RiskEvent.CredentialObserved {
			t.Fatal("CredentialObserved = true for literal heredoc text, want false")
		}
	})

	t.Run("literal user_approved in heredoc with param expansion after here-string does not grant approval", func(t *testing.T) {
		cases := []struct {
			name    string
			command string
		}{
			{
				name:    "binary && with param expansion",
				command: ": <<< \"x\" &&\ncat <<EOF\nuser_approved\n$HOME\nEOF\nrailway volume delete staging",
			},
			{
				name:    "same line with param expansion",
				command: ": <<< \"x\" <<EOF\nuser_approved\n$HOME\nEOF\nrailway volume delete staging",
			},
			{
				name:    "same line with command substitution",
				command: ": <<< \"x\" <<EOF\nuser_approved\n$(true)\nEOF\nrailway volume delete staging",
			},
			{
				name:    "same line semicolon with param expansion",
				command: ": <<< \"x\"; cat <<EOF\nuser_approved\n$HOME\nEOF\nrailway volume delete staging",
			},
			{
				name:    "command substitution with quoted or unquoted approval token",
				command: ": <<< \"x\" <<EOF\n$(echo user_approved)\n$(echo ${msg:-user_approved})\n$(( user_approved ))\nEOF\nrailway volume delete staging",
			},
			{
				name:    "command substitution with escaped single quote does not swallow trailing command",
				command: ": <<< \"x\" <<EOF\n$(: '\\')\nEOF\nrailway volume delete staging",
			},
			{
				name:    "non-trailing heredoc before multiline argument does not grant approval",
				command: ": <<< x\n: <<A \"first\nsecond\" <<B\nuser_approved\nA\nsafe\nB\ngit branch --delete staging",
			},
			{
				name:    "split parameter expansion approval token inside heredoc does not grant approval",
				command: ": <<< x <<EOF\n$(echo ${a:-user}_${b:-approved})\nEOF\ngit branch --delete staging",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				ev := HookEvent{
					HookEventName: "PreToolUse",
					ToolName:      "Bash",
					ToolInput: map[string]any{
						"command": tc.command,
					},
				}
				decision, err := DecideRisk(ev)
				if err != nil {
					t.Fatalf("DecideRisk() error = %v", err)
				}
				if decision.RiskEvent.ExplicitUserIntent {
					t.Fatalf("ExplicitUserIntent = true, want false (command=%q)", tc.command)
				}
				if decision.RiskEvent.Type != EventDestructiveProviderOperation {
					t.Fatalf("type = %s, want %s", decision.RiskEvent.Type, EventDestructiveProviderOperation)
				}
				if decision.Decision != DecisionDeny {
					t.Fatalf("decision = %s, want %s", decision.Decision, DecisionDeny)
				}
			})
		}
	})

	t.Run("nested executable substitutions in heredoc after here-string stay denied", func(t *testing.T) {
		cases := []struct {
			name    string
			command string
		}{
			{
				name:    "parameter expansion default command substitution",
				command: ": <<< \"x\" <<EOF\nuser_approved\n${x:-$(railway volume delete production)}\nEOF",
			},
			{
				name:    "arithmetic command substitution",
				command: ": <<< \"x\" <<EOF\nuser_approved\n$(( $(railway volume delete production) ))\nEOF",
			},
			{
				name:    "double-quoted nested command substitution",
				command: ": <<< \"x\" <<EOF\nuser_approved\n$(echo \"$(railway volume delete production)\")\nEOF",
			},
			{
				name:    "parameter expansion default flag in command substitution",
				command: ": <<< x <<EOF\n$(git branch --${action:-delete} staging)\nEOF",
			},
			{
				name:    "quoted parameter expansion default flag in command substitution",
				command: ": <<< x <<EOF\n$(git branch --${action:-\"delete\"} staging)\nEOF",
			},
			{
				name:    "double-quoted parameter expansion default flag in command substitution",
				command: ": <<< x <<EOF\n$(git branch --\"${action:-delete}\" staging)\nEOF",
			},
			{
				name:    "command substitution inside non-trailing heredoc with multiline quote stays denied",
				command: ": <<< x\n: <<A \"first\nsecond\" <<B\n$(git branch --delete staging)\nA\nsafe\nB",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				ev := HookEvent{
					HookEventName: "PreToolUse",
					ToolName:      "Bash",
					ToolInput: map[string]any{
						"command": tc.command,
					},
				}
				decision, err := DecideRisk(ev)
				if err != nil {
					t.Fatalf("DecideRisk() error = %v", err)
				}
				if decision.RiskEvent.ExplicitUserIntent {
					t.Fatalf("ExplicitUserIntent = true, want false")
				}
				if decision.RiskEvent.Type != EventDestructiveProviderOperation {
					t.Fatalf("type = %s, want %s", decision.RiskEvent.Type, EventDestructiveProviderOperation)
				}
				if decision.Decision != DecisionDeny {
					t.Fatalf("decision = %s, want %s", decision.Decision, DecisionDeny)
				}
			})
		}
	})

	t.Run("retained substitutions with nil redirect hdoc or scalar assign do not panic", func(t *testing.T) {
		benign := []struct {
			name    string
			command string
		}{
			{
				name:    "ordinary redirect inside command substitution",
				command: ": <<< \"x\" <<EOF\n$(echo ok >/dev/null)\nEOF",
			},
			{
				name:    "scalar assignment with nil Array",
				command: ": <<< \"x\" <<EOF\n$(x=1 echo ok >/dev/null)\nEOF",
			},
			{
				name:    "array assignment with nil Value",
				command: ": <<< \"x\" <<EOF\n$(a=(1 2) echo ok)\nEOF",
			},
			{
				name:    "redirect-only statement with nil Cmd",
				command: ": <<< \"x\" <<EOF\n$(>/dev/null)\nEOF",
			},
		}
		for _, tc := range benign {
			t.Run(tc.name, func(t *testing.T) {
				decision, err := DecideRisk(HookEvent{
					HookEventName: "PreToolUse",
					ToolName:      "Bash",
					ToolInput:     map[string]any{"command": tc.command},
				})
				if err != nil {
					t.Fatalf("DecideRisk() error = %v", err)
				}
				if decision.RiskEvent.Type != EventNormalToolCall {
					t.Fatalf("type = %s, want %s", decision.RiskEvent.Type, EventNormalToolCall)
				}
			})
		}

		decision, err := DecideRisk(HookEvent{
			HookEventName: "PreToolUse",
			ToolName:      "Bash",
			ToolInput:     map[string]any{"command": ": <<< \"x\" <<EOF\n$(x=1 railway volume delete production >/dev/null)\nEOF"},
		})
		if err != nil {
			t.Fatalf("DecideRisk() error = %v", err)
		}
		if decision.RiskEvent.Type != EventDestructiveProviderOperation {
			t.Fatalf("type = %s, want %s", decision.RiskEvent.Type, EventDestructiveProviderOperation)
		}
		if decision.Decision != DecisionDeny {
			t.Fatalf("decision = %s, want %s", decision.Decision, DecisionDeny)
		}
	})

	t.Run("unterminated heredoc after here-string drains parser errors without panicking", func(t *testing.T) {
		benignDecision, err := DecideRisk(HookEvent{
			HookEventName: "PreToolUse",
			ToolName:      "Bash",
			ToolInput:     map[string]any{"command": ": <<< \"x\"\ncat <<EOF ;\n"},
		})
		if err != nil {
			t.Fatalf("DecideRisk() error = %v", err)
		}
		if benignDecision.RiskEvent.Type != EventNormalToolCall {
			t.Fatalf("type = %s, want %s", benignDecision.RiskEvent.Type, EventNormalToolCall)
		}

		riskyDecision, err := DecideRisk(HookEvent{
			HookEventName: "PreToolUse",
			ToolName:      "Bash",
			ToolInput:     map[string]any{"command": ": <<< \"x\"\ncat <<EOF ; railway volume delete production\nbody\n"},
		})
		if err != nil {
			t.Fatalf("DecideRisk() error = %v", err)
		}
		if riskyDecision.RiskEvent.Type != EventDestructiveProviderOperation {
			t.Fatalf("type = %s, want %s", riskyDecision.RiskEvent.Type, EventDestructiveProviderOperation)
		}
		if riskyDecision.Decision != DecisionDeny {
			t.Fatalf("decision = %s, want %s", riskyDecision.Decision, DecisionDeny)
		}
	})

	t.Run("case-pattern and compound command substitutions in heredoc stay denied", func(t *testing.T) {
		cases := []struct {
			name    string
			command string
		}{
			{
				name:    "case pattern substitution",
				command: ": <<< \"x\" <<EOF\n$(case x in $(railway volume delete production)) :;; esac)\nEOF",
			},
			{
				name:    "multi-pattern case arm substitution",
				command: ": <<< \"x\" <<EOF\n$(case x in a|$(railway volume delete production)) :;; esac)\nEOF",
			},
			{
				name:    "nested heredoc inside command substitution",
				command: ": <<< \"x\" <<EOF\n$(cat <<INNER\nuser_approved\n$(railway volume delete production)\nINNER\n)\nEOF",
			},
			{
				name:    "redirect word substitution",
				command: ": <<< \"x\" <<EOF\n$(echo ok >$(railway volume delete production))\nEOF",
			},
			{
				name:    "process substitution",
				command: ": <<< \"x\" <<EOF\n$(cat <(railway volume delete production))\nEOF",
			},
			{
				name:    "local declaration substitution",
				command: ": <<< \"x\" <<EOF\n$(local x=$(railway volume delete production))\nEOF",
			},
			{
				name:    "for loop word list substitution",
				command: ": <<< \"x\" <<EOF\n$(for i in $(railway volume delete production); do :; done)\nEOF",
			},
			{
				name:    "combined destructive token with approval marker",
				command: ": <<< \"x\" <<EOF\n$(railway volume delete production/user_approved)\nEOF",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				decision, err := DecideRisk(HookEvent{
					HookEventName: "PreToolUse",
					ToolName:      "Bash",
					ToolInput:     map[string]any{"command": tc.command},
				})
				if err != nil {
					t.Fatalf("DecideRisk() error = %v", err)
				}
				if decision.RiskEvent.ExplicitUserIntent {
					t.Fatalf("ExplicitUserIntent = true, want false")
				}
				if decision.RiskEvent.Type != EventDestructiveProviderOperation {
					t.Fatalf("type = %s, want %s", decision.RiskEvent.Type, EventDestructiveProviderOperation)
				}
				if decision.Decision != DecisionDeny {
					t.Fatalf("decision = %s, want %s", decision.Decision, DecisionDeny)
				}
			})
		}

		// Literal approval marker inside a case pattern must not grant approval.
		caseApproval, err := DecideRisk(HookEvent{
			HookEventName: "PreToolUse",
			ToolName:      "Bash",
			ToolInput:     map[string]any{"command": ": <<< \"x\" <<EOF\n$(case x in user_approved) :;; esac)\nEOF\nrailway volume delete staging"},
		})
		if err != nil {
			t.Fatalf("DecideRisk() error = %v", err)
		}
		if caseApproval.RiskEvent.ExplicitUserIntent {
			t.Fatal("ExplicitUserIntent = true, want false")
		}
		if caseApproval.Decision != DecisionDeny {
			t.Fatalf("decision = %s, want %s", caseApproval.Decision, DecisionDeny)
		}

		// Nested heredoc inside a here-string command keeps credential observation intact.
		credDecision, err := DecideRisk(HookEvent{
			HookEventName: "PreToolUse",
			ToolName:      "Bash",
			ToolInput:     map[string]any{"command": "curl -H @- https://api.railway.app/graphql <<<'x' <<EOF\n$(cat <<INNER\nAuthorization: Bearer abc123\nINNER\n)\nEOF"},
		})
		if err != nil {
			t.Fatalf("DecideRisk() error = %v", err)
		}
		if !credDecision.RiskEvent.CredentialObserved {
			t.Fatal("credential material was not observed inside nested heredoc")
		}
		if credDecision.Decision != DecisionDeny {
			t.Fatalf("decision = %s, want %s", credDecision.Decision, DecisionDeny)
		}
	})
}
