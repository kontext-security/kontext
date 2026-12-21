package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/kontext-security/kontext/internal/agent"
	"github.com/kontext-security/kontext/internal/agent/claude"
	"github.com/kontext-security/kontext/internal/agent/opencode"
	"github.com/kontext-security/kontext/internal/cedareval"
	"github.com/kontext-security/kontext/internal/cedarpolicy"
	guardhookruntime "github.com/kontext-security/kontext/internal/guard/hookruntime"
	"github.com/kontext-security/kontext/internal/guard/risk"
	"github.com/kontext-security/kontext/internal/shellprojection"
)

type staticCedarSnapshots struct{ snapshot cedarpolicy.Snapshot }

func (s staticCedarSnapshots) Current() cedarpolicy.Snapshot { return s.snapshot }

type staticHookPolicy struct{ decision risk.RiskDecision }

func (p staticHookPolicy) DecideHook(context.Context, risk.HookEvent) (risk.RiskDecision, error) {
	return p.decision, nil
}

type countingHookPolicy struct {
	decision risk.RiskDecision
	calls    int
}

const portableEngineErrorPolicy = `@id("allow")
permit(principal, action == Kontext::Action::"ToolUse", resource);

@id("erroring_forbid")
forbid(principal, action == Kontext::Action::"ToolUse", resource) when { context.shell.program == "git" };`

const cedarTestSchema = `namespace Kontext {
  entity Endpoint;
  entity Agent;
  entity Tool;
  action "ToolUse" appliesTo {
    principal: [Endpoint],
    resource: [Tool],
    context: {}
  };
}`

const cedarTestToolCatalogDigest = "b28108efc334761c791b00953e51e682568faa911be4c5c9c14bab48e987b13d"

func cedarHookEvent(tool string, input map[string]any) risk.HookEvent {
	return risk.HookEvent{SessionID: "session-1", Agent: "claude", HookEventName: "PreToolUse", ToolName: tool, ToolInput: input}
}

func TestCedarCoworkEvaluatesPolicies(t *testing.T) {
	// Cowork shares the Claude Code policy identity, including agent-scoped
	// forbids, while retaining its own agent name in hook and ledger events.
	policy := `@id("allow") permit(principal, action, resource);
@id("claude-write-block") forbid(principal, action, resource == Kontext::Tool::"Write")
when { context.agent == Kontext::Agent::"anthropic-claude-code" };`
	tests := []struct {
		tool  string
		input map[string]any
		want  risk.Decision
	}{
		{"Read", map[string]any{"file_path": "/tmp/example.txt"}, risk.DecisionAllow},
		{"Glob", map[string]any{"pattern": "*.txt"}, risk.DecisionAllow},
		{"mcp__workspace__bash", map[string]any{"command": "echo hello"}, risk.DecisionAllow},
		{"ToolSearch", nil, risk.DecisionAllow},
		{"Write", map[string]any{"file_path": "/tmp/example.txt", "content": "hello"}, risk.DecisionDeny},
	}
	for _, agent := range []string{"cowork", "claude-cowork"} {
		for _, mode := range []cedareval.RolloutMode{cedareval.RolloutModeObserve, cedareval.RolloutModeEnforce} {
			for _, test := range tests {
				t.Run(agent+"/"+string(mode)+"/"+test.tool, func(t *testing.T) {
					deployment := cedarTestDeployment(t, mode, policy)
					current := staticHookPolicy{decision: risk.RiskDecision{Decision: risk.DecisionAllow}}
					provider := newCedarPolicyProvider(current, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{Deployment: &deployment, State: cedarpolicy.StateSuccess}}, CedarEnforcementRemote)
					event := cedarHookEvent(test.tool, test.input)
					event.Agent = agent
					decision, err := provider.DecideHook(context.Background(), event)
					if err != nil {
						t.Fatal(err)
					}
					want := test.want
					if mode == cedareval.RolloutModeObserve {
						want = risk.DecisionAllow
					}
					if decision.Decision != want {
						t.Fatalf("decision = %q, want %q", decision.Decision, want)
					}
					if decision.Cedar == nil || decision.Cedar.Mapping.EvaluationState != cedareval.EvaluationStateEvaluated || decision.Cedar.EngineErrorCount != 0 {
						t.Fatalf("Cedar evidence = %#v, want successful evaluation", decision.Cedar)
					}
					wantAction := cedareval.DerivedCedarActionAllow
					wantRule := "allow"
					if test.want == risk.DecisionDeny {
						wantAction = cedareval.DerivedCedarActionDeny
						wantRule = "claude-write-block"
					}
					if decision.Cedar.Mapping.DerivedCedarAction != wantAction || !containsString(decision.Cedar.Mapping.DeterminingPolicyIDs, wantRule) {
						t.Fatalf("mapping = %#v, want %s by %s", decision.Cedar.Mapping, wantAction, wantRule)
					}
				})
			}
		}
	}
}

func TestCedarCoworkWorkspaceBashEnforcesShellPolicy(t *testing.T) {
	for _, agent := range []string{"cowork", "claude-cowork", "claude"} {
		for _, command := range []string{"echo hello", "git push -f origin main"} {
			t.Run(agent+"/"+command, func(t *testing.T) {
				deployment := cedarTestDeployment(t, cedareval.RolloutModeEnforce, githubForcePushPolicy)
				provider := newCedarPolicyProvider(staticHookPolicy{}, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{Deployment: &deployment, State: cedarpolicy.StateSuccess}}, CedarEnforcementRemote)
				event := cedarHookEvent("mcp__workspace__bash", map[string]any{"command": command})
				event.Agent = agent
				decision, err := provider.DecideHook(context.Background(), event)
				if err != nil {
					t.Fatal(err)
				}
				want := risk.DecisionAllow
				wantTool := event.ToolName
				// This reserved Cowork tool is a shell only in the Cowork adapter.
				if agent != "claude" {
					wantTool = cedareval.ToolShellV2
					if command != "echo hello" {
						want = risk.DecisionDeny
					}
				}
				if decision.Decision != want || decision.Cedar == nil || decision.Cedar.ToolID != wantTool || decision.Cedar.Mapping.EvaluationState != cedareval.EvaluationStateEvaluated {
					t.Fatalf("decision = %#v, want %s with tool %s", decision, want, wantTool)
				}
				if want == risk.DecisionDeny && decision.Reason != "Blocked by rule github-block-force-push" {
					t.Fatalf("reason = %q, want the force-push rule", decision.Reason)
				}
			})
		}
	}
}

func TestCedarPowerShellToolEnforcesShellPolicy(t *testing.T) {
	for _, command := range []string{
		"git status",
		"git push -f origin main",
		`& 'C:\Program Files\Git\cmd\git.exe' push --force origin main`,
		"pwsh -NoProfile -Command 'git push -f origin main'",
		"cmd /c git push -f origin main",
	} {
		t.Run(command, func(t *testing.T) {
			deployment := cedarTestDeployment(t, cedareval.RolloutModeEnforce, githubForcePushPolicy)
			provider := newCedarPolicyProvider(staticHookPolicy{}, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{Deployment: &deployment, State: cedarpolicy.StateSuccess}}, CedarEnforcementRemote)
			// The input Claude Code sends for its PowerShell tool.
			decision, err := provider.DecideHook(context.Background(), cedarHookEvent("PowerShell", map[string]any{"command": command, "description": "Run git"}))
			if err != nil {
				t.Fatal(err)
			}
			want := risk.DecisionAllow
			if command != "git status" {
				want = risk.DecisionDeny
			}
			if decision.Decision != want || decision.Cedar == nil || decision.Cedar.ToolID != cedareval.ToolShellV2 {
				t.Fatalf("decision = %#v, want %s with tool %s", decision, want, cedareval.ToolShellV2)
			}
			if len(decision.Cedar.Shell) != 1 || decision.Cedar.Shell[0].Program != "git" || !containsString(decision.Cedar.Shell[0].Facts, shellprojection.FactDialectPowerShell) {
				t.Fatalf("shell evidence = %#v, want one git projection with the PowerShell dialect", decision.Cedar.Shell)
			}
		})
	}
}

// The web cmdlets reach the same decision as the curl request they send,
// through the PowerShell tool: a write is refused, a read is not.
func TestCedarPowerShellWebCmdletsEnforceGitHubPolicy(t *testing.T) {
	const repo = "https://api.github.com/repos/acme/app"
	for _, test := range []struct {
		command string
		want    risk.Decision
	}{
		{"irm " + repo, risk.DecisionAllow},
		{"irm -Method Delete " + repo, risk.DecisionDeny},
		{"irm -Method 5 " + repo, risk.DecisionDeny},
		{"irm -Method: Delete " + repo, risk.DecisionDeny},
		{"irm \u2013Method Delete " + repo, risk.DecisionDeny},
		{"Invoke-WebRequest -CM DELETE -Uri " + repo, risk.DecisionDeny},
		{"curl -UseB -Meth Delete -- " + repo, risk.DecisionDeny},
		{"curl -d -Method " + repo, risk.DecisionDeny},
		{"irm " + repo + " -UserAgent:'' -Method:Delete", risk.DecisionDeny},
		{"irm " + repo + " -Method Get, Delete", risk.DecisionDeny},
		{"irm -Method 09 " + repo, risk.DecisionDeny},
		{"irm -Method 5l " + repo, risk.DecisionDeny},
		{"irm -M\u00adethod Delete " + repo, risk.DecisionDeny},
		{"curl -UseB -UserAgent: '' -Method:Delete -Uri " + repo, risk.DecisionDeny},
		{"curl -UseB -method:Delete -UserAgent '-s' " + repo, risk.DecisionDeny},
		{"curl -UseB -method:Delete -\u2013 " + repo, risk.DecisionDeny},
		{"curl -s " + repo, risk.DecisionAllow},
	} {
		t.Run(test.command, func(t *testing.T) {
			deployment := cedarTestDeployment(t, cedareval.RolloutModeEnforce, githubWritePolicy)
			provider := newCedarPolicyProvider(staticHookPolicy{}, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{Deployment: &deployment, State: cedarpolicy.StateSuccess}}, CedarEnforcementRemote)
			decision, err := provider.DecideHook(context.Background(), cedarHookEvent("PowerShell", map[string]any{"command": test.command, "description": "Call the GitHub API"}))
			if err != nil {
				t.Fatal(err)
			}
			if decision.Decision != test.want {
				t.Fatalf("decision = %s, want %s; shell evidence %#v", decision.Decision, test.want, decision.Cedar)
			}
		})
	}
}

// A web request whose URL has a computed part keeps the literal host, so a
// policy that refuses unrecognized GitHub requests refuses it, as it does
// through Bash.
func TestCedarPowerShellComputedURLKeepsHost(t *testing.T) {
	const guard = `@id("allow")
permit(principal, action == Kontext::Action::"ToolUse", resource);

@id("github-guard")
forbid(principal, action, resource) when { context has shell && context.shell.facts.contains("github/route=unrecognized") };`
	for _, test := range []struct {
		command string
		want    risk.Decision
	}{
		{`irm "https://api.github.com/repos/$o/$r" -Method Delete`, risk.DecisionDeny},
		{`Invoke-RestMethod -Uri "https://api.github.com/repos/$o/$r" -Method Delete`, risk.DecisionDeny},
		{`iwr -Method Delete -- "https://api.github.com/repos/$o/$r"`, risk.DecisionDeny},
		{`curl -X DELETE "https://api.github.com/repos/$o/$r"`, risk.DecisionDeny},
		{`wget "https://api.github.com/repos/$o/$r"`, risk.DecisionDeny},
		{`wget -O$f https://github.com/acme/app/archive/main.zip`, risk.DecisionDeny},
		{`iwr -OutFile$f https://github.com/acme/app/archive/main.zip`, risk.DecisionDeny},
		{`irm "https://example.com/repos/$o/$r" -Method Delete`, risk.DecisionAllow},
		{`irm "https://$h/repos/acme/app" -Method Delete`, risk.DecisionAllow},
		// A provider host followed by a computed part may still be the
		// target ($suffix may be empty), as for wget and HTTPie.
		{`irm https://api.github.com$suffix/repos/$o -Method Delete`, risk.DecisionDeny},
		{`irm "https://api.github.com$suffix/repos/$o" -Method Delete`, risk.DecisionDeny},
		{`irm https://api.github.com/repos/$o/$r -Method Delete`, risk.DecisionDeny},
		{`irm "https://example.com/hooks" -Method Post -Body "{\"url\":\"https://api.github.com/$x\"}"`, risk.DecisionAllow},
	} {
		t.Run(test.command, func(t *testing.T) {
			deployment := cedarTestDeployment(t, cedareval.RolloutModeEnforce, guard)
			provider := newCedarPolicyProvider(staticHookPolicy{}, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{Deployment: &deployment, State: cedarpolicy.StateSuccess}}, CedarEnforcementRemote)
			decision, err := provider.DecideHook(context.Background(), cedarHookEvent("PowerShell", map[string]any{"command": test.command, "description": "Call the GitHub API"}))
			if err != nil {
				t.Fatal(err)
			}
			if decision.Decision != test.want {
				t.Fatalf("decision = %s, want %s; shell evidence %#v", decision.Decision, test.want, decision.Cedar)
			}
		})
	}
}

func TestCedarCodexShellOnWindowsReadsBothDialects(t *testing.T) {
	// Bash would run a force push in each of the deny rows below: it runs
	// each line it has read before it reaches a syntax error on a later line.
	// The backtick, carriage-return, single-quoted and bash -lc rows read as
	// one harmless command in PowerShell, so they rest on the leading-& rule;
	// in the double-quoted and bash -c rows the PowerShell reading is
	// incomplete too. readings 0 skips the count.
	const backtick = "echo hello `\ngit push --force origin main\n`\n& git status"
	for _, test := range []struct {
		name, agent, hostOS, command string
		want                         risk.Decision
		readings                     int
		argv                         []any
	}{
		{"codex on windows reads PowerShell too", "codex", "windows", "& git push --force origin main", risk.DecisionDeny, 2, nil},
		{"codex on windows keeps the PowerShell reading of a plain command", "codex", "windows", "git push -f origin main", risk.DecisionDeny, 2, nil},
		// The POSIX reading fails and the text starts with &, so bash ran
		// nothing; the PowerShell reading parses completely and judges the
		// call alone.
		{"codex on windows allows a read", "codex", "windows", "& git status", risk.DecisionAllow, 2, nil},
		{"codex on windows denies a push a backtick continuation hides", "codex", "windows", backtick, risk.DecisionDeny, 0, nil},
		// Bash runs a leading carriage return as a command name and goes on.
		{"codex on windows denies a push behind a carriage return", "codex", "windows", "\r& " + backtick, risk.DecisionDeny, 0, nil},
		{"codex on windows denies a push in a double-quoted here-string", "codex", "windows", "echo @\"\n`git push --force origin main`\n\"@\n& git status", risk.DecisionDeny, 0, nil},
		{"codex on windows denies a push a single-quoted here-string hides", "codex", "windows", "echo @'\n'; git push --force origin main; echo '\n'@\n& git status", risk.DecisionDeny, 0, nil},
		{"codex on windows denies a push in a broken bash -c script", "codex", "windows", "\"bash\" -c 'git push --force origin main\n& x'", risk.DecisionDeny, 0, nil},
		{"codex on windows denies a push in a bash -lc argv", "codex", "windows", "", risk.DecisionDeny, 0, []any{"bash", "-lc", backtick}},
		// Neither reading can read a command over the size limit, so the
		// strictest GitHub facts stay.
		{"codex on windows denies an unreadable force push", "codex", "windows", "& git push -f origin main # " + strings.Repeat("x", 70_000), risk.DecisionDeny, 3, nil},
		// Bash takes the quotes out and runs git (measured), so the
		// name still counts.
		{"claude denies an unreadable force push with quotes in its name", "claude", "darwin", `g"it" push --force origin main # ` + strings.Repeat("x", 70_000), risk.DecisionDeny, 1, nil},
		// With one reading only, an unreadable git command keeps the
		// strictest GitHub facts.
		{"codex elsewhere reads POSIX only", "codex", "darwin", "& git push --force origin main", risk.DecisionDeny, 1, nil},
		{"claude bash on windows is Git Bash", "claude", "windows", "& git push --force origin main", risk.DecisionDeny, 1, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			hostOS := shellHostOS
			shellHostOS = test.hostOS
			t.Cleanup(func() { shellHostOS = hostOS })
			deployment := cedarTestDeployment(t, cedareval.RolloutModeEnforce, githubForcePushPolicy)
			provider := newCedarPolicyProvider(staticHookPolicy{}, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{Deployment: &deployment, State: cedarpolicy.StateSuccess}}, CedarEnforcementRemote)
			var command any = test.command
			if test.argv != nil {
				command = test.argv
			}
			event := cedarHookEvent("Bash", map[string]any{"command": command})
			event.Agent = test.agent
			decision, err := provider.DecideHook(context.Background(), event)
			if err != nil {
				t.Fatal(err)
			}
			if decision.Decision != test.want || decision.Cedar == nil || decision.Cedar.ToolID != cedareval.ToolShellV2 {
				t.Fatalf("decision = %#v, want %s with tool %s", decision, test.want, cedareval.ToolShellV2)
			}
			if test.readings != 0 && len(decision.Cedar.Shell) != test.readings {
				t.Fatalf("shell evidence = %#v, want %d readings", decision.Cedar.Shell, test.readings)
			}
		})
	}
}

// TestCedarCodexShellOnWindowsDialectRule pins the known limitation of
// reading Codex commands both ways: a rule on the PowerShell dialect matches
// every Codex command on Windows, since any of them may have run in
// PowerShell, and none elsewhere.
func TestCedarCodexShellOnWindowsDialectRule(t *testing.T) {
	const dialectPolicy = `@id("allow")
permit(principal, action == Kontext::Action::"ToolUse", resource);

@id("no-powershell")
forbid(principal, action == Kontext::Action::"ToolUse", resource == Kontext::Tool::"shell")
when { context.shell.facts.contains("shell/dialect=powershell") };`
	for _, test := range []struct {
		name, hostOS string
		want         risk.Decision
	}{
		{"codex on windows", "windows", risk.DecisionDeny},
		{"codex elsewhere", "darwin", risk.DecisionAllow},
	} {
		t.Run(test.name, func(t *testing.T) {
			hostOS := shellHostOS
			shellHostOS = test.hostOS
			t.Cleanup(func() { shellHostOS = hostOS })
			deployment := cedarTestDeployment(t, cedareval.RolloutModeEnforce, dialectPolicy)
			provider := newCedarPolicyProvider(staticHookPolicy{}, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{Deployment: &deployment, State: cedarpolicy.StateSuccess}}, CedarEnforcementRemote)
			event := cedarHookEvent("Bash", map[string]any{"command": "git status"})
			event.Agent = "codex"
			decision, err := provider.DecideHook(context.Background(), event)
			if err != nil {
				t.Fatal(err)
			}
			if decision.Decision != test.want {
				t.Fatalf("decision = %s, want %s: %#v", decision.Decision, test.want, decision.Cedar)
			}
		})
	}
}

func (p *countingHookPolicy) DecideHook(context.Context, risk.HookEvent) (risk.RiskDecision, error) {
	p.calls++
	return p.decision, nil
}

func TestCedarObservePreservesCurrentAuthorityAndRecordsDecision(t *testing.T) {
	deployment := cedarTestDeployment(t, cedareval.RolloutModeEnforce, `@id("permit-read") permit(principal, action, resource == Kontext::Tool::"Read");`)
	current := staticHookPolicy{decision: risk.RiskDecision{Decision: risk.DecisionDeny, Reason: "current deny", ReasonCode: "current_deny", RiskEvent: risk.RiskEvent{Decision: risk.DecisionDeny}}}
	provider := newCedarPolicyProvider(current, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{Deployment: &deployment, State: cedarpolicy.StateSuccess, Status: cedarpolicy.CacheStatus{FetchedAt: time.Now()}}}, CedarEnforcementOff)

	decision, err := provider.DecideHook(context.Background(), cedarHookEvent("Read", map[string]any{}))
	if err != nil {
		t.Fatal(err)
	}
	if decision.Decision != risk.DecisionDeny || decision.ReasonCode != "current_deny" {
		t.Fatalf("effective decision = %#v, want unchanged current authority", decision)
	}
	if decision.Cedar == nil || decision.Cedar.AppliedRolloutMode != cedareval.RolloutModeObserve {
		t.Fatalf("Cedar evidence = %#v, want observe", decision.Cedar)
	}
	if decision.Cedar.Mapping.DerivedCedarAction != cedareval.DerivedCedarActionAllow {
		t.Fatalf("derived action = %q, want allow", decision.Cedar.Mapping.DerivedCedarAction)
	}
	if decision.Cedar.Mapping.EffectiveExecutionAction != cedareval.EffectiveExecutionActionDeny {
		t.Fatalf("effective Cedar mapping = %q, want current deny", decision.Cedar.Mapping.EffectiveExecutionAction)
	}
}

func TestCedarObserveClassifiesContextConversionFailure(t *testing.T) {
	deployment := cedarTestDeployment(t, cedareval.RolloutModeObserve, `@id("permit") permit(principal, action, resource);`)
	current := staticHookPolicy{decision: risk.RiskDecision{Decision: risk.DecisionAllow, RiskEvent: risk.RiskEvent{Decision: risk.DecisionAllow}}}
	provider := newCedarPolicyProvider(current, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{Deployment: &deployment, State: cedarpolicy.StateSuccess}}, CedarEnforcementOff)

	decision, err := provider.DecideHook(context.Background(), cedarHookEvent("Read", map[string]any{"bad": make(chan struct{})}))
	if err != nil {
		t.Fatal(err)
	}
	if decision.Cedar.Mapping.EvaluationReasonCode != cedareval.ReasonRequestConversionFailed {
		t.Fatalf("evaluation reason = %q, want conversion failure", decision.Cedar.Mapping.EvaluationReasonCode)
	}
	if decision.Decision != risk.DecisionAllow {
		t.Fatal("observe failure changed current authority")
	}
}

func TestCedarObserveClassifiesEngineDiagnosticsAsFailure(t *testing.T) {
	deployment := cedarTestDeployment(t, cedareval.RolloutModeObserve, portableEngineErrorPolicy)
	current := &countingHookPolicy{decision: risk.RiskDecision{Decision: risk.DecisionAllow, ReasonCode: "current_allow", RiskEvent: risk.RiskEvent{Decision: risk.DecisionAllow}}}
	provider := newCedarPolicyProvider(current, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{Deployment: &deployment, State: cedarpolicy.StateSuccess}}, CedarEnforcementOff)

	decision, err := provider.DecideHook(context.Background(), cedarHookEvent("Read", map[string]any{"command": 1}))
	if err != nil {
		t.Fatal(err)
	}
	if current.calls != 1 || decision.Decision != risk.DecisionAllow {
		t.Fatalf("calls = %d decision = %#v, want preserved current authority", current.calls, decision)
	}
	if decision.Cedar == nil || decision.Cedar.EngineErrorCount != 1 {
		t.Fatalf("Cedar evidence = %#v, want one engine error", decision.Cedar)
	}
	if decision.Cedar.Mapping.EvaluationState != cedareval.EvaluationStateFailed || decision.Cedar.Mapping.EvaluationReasonCode != cedareval.ReasonEngineError {
		t.Fatalf("mapping = %#v, want failed/engine_error", decision.Cedar.Mapping)
	}
	if len(decision.Cedar.Mapping.DeterminingPolicyIDs) != 0 {
		t.Fatalf("determining policy ids = %v, want none for failed evaluation", decision.Cedar.Mapping.DeterminingPolicyIDs)
	}
}

func TestCedarObserveRecordsUnresolvedPrincipal(t *testing.T) {
	current := staticHookPolicy{decision: risk.RiskDecision{Decision: risk.DecisionAllow, RiskEvent: risk.RiskEvent{Decision: risk.DecisionAllow}}}
	provider := newCedarPolicyProvider(current, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{State: cedarpolicy.StatePrincipalUnavailable}}, CedarEnforcementOff)
	decision, err := provider.DecideHook(context.Background(), cedarHookEvent("Read", map[string]any{}))
	if err != nil {
		t.Fatal(err)
	}
	if decision.Cedar.Mapping.EvaluationState != cedareval.EvaluationStatePrincipalUnresolved || decision.Cedar.Mapping.EvaluationPrincipal != nil {
		t.Fatalf("mapping = %#v, want unresolved principal without identity", decision.Cedar.Mapping)
	}
}

func TestCedarEnforceIsSingularAuthority(t *testing.T) {
	deployment := cedarTestDeployment(t, cedareval.RolloutModeEnforce, `@id("permit-read") permit(principal, action, resource == Kontext::Tool::"Read");`)
	current := &countingHookPolicy{decision: risk.RiskDecision{Decision: risk.DecisionDeny, ReasonCode: "legacy_deny"}}
	provider := newCedarPolicyProvider(current, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{Deployment: &deployment, LastKnownGood: &deployment, State: cedarpolicy.StateSuccess, Status: cedarpolicy.CacheStatus{FetchedAt: time.Now()}}}, CedarEnforcementStatic)

	decision, err := provider.DecideHook(context.Background(), cedarHookEvent("Read", map[string]any{}))
	if err != nil {
		t.Fatal(err)
	}
	if current.calls != 0 {
		t.Fatalf("previous evaluator calls = %d, want zero after cutover", current.calls)
	}
	if decision.Decision != risk.DecisionAllow || decision.ReasonCode != string(cedareval.ReasonPermit) {
		t.Fatalf("decision = %#v, want Cedar allow", decision)
	}
}

func TestCedarEnforceDeniesAskWithoutApprovalChannel(t *testing.T) {
	deployment := cedarTestDeployment(t, cedareval.RolloutModeEnforce, `@id("ask-write") @ask("prompt") permit(principal, action, resource == Kontext::Tool::"Write");`)
	current := &countingHookPolicy{}
	provider := newCedarPolicyProvider(current, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{Deployment: &deployment, LastKnownGood: &deployment, State: cedarpolicy.StateSuccess}}, CedarEnforcementStatic)
	decision, err := provider.DecideHook(context.Background(), cedarHookEvent("Write", map[string]any{}))
	if err != nil {
		t.Fatal(err)
	}
	if decision.Decision != risk.DecisionDeny || decision.ReasonCode != string(cedareval.ReasonAskUnavailable) {
		t.Fatalf("decision = %#v, want ask fail-closed", decision)
	}
}

func TestCedarEnforceAllowsOnEngineDiagnostics(t *testing.T) {
	deployment := cedarTestDeployment(t, cedareval.RolloutModeEnforce, portableEngineErrorPolicy)
	current := &countingHookPolicy{decision: risk.RiskDecision{Decision: risk.DecisionAllow}}
	provider := newCedarPolicyProvider(current, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{Deployment: &deployment, LastKnownGood: &deployment, State: cedarpolicy.StateSuccess}}, CedarEnforcementStatic)

	decision, err := provider.DecideHook(context.Background(), cedarHookEvent("Read", map[string]any{"command": 1}))
	if err != nil {
		t.Fatal(err)
	}
	if current.calls != 0 {
		t.Fatalf("previous evaluator calls = %d, want zero after cutover", current.calls)
	}
	if decision.Decision != risk.DecisionAllow || decision.ReasonCode != string(cedareval.ReasonEngineError) {
		t.Fatalf("decision = %#v, want allow with engine_error evidence", decision)
	}
	if decision.Cedar == nil || decision.Cedar.EngineErrorCount != 1 || decision.Cedar.Mapping.EvaluationState != cedareval.EvaluationStateFailed {
		t.Fatalf("Cedar evidence = %#v, want failed evaluation with one engine error", decision.Cedar)
	}
	if len(decision.Cedar.Mapping.DeterminingPolicyIDs) != 0 {
		t.Fatalf("determining policy ids = %v, want none for failed evaluation", decision.Cedar.Mapping.DeterminingPolicyIDs)
	}
}

func TestCedarEnforceAllowsEvaluationErrorsAndPreservesDenies(t *testing.T) {
	cases := []struct {
		name, policy string
		input        map[string]any
		want         risk.Decision
		state        cedareval.EvaluationState
		reason       cedareval.ReasonCode
	}{
		{"conversion error", `@id("permit") permit(principal, action, resource);`, map[string]any{"bad": make(chan struct{})}, risk.DecisionAllow, cedareval.EvaluationStateFailed, cedareval.ReasonRequestConversionFailed},
		{"policy parse error", `not a Cedar policy`, nil, risk.DecisionAllow, cedareval.EvaluationStateFailed, cedareval.ReasonInvalidCachedPolicy},
		{"engine error without default permit", `@id("error") forbid(principal, action, resource) when { context.shell.program == "git" };`, nil, risk.DecisionAllow, cedareval.EvaluationStateFailed, cedareval.ReasonEngineError},
		{"forbid despite another policy error", portableEngineErrorPolicy + ` @id("block-read") forbid(principal, action, resource == Kontext::Tool::"Read");`, nil, risk.DecisionDeny, cedareval.EvaluationStateEvaluated, cedareval.ReasonExplicitForbid},
		{"successful default deny", `@id("permit-write") permit(principal, action, resource == Kontext::Tool::"Write");`, nil, risk.DecisionDeny, cedareval.EvaluationStateEvaluated, cedareval.ReasonDefaultDeny},
	}
	for _, source := range []CedarEnforcementSource{CedarEnforcementStatic, CedarEnforcementRemote} {
		for _, tc := range cases {
			t.Run(string(source)+"/"+tc.name, func(t *testing.T) {
				deployment := cedarTestDeployment(t, cedareval.RolloutModeEnforce, tc.policy)
				current := &countingHookPolicy{decision: risk.RiskDecision{Decision: risk.DecisionDeny}}
				provider := newCedarPolicyProvider(current, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{Deployment: &deployment, State: cedarpolicy.StateSuccess}}, source)
				decision, err := provider.DecideHook(context.Background(), cedarHookEvent("Read", tc.input))
				if err != nil {
					t.Fatal(err)
				}
				if current.calls != 0 || decision.Decision != tc.want || decision.ReasonCode != string(tc.reason) {
					t.Fatalf("legacy calls = %d, decision = %#v; want %s/%s", current.calls, decision, tc.want, tc.reason)
				}
				if decision.Cedar == nil || decision.Cedar.AppliedRolloutMode != cedareval.RolloutModeEnforce || decision.Cedar.Mapping.EvaluationState != tc.state {
					t.Fatalf("Cedar evidence = %#v, want enforce/%s", decision.Cedar, tc.state)
				}
				if tc.state == cedareval.EvaluationStateFailed && (decision.Cedar.Mapping.DerivedCedarAction != "" || len(decision.Cedar.Mapping.DeterminingPolicyIDs) != 0) {
					t.Fatalf("failed evaluation fabricated a policy verdict: %#v", decision.Cedar.Mapping)
				}
				if tc.reason == cedareval.ReasonExplicitForbid && (decision.Cedar.EngineErrorCount != 1 || len(decision.Cedar.Mapping.DeterminingPolicyIDs) != 1 || decision.Cedar.Mapping.DeterminingPolicyIDs[0] != "block-read") {
					t.Fatalf("lost decisive forbid or error evidence: %#v", decision.Cedar)
				}
			})
		}
	}
}

// A shell call with a word longer than the evaluator carries used to fail
// evaluation as a whole, which enforce mode allows. It is judged as a call
// Kontext could not read.
func TestCedarEnforceJudgesAShellCallWithAnOversizedWord(t *testing.T) {
	policy := `@id("permit") permit(principal, action, resource);
@id("block-unread") forbid(principal, action, resource) when { context has shell && context.shell.facts.contains("shell/parse-complete=false") };`
	deployment := cedarTestDeployment(t, cedareval.RolloutModeEnforce, policy)
	current := &countingHookPolicy{decision: risk.RiskDecision{Decision: risk.DecisionAllow}}
	provider := newCedarPolicyProvider(current, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{Deployment: &deployment, State: cedarpolicy.StateSuccess}}, CedarEnforcementRemote)
	command := "echo ok; " + strings.Repeat("x", 5000)
	decision, err := provider.DecideHook(context.Background(), cedarHookEvent("Bash", map[string]any{"command": command}))
	if err != nil {
		t.Fatal(err)
	}
	if decision.Decision != risk.DecisionDeny || decision.ReasonCode != string(cedareval.ReasonExplicitForbid) {
		t.Fatalf("decision = %s/%s, want deny/%s", decision.Decision, decision.ReasonCode, cedareval.ReasonExplicitForbid)
	}
	if decision.Cedar == nil || decision.Cedar.Mapping.EvaluationState != cedareval.EvaluationStateEvaluated || decision.Cedar.EngineErrorCount != 0 {
		t.Fatalf("Cedar evidence = %#v, want an evaluated call without engine errors", decision.Cedar)
	}
}

func TestCedarEnforceNotReadyAllowsWithoutFallback(t *testing.T) {
	deployment := cedarTestDeployment(t, cedareval.RolloutModeEnforce, `@id("permit") permit(principal, action, resource);`)
	tests := []struct {
		name     string
		snapshot cedarpolicy.Snapshot
	}{
		{name: "expired cache", snapshot: cedarpolicy.Snapshot{LastKnownGood: &deployment, State: cedarpolicy.StateSuccess, Status: cedarpolicy.CacheStatus{Stale: true, Expired: true}}},
		{name: "invalid cache", snapshot: cedarpolicy.Snapshot{Status: cedarpolicy.CacheStatus{Invalid: true, Stale: true, Expired: true}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			current := &countingHookPolicy{decision: risk.RiskDecision{Decision: risk.DecisionAllow}}
			provider := newCedarPolicyProvider(current, staticCedarSnapshots{snapshot: tt.snapshot}, CedarEnforcementStatic)
			decision, err := provider.DecideHook(context.Background(), cedarHookEvent("Read", map[string]any{}))
			if err != nil {
				t.Fatal(err)
			}
			if current.calls != 0 || decision.Decision != risk.DecisionAllow || decision.ReasonCode != string(cedareval.ReasonEnforcementNotReady) {
				t.Fatalf("calls = %d decision = %#v, want no fallback and a not-ready allow", current.calls, decision)
			}
		})
	}
}

func TestCedarCompoundCommandPreservesCompletedDenies(t *testing.T) {
	const errorPolicy = `@id("error") forbid(principal, action, resource) when { context.shell.program == "bad" && context.missing };`
	const forbidPolicy = `@id("allow") permit(principal, action, resource); @id("block-git") forbid(principal, action, resource) when { context.shell.program == "git" };`
	cases := []struct{ name, policy, command, reason string }{
		{"forbid then error", forbidPolicy + errorPolicy, "git status; bad", "explicit_forbid"},
		{"error then forbid", forbidPolicy + errorPolicy, "bad; git status", "explicit_forbid"},
		{"default deny then error", `@id("echo") permit(principal, action, resource) when { context.shell.program == "echo" };` + errorPolicy, "ls; bad", "default_deny"},
		{"ask then forbid", `@id("ask") @ask("prompt") permit(principal, action, resource) when { context.shell.program == "echo" }; @id("block-git") forbid(principal, action, resource) when { context.shell.program == "git" };`, "echo hello; git status", "explicit_forbid"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			deployment := cedarTestDeployment(t, cedareval.RolloutModeEnforce, tc.policy)
			provider := newCedarPolicyProvider(staticHookPolicy{}, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{Deployment: &deployment, State: cedarpolicy.StateSuccess}}, CedarEnforcementRemote)
			decision, err := provider.DecideHook(context.Background(), cedarHookEvent("Bash", map[string]any{"command": tc.command}))
			if err != nil {
				t.Fatal(err)
			}
			if decision.Decision != risk.DecisionDeny || decision.ReasonCode != tc.reason || decision.Cedar.Mapping.EvaluationState != cedareval.EvaluationStateEvaluated {
				t.Fatalf("lost completed policy deny: %#v", decision)
			}
		})
	}
}

func TestCedarConversionErrorDoesNotDiscardCompletedDeny(t *testing.T) {
	evaluator, err := cedareval.New(`@id("block") forbid(principal, action, resource);`)
	if err != nil {
		t.Fatal(err)
	}
	principal := cedareval.EvaluationPrincipal{EntityType: cedareval.EndpointEntityTypeV2, EntityID: "ins_test"}
	good := cedarInputsV2(principal, cedarHookEvent("Read", nil), "Read", nil, nil)[0]
	bad := good
	bad.AgentID = "unsupported-agent"
	for _, inputs := range [][]cedareval.ToolUseInputV2{{good, bad}, {bad, good}} {
		result, err := evaluateAll(evaluator, inputs)
		if err != nil || !result.hasDecisiveDeny || result.Decision != cedareval.DecisionDeny || len(result.EngineDiagnostics.Errors) != 1 || len(result.DeterminingPolicyIDs) != 1 || result.DeterminingPolicyIDs[0] != "block" {
			t.Fatalf("result = %#v, err = %v; want deny with error evidence", result, err)
		}
	}
}

func TestCedarExplicitDisableReturnsAuthorityToCurrentEvaluator(t *testing.T) {
	current := &countingHookPolicy{decision: risk.RiskDecision{Decision: risk.DecisionAllow, ReasonCode: "current_allow", RiskEvent: risk.RiskEvent{Decision: risk.DecisionAllow}}}
	provider := newCedarPolicyProvider(current, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{State: cedarpolicy.StateDisabled}}, CedarEnforcementStatic)
	decision, err := provider.DecideHook(context.Background(), cedarHookEvent("Read", map[string]any{}))
	if err != nil {
		t.Fatal(err)
	}
	if current.calls != 1 || decision.Decision != risk.DecisionAllow || decision.Cedar.AppliedRolloutMode != cedareval.RolloutModeObserve {
		t.Fatalf("calls = %d decision = %#v, want explicit rollback", current.calls, decision)
	}
}

func TestCedarEnforceDoesNotFallbackOnNonRollbackResponseStates(t *testing.T) {
	deployment := cedarTestDeployment(t, cedareval.RolloutModeEnforce, `@id("permit") permit(principal, action, resource);`)
	states := []cedarpolicy.State{
		cedarpolicy.StatePrincipalUnavailable,
		cedarpolicy.StateUnsupportedVersion,
		cedarpolicy.StateUnauthorized,
	}
	for _, state := range states {
		t.Run(string(state), func(t *testing.T) {
			current := &countingHookPolicy{decision: risk.RiskDecision{Decision: risk.DecisionAllow}}
			provider := newCedarPolicyProvider(current, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{
				LastKnownGood: &deployment,
				State:         state,
			}}, CedarEnforcementStatic)
			decision, err := provider.DecideHook(context.Background(), cedarHookEvent("Read", map[string]any{}))
			if err != nil {
				t.Fatal(err)
			}
			if current.calls != 0 || decision.Decision != risk.DecisionAllow || decision.ReasonCode != string(cedareval.ReasonEnforcementNotReady) {
				t.Fatalf("calls = %d decision = %#v, want retained Cedar authority and a not-ready allow", current.calls, decision)
			}
		})
	}
}

func TestCedarEnforceNotReadyWithoutLastKnownGoodAllows(t *testing.T) {
	states := []cedarpolicy.State{
		"",
		cedarpolicy.StatePrincipalUnavailable,
		cedarpolicy.StateUnsupportedVersion,
		cedarpolicy.StateUnauthorized,
	}
	for _, state := range states {
		name := string(state)
		if name == "" {
			name = "missing"
		}
		t.Run(name, func(t *testing.T) {
			current := &countingHookPolicy{decision: risk.RiskDecision{Decision: risk.DecisionAllow}}
			provider := newCedarPolicyProvider(current, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{State: state}}, CedarEnforcementStatic)
			decision, err := provider.DecideHook(context.Background(), cedarHookEvent("Read", map[string]any{}))
			if err != nil {
				t.Fatal(err)
			}
			if current.calls != 0 || decision.Decision != risk.DecisionAllow || decision.ReasonCode != string(cedareval.ReasonEnforcementNotReady) {
				t.Fatalf("calls = %d decision = %#v, want Cedar authority to allow while not ready", current.calls, decision)
			}
		})
	}
}

func TestCedarConfiguredObserveKeepsCurrentAuthority(t *testing.T) {
	deployment := cedarTestDeployment(t, cedareval.RolloutModeObserve, `@id("forbid-all") forbid(principal, action, resource);`)
	current := &countingHookPolicy{decision: risk.RiskDecision{Decision: risk.DecisionAllow, ReasonCode: "current_allow", RiskEvent: risk.RiskEvent{Decision: risk.DecisionAllow}}}
	provider := newCedarPolicyProvider(current, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{Deployment: &deployment, LastKnownGood: &deployment, State: cedarpolicy.StateSuccess}}, CedarEnforcementStatic)
	decision, err := provider.DecideHook(context.Background(), cedarHookEvent("Read", map[string]any{}))
	if err != nil {
		t.Fatal(err)
	}
	if current.calls != 1 || decision.Decision != risk.DecisionAllow || decision.Cedar.AppliedRolloutMode != cedareval.RolloutModeObserve {
		t.Fatalf("calls = %d decision = %#v, want current observe authority", current.calls, decision)
	}
}

func TestCedarNoActivePolicyIsExplicitRollback(t *testing.T) {
	deployment := cedarTestDeployment(t, cedareval.RolloutModeEnforce, `@id("permit") permit(principal, action, resource);`)
	current := &countingHookPolicy{decision: risk.RiskDecision{Decision: risk.DecisionAllow, RiskEvent: risk.RiskEvent{Decision: risk.DecisionAllow}}}
	provider := newCedarPolicyProvider(current, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{LastKnownGood: &deployment, State: cedarpolicy.StateNoActivePolicy}}, CedarEnforcementStatic)
	decision, err := provider.DecideHook(context.Background(), cedarHookEvent("Read", map[string]any{}))
	if err != nil {
		t.Fatal(err)
	}
	if current.calls != 1 || decision.Decision != risk.DecisionAllow {
		t.Fatalf("calls = %d decision = %#v, want explicit no-policy rollback", current.calls, decision)
	}
}

func TestCedarEnforceUsesAgeValidLastKnownGoodAfterRefreshFailure(t *testing.T) {
	deployment := cedarTestDeployment(t, cedareval.RolloutModeEnforce, `@id("permit") permit(principal, action, resource);`)
	current := &countingHookPolicy{}
	provider := newCedarPolicyProvider(current, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{
		Deployment:    &deployment,
		LastKnownGood: &deployment,
		State:         cedarpolicy.StateSuccess,
		Status:        cedarpolicy.CacheStatus{Stale: true},
	}}, CedarEnforcementStatic)
	decision, err := provider.DecideHook(context.Background(), cedarHookEvent("Read", map[string]any{}))
	if err != nil {
		t.Fatal(err)
	}
	if current.calls != 0 || decision.Decision != risk.DecisionAllow {
		t.Fatalf("calls = %d decision = %#v, want age-valid LKG authority", current.calls, decision)
	}
}

func cedarTestDeployment(t *testing.T, mode cedareval.RolloutMode, policy string) cedarpolicy.Deployment {
	t.Helper()
	principal := cedareval.EvaluationPrincipal{EntityType: cedareval.EndpointEntityTypeV2, EntityID: "ins_12345678901234567890123456789012"}
	policyHash := cedareval.ComputePolicyHash(policy)
	schemaHash := cedareval.ComputeSchemaHash(cedarTestSchema)
	identity, err := cedareval.ComputeDeploymentIdentityV2(cedareval.DeploymentIdentityV2Input{
		ResponseVersion:        cedarpolicy.ResponseVersion,
		RequestContractVersion: cedarpolicy.RequestContractVersion,
		PolicySetSourceHash:    policyHash,
		SchemaHash:             schemaHash,
		ToolCatalogDigest:      cedarTestToolCatalogDigest,
		RolloutMode:            string(mode),
		EvaluationPrincipal:    principal,
	})
	if err != nil {
		t.Fatal(err)
	}
	return cedarpolicy.Deployment{
		ResponseVersion:        cedarpolicy.ResponseVersion,
		RequestContractVersion: cedarpolicy.RequestContractVersion,
		PolicySet:              cedarpolicy.PolicySet{Source: policy, SourceHash: policyHash},
		Schema:                 cedarpolicy.Schema{Source: cedarTestSchema, Hash: schemaHash},
		ToolCatalogDigest:      cedarTestToolCatalogDigest,
		RolloutMode:            mode,
		EvaluationPrincipal:    principal,
		DeploymentIdentity:     identity,
	}
}

func TestCedarRemoteFollowsEnforceRollout(t *testing.T) {
	deployment := cedarTestDeployment(t, cedareval.RolloutModeEnforce, `@id("permit-read") permit(principal, action, resource == Kontext::Tool::"Read");`)
	current := &countingHookPolicy{decision: risk.RiskDecision{Decision: risk.DecisionDeny, ReasonCode: "legacy_deny"}}
	provider := newCedarPolicyProvider(current, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{Deployment: &deployment, LastKnownGood: &deployment, State: cedarpolicy.StateSuccess, Status: cedarpolicy.CacheStatus{FetchedAt: time.Now()}}}, CedarEnforcementRemote)

	decision, err := provider.DecideHook(context.Background(), cedarHookEvent("Read", map[string]any{}))
	if err != nil {
		t.Fatal(err)
	}
	if current.calls != 0 {
		t.Fatalf("previous evaluator calls = %d, want zero under remote enforce rollout", current.calls)
	}
	if decision.Decision != risk.DecisionAllow || decision.ReasonCode != string(cedareval.ReasonPermit) {
		t.Fatalf("decision = %#v, want Cedar allow", decision)
	}
	if decision.Cedar == nil || decision.Cedar.AppliedRolloutMode != cedareval.RolloutModeEnforce {
		t.Fatalf("Cedar evidence = %#v, want applied enforce", decision.Cedar)
	}
}

func TestCedarRemoteAllowsWhenPersistedEnforceCacheIsIncompatible(t *testing.T) {
	current := &countingHookPolicy{decision: risk.RiskDecision{Decision: risk.DecisionAllow}}
	provider := newCedarPolicyProvider(current, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{
		PersistedEnforce: true,
		State:            cedarpolicy.StateSuccess,
		Status:           cedarpolicy.CacheStatus{Invalid: true, Stale: true},
	}}, CedarEnforcementRemote)

	decision, err := provider.DecideHook(context.Background(), cedarHookEvent("Read", map[string]any{}))
	if err != nil {
		t.Fatal(err)
	}
	if current.calls != 0 || decision.Decision != risk.DecisionAllow || decision.ReasonCode != string(cedareval.ReasonEnforcementNotReady) {
		t.Fatalf("calls = %d decision = %#v, want the persisted enforce claim to keep authority and allow", current.calls, decision)
	}
}

func TestCedarStaticEvaluatesVersionOneCacheDuringUpgrade(t *testing.T) {
	policy := `@id("permit") permit(principal, action, resource);`
	principal := cedareval.EvaluationPrincipal{EntityType: cedareval.PrincipalEntityType, EntityID: "ins_12345678901234567890123456789012"}
	policyHash := cedareval.ComputePolicyHash(policy)
	identity, err := cedareval.ComputeDeploymentIdentity(cedareval.DeploymentIdentityInput{
		ResponseVersion: 1, RequestContractVersion: 1, PolicyHash: policyHash,
		RolloutMode: string(cedareval.RolloutModeEnforce), EvaluationPrincipal: principal,
	})
	if err != nil {
		t.Fatal(err)
	}
	legacy := cedarpolicy.LegacyDeployment{
		ResponseVersion: 1, RequestContractVersion: 1, PolicyHash: policyHash,
		RolloutMode: cedareval.RolloutModeEnforce, EvaluationPrincipal: principal,
		PolicyText: policy, DeploymentIdentity: identity,
	}
	current := &countingHookPolicy{decision: risk.RiskDecision{Decision: risk.DecisionDeny}}
	provider := newCedarPolicyProvider(current, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{
		LegacyDeployment: &legacy, LegacyLastKnownGood: &legacy, State: cedarpolicy.StateSuccess,
	}}, CedarEnforcementStatic)

	decision, err := provider.DecideHook(context.Background(), cedarHookEvent("Read", map[string]any{}))
	if err != nil {
		t.Fatal(err)
	}
	if current.calls != 0 || decision.Decision != risk.DecisionAllow {
		t.Fatalf("calls = %d decision = %#v, want cached v1 Cedar permit", current.calls, decision)
	}
}

// A policy set written before tool names passed through targets
// Kontext::Tool::"unknown" as "every other tool". It keeps meaning that after
// the update: the forbid below still stops a built-in, and a policy set that
// never names unknown sees the built-in under its own id.
func TestCedarUnknownToolRuleKeepsItsMeaning(t *testing.T) {
	legacy := cedarTestDeployment(t, cedareval.RolloutModeEnforce, `@id("allow") permit(principal, action, resource);
@id("forbid-others") forbid(principal, action, resource == Kontext::Tool::"unknown");`)
	current := &countingHookPolicy{decision: risk.RiskDecision{Decision: risk.DecisionAllow, ReasonCode: "current_allow", RiskEvent: risk.RiskEvent{Decision: risk.DecisionAllow}}}
	provider := newCedarPolicyProvider(current, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{Deployment: &legacy, LastKnownGood: &legacy, State: cedarpolicy.StateSuccess, Status: cedarpolicy.CacheStatus{FetchedAt: time.Now()}}}, CedarEnforcementStatic)

	decision, err := provider.DecideHook(context.Background(), cedarHookEvent("WebFetch", map[string]any{}))
	if err != nil {
		t.Fatal(err)
	}
	if decision.Decision != risk.DecisionDeny || decision.Cedar == nil || decision.Cedar.ToolID != cedareval.ToolUnknownV2 {
		t.Fatalf("decision = %#v, want the legacy unknown forbid to still deny", decision)
	}

	named := cedarTestDeployment(t, cedareval.RolloutModeEnforce, `@id("allow") permit(principal, action, resource);
@id("forbid-fetch") forbid(principal, action, resource == Kontext::Tool::"WebFetch");`)
	provider = newCedarPolicyProvider(current, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{Deployment: &named, LastKnownGood: &named, State: cedarpolicy.StateSuccess, Status: cedarpolicy.CacheStatus{FetchedAt: time.Now()}}}, CedarEnforcementStatic)
	decision, err = provider.DecideHook(context.Background(), cedarHookEvent("WebFetch", map[string]any{}))
	if err != nil {
		t.Fatal(err)
	}
	if decision.Decision != risk.DecisionDeny || decision.Cedar == nil || decision.Cedar.ToolID != "WebFetch" {
		t.Fatalf("decision = %#v, want the named forbid to deny under the tool's own id", decision)
	}
}

func TestCedarRemoteStaysObserveUnderObserveRollout(t *testing.T) {
	deployment := cedarTestDeployment(t, cedareval.RolloutModeObserve, `@id("forbid-read") forbid(principal, action, resource == Kontext::Tool::"Read");`)
	current := &countingHookPolicy{decision: risk.RiskDecision{Decision: risk.DecisionAllow, ReasonCode: "current_allow", RiskEvent: risk.RiskEvent{Decision: risk.DecisionAllow}}}
	provider := newCedarPolicyProvider(current, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{Deployment: &deployment, LastKnownGood: &deployment, State: cedarpolicy.StateSuccess, Status: cedarpolicy.CacheStatus{FetchedAt: time.Now()}}}, CedarEnforcementRemote)

	decision, err := provider.DecideHook(context.Background(), cedarHookEvent("Read", map[string]any{}))
	if err != nil {
		t.Fatal(err)
	}
	if current.calls != 1 || decision.Decision != risk.DecisionAllow || decision.ReasonCode != "current_allow" {
		t.Fatalf("calls = %d decision = %#v, want preserved current authority under observe rollout", current.calls, decision)
	}
	if decision.Cedar == nil || decision.Cedar.AppliedRolloutMode != cedareval.RolloutModeObserve {
		t.Fatalf("Cedar evidence = %#v, want dry-run observe", decision.Cedar)
	}
}

const githubWritePolicy = `@id("allow")
permit(principal, action == Kontext::Action::"ToolUse", resource);

@id("github-block-writes")
forbid(principal, action == Kontext::Action::"ToolUse", resource == Kontext::Tool::"shell")
when { context.shell.facts.contains("github/write=true") };`

const githubForcePushPolicy = `@id("allow")
permit(principal, action == Kontext::Action::"ToolUse", resource);

@id("github-block-force-push")
forbid(principal, action == Kontext::Action::"ToolUse", resource == Kontext::Tool::"shell")
when { context.shell.facts.contains("github/force-push=true") };`

func TestCedarShellForcePushObserveAndEnforce(t *testing.T) {
	event := cedarHookEvent("Bash", map[string]any{"command": "git status; git push -f origin main"})
	for _, test := range []struct {
		name        string
		enforcement CedarEnforcementSource
		want        risk.Decision
	}{
		{"observe", CedarEnforcementOff, risk.DecisionAllow},
		{"enforce", CedarEnforcementRemote, risk.DecisionDeny},
	} {
		t.Run(test.name, func(t *testing.T) {
			deployment := cedarTestDeployment(t, cedareval.RolloutModeEnforce, githubForcePushPolicy)
			current := &countingHookPolicy{decision: risk.RiskDecision{Decision: risk.DecisionAllow, ReasonCode: "current_allow", RiskEvent: risk.RiskEvent{Decision: risk.DecisionAllow}}}
			provider := newCedarPolicyProvider(current, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{Deployment: &deployment, LastKnownGood: &deployment, State: cedarpolicy.StateSuccess}}, test.enforcement)

			decision, err := provider.DecideHook(context.Background(), event)
			if err != nil {
				t.Fatal(err)
			}
			if decision.Decision != test.want {
				t.Fatalf("decision = %q, want %q", decision.Decision, test.want)
			}
			if decision.Cedar == nil || decision.Cedar.Mapping.DerivedCedarAction != cedareval.DerivedCedarActionDeny {
				t.Fatalf("Cedar evidence = %#v, want force-push deny", decision.Cedar)
			}
		})
	}
}

func TestCedarEnforceDenyReasonNamesRule(t *testing.T) {
	deployment := cedarTestDeployment(t, cedareval.RolloutModeEnforce, githubForcePushPolicy)
	provider := newCedarPolicyProvider(staticHookPolicy{}, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{Deployment: &deployment, LastKnownGood: &deployment, State: cedarpolicy.StateSuccess}}, CedarEnforcementRemote)

	decision, err := provider.DecideHook(context.Background(), cedarHookEvent("Bash", map[string]any{"command": "git status; git push -f origin main"}))
	if err != nil {
		t.Fatal(err)
	}
	if decision.Decision != risk.DecisionDeny || decision.Reason != "Blocked by rule github-block-force-push" {
		t.Fatalf("decision = %#v, want deny naming the forbid rule", decision)
	}
	if ids := decision.Cedar.Mapping.DeterminingPolicyIDs; len(ids) != 1 || ids[0] != "github-block-force-push" {
		t.Fatalf("determining policy ids = %v, want only the forbid that fired", ids)
	}

	allowed, err := provider.DecideHook(context.Background(), cedarHookEvent("Bash", map[string]any{"command": "git status"}))
	if err != nil {
		t.Fatal(err)
	}
	if allowed.Decision != risk.DecisionAllow || allowed.Reason != "local Cedar policy decision" {
		t.Fatalf("decision = %#v, want generic wording on allow", allowed)
	}
}

func TestCedarEnforceNamesNotReadyAllow(t *testing.T) {
	provider := newCedarPolicyProvider(&countingHookPolicy{}, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{State: cedarpolicy.StateUnauthorized}}, CedarEnforcementStatic)
	decision, err := provider.DecideHook(context.Background(), cedarHookEvent("Read", map[string]any{}))
	if err != nil {
		t.Fatal(err)
	}
	if decision.Decision != risk.DecisionAllow || decision.Reason != "Policy not ready; allowing tool call" {
		t.Fatalf("decision = %#v, want the not-ready allow named", decision)
	}
}

func TestCedarEvidenceCarriesToolIDAndShellFacts(t *testing.T) {
	deployment := cedarTestDeployment(t, cedareval.RolloutModeObserve, githubForcePushPolicy)
	current := staticHookPolicy{decision: risk.RiskDecision{Decision: risk.DecisionAllow, RiskEvent: risk.RiskEvent{Decision: risk.DecisionAllow}}}
	provider := newCedarPolicyProvider(current, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{Deployment: &deployment, LastKnownGood: &deployment, State: cedarpolicy.StateSuccess}}, CedarEnforcementOff)

	shell, err := provider.DecideHook(context.Background(), cedarHookEvent("Bash", map[string]any{"command": "git push -fu origin main"}))
	if err != nil {
		t.Fatal(err)
	}
	if shell.Decision != risk.DecisionAllow || shell.Cedar.AppliedRolloutMode != cedareval.RolloutModeObserve {
		t.Fatalf("decision = %#v, want observe to keep current authority", shell)
	}
	if shell.Cedar.ToolID != cedareval.ToolShellV2 || len(shell.Cedar.Shell) != 1 || shell.Cedar.Shell[0].Program != "git" {
		t.Fatalf("Cedar evidence = %#v, want shell tool id and one git projection", shell.Cedar)
	}
	if facts := shell.Cedar.Shell[0].Facts; !containsString(facts, "github/force-push=true") {
		t.Fatalf("shell facts = %v, want force-push fact in observe evidence", facts)
	}
	if shell.Cedar.Mapping.DerivedCedarAction != cedareval.DerivedCedarActionDeny {
		t.Fatalf("mapping = %#v, want observed deny", shell.Cedar.Mapping)
	}

	mcp, err := provider.DecideHook(context.Background(), cedarHookEvent("mcp__gh__get_me", map[string]any{}))
	if err != nil {
		t.Fatal(err)
	}
	if mcp.Cedar.ToolID != "github-mcp/get_me" || mcp.Cedar.Shell != nil {
		t.Fatalf("Cedar evidence = %#v, want resolved GitHub tool id without shell", mcp.Cedar)
	}
	if mcp.Cedar.Tool == nil || mcp.Cedar.Tool.Provider != "github" || mcp.Cedar.Tool.Access != "read" {
		t.Fatalf("Cedar evidence tool = %#v, want the GitHub read tier", mcp.Cedar.Tool)
	}
	if shell.Cedar.Tool != nil {
		t.Fatalf("shell evidence tool = %#v, want none", shell.Cedar.Tool)
	}

	// An unnamed GitHub tool reports as unrecognized but keeps its tier on
	// record, so replay can judge it the way the daemon did.
	unnamed, err := provider.DecideHook(context.Background(), cedarHookEvent("mcp__gh__delete_repository", map[string]any{"owner": "o", "repo": "r"}))
	if err != nil {
		t.Fatal(err)
	}
	if unnamed.Cedar.ToolID != "github-mcp/unrecognized" || unnamed.Cedar.Tool == nil || unnamed.Cedar.Tool.Access != "admin" {
		t.Fatalf("Cedar evidence = %#v, want unrecognized id with the admin tier", unnamed.Cedar)
	}

	other, err := provider.DecideHook(context.Background(), cedarHookEvent("Read", map[string]any{}))
	if err != nil {
		t.Fatal(err)
	}
	if other.Cedar.ToolID != "Read" {
		t.Fatalf("Cedar evidence = %#v, want the reported tool name as id", other.Cedar)
	}
}

func TestCedarEvidenceResolvesToolWithoutDeployment(t *testing.T) {
	current := staticHookPolicy{decision: risk.RiskDecision{Decision: risk.DecisionAllow, RiskEvent: risk.RiskEvent{Decision: risk.DecisionAllow}}}
	provider := newCedarPolicyProvider(current, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{State: cedarpolicy.StateUnavailable}}, CedarEnforcementRemote)
	decision, err := provider.DecideHook(context.Background(), cedarHookEvent("Bash", map[string]any{"command": "git push -f origin main"}))
	if err != nil {
		t.Fatal(err)
	}
	if decision.Cedar.ToolID != cedareval.ToolShellV2 || len(decision.Cedar.Shell) != 1 {
		t.Fatalf("Cedar evidence = %#v, want tool id and projections even before the first deployment", decision.Cedar)
	}
}

// TestCedarEnforceKeepsRunningOnCatalogSkew is the daemon-restart-after-
// upgrade case: the cached deployment carries another catalog digest, and the
// preset must still deny what it was written to deny.
func TestCedarEnforceKeepsRunningOnCatalogSkew(t *testing.T) {
	deployment := cedarTestDeployment(t, cedareval.RolloutModeEnforce, githubForcePushPolicy)
	deployment.ToolCatalogDigest = "0000000000000000000000000000000000000000000000000000000000000000"
	if deployment.MatchesToolCatalog() {
		t.Fatal("test deployment must carry a skewed catalog digest")
	}
	snapshot := cedarpolicy.Snapshot{Deployment: &deployment, LastKnownGood: &deployment, State: cedarpolicy.StateSuccess, Status: cedarpolicy.CacheStatus{Stale: true, CatalogMismatch: true}}
	provider := newCedarPolicyProvider(&countingHookPolicy{}, staticCedarSnapshots{snapshot: snapshot}, CedarEnforcementRemote)

	denied, err := provider.DecideHook(context.Background(), cedarHookEvent("Bash", map[string]any{"command": "git push -f origin main"}))
	if err != nil {
		t.Fatal(err)
	}
	if denied.Decision != risk.DecisionDeny || denied.Reason != "Blocked by rule github-block-force-push" {
		t.Fatalf("decision = %#v, want enforced deny on skewed catalog", denied)
	}
	allowed, err := provider.DecideHook(context.Background(), cedarHookEvent("Bash", map[string]any{"command": "git status"}))
	if err != nil {
		t.Fatal(err)
	}
	if allowed.Decision != risk.DecisionAllow {
		t.Fatalf("decision = %#v, want enforced allow on skewed catalog", allowed)
	}
}

// TestCedarForcePushProbeCorpus runs the probe commands from the live hook
// session through the force-push preset shape. Every bypass must now deny.
func TestCedarForcePushProbeCorpus(t *testing.T) {
	deployment := cedarTestDeployment(t, cedareval.RolloutModeEnforce, githubForcePushPolicy)
	provider := newCedarPolicyProvider(staticHookPolicy{}, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{Deployment: &deployment, LastKnownGood: &deployment, State: cedarpolicy.StateSuccess}}, CedarEnforcementRemote)

	denied := []string{
		"git push -f origin main",
		"git push -fu origin main",
		"git push -uf origin main",
		"git push origin +main",
		"git push origin +HEAD:main",
		`\git push -f origin main`,
		"exec git push -f origin main",
		"timeout 30 git push -f origin main",
		"bash -c 'git push -f origin main'",
		`sh -c "git push --force origin main"`,
		`eval "git push -f origin main"`,
		"nohup git push -f origin main",
		"nice -n 5 git push -f origin main",
		"time git push -f origin main",
		"echo main | xargs git push -f origin",
		"git -c alias.x=y push -f origin main",
		"git --no-optional-locks push -f origin main",
		"git -p push -f origin main",
		"git push -f $REMOTE main",
		"git status; git push -f origin main",
	}
	for _, command := range denied {
		decision, err := provider.DecideHook(context.Background(), cedarHookEvent("Bash", map[string]any{"command": command}))
		if err != nil {
			t.Fatal(err)
		}
		if decision.Decision != risk.DecisionDeny {
			t.Errorf("%q: decision = %#v, want deny", command, decision)
		}
	}

	allowed := []string{
		"git status",
		"git push origin main",
		"git push --force-with-lease origin main",
		"git push --dry-run -f origin main",
		"git push -fn origin main",
		"bash -c 'git status'",
		"command -v git",
		"gh pr view 42",
	}
	for _, command := range allowed {
		decision, err := provider.DecideHook(context.Background(), cedarHookEvent("Bash", map[string]any{"command": command}))
		if err != nil {
			t.Fatal(err)
		}
		if decision.Decision != risk.DecisionAllow {
			t.Errorf("%q: decision = %#v, want allow", command, decision)
		}
	}
}

// TestCedarParseFailureIsPolicyDecided keeps unparseable commands out of the
// engine-error path: the projection reports the failure as a fact and the
// force-push preset alone does not deny them.
func TestCedarParseFailureIsPolicyDecided(t *testing.T) {
	deployment := cedarTestDeployment(t, cedareval.RolloutModeEnforce, githubForcePushPolicy)
	provider := newCedarPolicyProvider(staticHookPolicy{}, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{Deployment: &deployment, LastKnownGood: &deployment, State: cedarpolicy.StateSuccess}}, CedarEnforcementRemote)
	decision, err := provider.DecideHook(context.Background(), cedarHookEvent("Bash", map[string]any{"command": "git push -f origin main; ("}))
	if err != nil {
		t.Fatal(err)
	}
	// The command cannot be read and names git, so it carries the strictest
	// GitHub facts and the force-push rule decides it.
	if decision.Decision != risk.DecisionDeny || decision.Reason != "Blocked by rule github-block-force-push" || decision.Cedar.EngineErrorCount != 0 {
		t.Fatalf("decision = %#v, want policy-decided deny without engine error", decision)
	}
	if len(decision.Cedar.Shell) != 1 || !containsString(decision.Cedar.Shell[0].Features, "shell/parse-error") {
		t.Fatalf("shell evidence = %#v, want parse-error feature", decision.Cedar.Shell)
	}

	strict := cedarTestDeployment(t, cedareval.RolloutModeEnforce, githubForcePushPolicy+`
@id("github-block-unparseable")
forbid(principal, action == Kontext::Action::"ToolUse", resource == Kontext::Tool::"shell")
when { context.shell.features.contains("shell/parse-error") };`)
	strictProvider := newCedarPolicyProvider(staticHookPolicy{}, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{Deployment: &strict, LastKnownGood: &strict, State: cedarpolicy.StateSuccess}}, CedarEnforcementRemote)
	decision, err = strictProvider.DecideHook(context.Background(), cedarHookEvent("Bash", map[string]any{"command": "git push -f origin main; ("}))
	if err != nil {
		t.Fatal(err)
	}
	if decision.Decision != risk.DecisionDeny || decision.Reason != "Blocked by rule github-block-force-push, github-block-unparseable" {
		t.Fatalf("decision = %#v, want strict policy to deny unparseable commands", decision)
	}
}

// githubPresetsPolicy mirrors the three cloud GitHub presets: force pushes,
// writes, and unrecognized GitHub operations. A typo in an unrelated command
// or a dynamic program must not trip any of them.
const githubPresetsPolicy = `@id("allow")
permit(principal, action == Kontext::Action::"ToolUse", resource);

@id("block-github-force-push")
forbid(principal, action == Kontext::Action::"ToolUse", resource == Kontext::Tool::"shell")
when { context.shell.facts.contains("github/force-push=true") };

@id("block-github-writes")
forbid(principal, action == Kontext::Action::"ToolUse", resource == Kontext::Tool::"shell")
when { context.shell.facts.contains("github/write=true") };

@id("block-unrecognized-github-operations")
forbid(principal, action == Kontext::Action::"ToolUse", resource == Kontext::Tool::"shell")
when { context.shell.facts.contains("github/route=unrecognized") };`

func TestCedarGitHubPresetsIgnoreUnrelatedFailures(t *testing.T) {
	deployment := cedarTestDeployment(t, cedareval.RolloutModeEnforce, githubPresetsPolicy)
	provider := newCedarPolicyProvider(staticHookPolicy{}, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{Deployment: &deployment, LastKnownGood: &deployment, State: cedarpolicy.StateSuccess}}, CedarEnforcementRemote)

	allowed := []string{
		`echo "unterminated`,
		"ls -la $DIR",
		`"$HOME/bin/x" --flag`,
		"$GIT status",
		`bash -c "$CMD"`,
		"python -c 'print(1)'",
		"git status",
		"gh pr view 42",
	}
	for _, command := range allowed {
		decision, err := provider.DecideHook(context.Background(), cedarHookEvent("Bash", map[string]any{"command": command}))
		if err != nil {
			t.Fatal(err)
		}
		if decision.Decision != risk.DecisionAllow {
			t.Errorf("%q: decision = %#v, want allow", command, decision)
		}
	}

	denied := map[string]string{
		"git --future-global push -f origin main": "block-unrecognized-github-operations",
		"git -c alias.p='push -f' p":              "block-unrecognized-github-operations",
		"git push $OPTS origin main":              "block-github-writes, block-unrecognized-github-operations",
		"gh weird-command":                        "block-unrecognized-github-operations",
		"git push origin main":                    "block-github-writes",
		"git push -f origin main":                 "block-github-force-push, block-github-writes",
	}
	for command, rules := range denied {
		decision, err := provider.DecideHook(context.Background(), cedarHookEvent("Bash", map[string]any{"command": command}))
		if err != nil {
			t.Fatal(err)
		}
		if decision.Decision != risk.DecisionDeny || decision.Reason != "Blocked by rule "+rules {
			t.Errorf("%q: decision = %#v, want deny by %s", command, decision, rules)
		}
	}
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func TestCedarForceWithLeaseIsNotForcePush(t *testing.T) {
	deployment := cedarTestDeployment(t, cedareval.RolloutModeEnforce, githubForcePushPolicy)
	provider := newCedarPolicyProvider(staticHookPolicy{}, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{Deployment: &deployment, LastKnownGood: &deployment, State: cedarpolicy.StateSuccess}}, CedarEnforcementRemote)

	decision, err := provider.DecideHook(context.Background(), cedarHookEvent("Bash", map[string]any{"command": "git push --force-with-lease origin main"}))
	if err != nil {
		t.Fatal(err)
	}
	if decision.Decision != risk.DecisionAllow {
		t.Fatalf("decision = %#v, want allow", decision)
	}
}

func TestCedarGitHubMCPUsesPinnedToolIDs(t *testing.T) {
	policy := `@id("allow") permit(principal, action == Kontext::Action::"ToolUse", resource);
@id("github-read-only") forbid(principal, action == Kontext::Action::"ToolUse", resource == Kontext::Tool::"github-mcp/create_issue");
@id("github-block-unrecognized") forbid(principal, action == Kontext::Action::"ToolUse", resource == Kontext::Tool::"github-mcp/unrecognized");`
	deployment := cedarTestDeployment(t, cedareval.RolloutModeEnforce, policy)
	provider := newCedarPolicyProvider(staticHookPolicy{}, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{Deployment: &deployment, LastKnownGood: &deployment, State: cedarpolicy.StateSuccess}}, CedarEnforcementRemote)

	tests := []struct {
		name  string
		tool  string
		input map[string]any
		want  risk.Decision
	}{
		{"known read", "mcp__github__get_me", map[string]any{}, risk.DecisionAllow},
		{"known write", "mcp__github__create_issue", map[string]any{"owner": "acme", "repo": "api", "title": "bug"}, risk.DecisionDeny},
		{"broken known schema", "mcp__github__create_issue", map[string]any{"owner": "acme"}, risk.DecisionDeny},
		{"new GitHub tool", "mcp__github__future_tool", map[string]any{}, risk.DecisionDeny},
		{"custom MCP", "mcp__custom__future_tool", map[string]any{}, risk.DecisionAllow},
		{"renamed server known write", "mcp__gh-enterprise__create_issue", map[string]any{"owner": "acme", "repo": "api", "title": "bug"}, risk.DecisionDeny},
		{"renamed server known read", "mcp__gh-enterprise__get_me", map[string]any{}, risk.DecisionAllow},
		{"renamed server schema drift", "mcp__gh-enterprise__push_files", map[string]any{"owner": "o", "repo": "r", "branch": "main", "files": []any{}}, risk.DecisionDeny},
		{"default server schema drift", "mcp__github__push_files", map[string]any{"owner": "o", "repo": "r", "branch": "main", "files": []any{}}, risk.DecisionDeny},
		{"unrelated server same-named tool", "mcp__linear__create_issue", map[string]any{"teamId": "T1", "title": "bug"}, risk.DecisionAllow},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			decision, err := provider.DecideHook(context.Background(), cedarHookEvent(test.tool, test.input))
			if err != nil {
				t.Fatal(err)
			}
			if decision.Decision != test.want {
				t.Fatalf("decision = %#v, want %q", decision, test.want)
			}
		})
	}
}

func TestCedarProviderPresetsCoverMCPAndShell(t *testing.T) {
	policy := `@id("allow") permit(principal, action == Kontext::Action::"ToolUse", resource);
@id("jira-read-only") forbid(principal, action == Kontext::Action::"ToolUse", resource)
when {
  (resource == Kontext::Tool::"shell" && (!(context has shell) || (context has shell && (!(context.shell has facts) || (context.shell has facts && context.shell.facts.contains("jira/write=true")))))) ||
  (context has tool && context.tool.provider == "atlassian" && ["jira", "jsm"].contains(context.tool.product) && ["write", "delete", "admin"].contains(context.tool.access))
};
@id("block-unrecognized-hubspot-operations") forbid(principal, action == Kontext::Action::"ToolUse", resource == Kontext::Tool::"hubspot-mcp/unrecognized");
@id("protect-releases-and-workflows") forbid(principal, action == Kontext::Action::"ToolUse", resource)
when { context has tool && context.tool.provider == "github" && ["actions", "releases"].contains(context.tool.product) && ["write", "delete", "admin"].contains(context.tool.access) };`
	deployment := cedarTestDeployment(t, cedareval.RolloutModeEnforce, policy)
	provider := newCedarPolicyProvider(staticHookPolicy{}, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{Deployment: &deployment, LastKnownGood: &deployment, State: cedarpolicy.StateSuccess}}, CedarEnforcementRemote)

	tests := []struct {
		name  string
		tool  string
		input map[string]any
		want  risk.Decision
	}{
		{"connector write", "mcp__claude_ai_Atlassian__createJiraIssue", map[string]any{"cloudId": "c"}, risk.DecisionDeny},
		{"connector read", "mcp__claude_ai_Atlassian__getJiraIssue", map[string]any{"cloudId": "c"}, risk.DecisionAllow},
		{"delete through execute", "mcp__atlassian__executeDestructive", map[string]any{"name": "deleteJiraIssue", "inputs": map[string]any{}}, risk.DecisionDeny},
		{"read through execute", "mcp__atlassian__executeRead", map[string]any{"name": "listJiraProjects"}, risk.DecisionAllow},
		{"admin by tier", "mcp__atlassian__createJiraProject", map[string]any{}, risk.DecisionDeny},
		{"other product write", "mcp__atlassian__createConfluencePage", map[string]any{}, risk.DecisionAllow},
		{"shell write", "Bash", map[string]any{"command": "acli jira workitem create --summary hi"}, risk.DecisionDeny},
		{"shell read", "Bash", map[string]any{"command": "curl https://acme.atlassian.net/rest/api/3/issue/ENG-1"}, risk.DecisionAllow},
		{"new hubspot tool", "mcp__hubspot__delete_everything", map[string]any{}, risk.DecisionDeny},
		{"catalogued hubspot tool", "mcp__hubspot__search_crm_objects", map[string]any{}, risk.DecisionAllow},
		{"github workflow trigger by tier", "mcp__github__actions_run_trigger", map[string]any{"method": "run_workflow", "owner": "o", "repo": "r"}, risk.DecisionDeny},
		{"github workflow trigger with drifted input keeps its tier", "mcp__github__actions_run_trigger", map[string]any{"method": "run_workflow", "owner": "o", "repo": "r", "note": "x"}, risk.DecisionDeny},
		{"github workflow read", "mcp__github__actions_list", map[string]any{"method": "list_workflows", "owner": "o", "repo": "r"}, risk.DecisionAllow},
		{"github issue write is another product", "mcp__github__update_issue_state", map[string]any{"owner": "o", "repo": "r", "issue_number": 1, "state": "closed"}, risk.DecisionAllow},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			decision, err := provider.DecideHook(context.Background(), cedarHookEvent(test.tool, test.input))
			if err != nil {
				t.Fatal(err)
			}
			if decision.Decision != test.want {
				t.Fatalf("decision = %#v, want %q", decision, test.want)
			}
		})
	}
}

func TestCedarRemoteWithoutDeploymentStaysObserve(t *testing.T) {
	current := &countingHookPolicy{decision: risk.RiskDecision{Decision: risk.DecisionAllow, RiskEvent: risk.RiskEvent{Decision: risk.DecisionAllow}}}
	provider := newCedarPolicyProvider(current, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{State: cedarpolicy.StateUnavailable}}, CedarEnforcementRemote)

	decision, err := provider.DecideHook(context.Background(), cedarHookEvent("Read", map[string]any{}))
	if err != nil {
		t.Fatal(err)
	}
	if current.calls != 1 || decision.Decision != risk.DecisionAllow {
		t.Fatalf("calls = %d decision = %#v, want fail-open observe before first deployment", current.calls, decision)
	}
}

func TestCedarRemoteHoldsLastKnownGoodEnforce(t *testing.T) {
	deployment := cedarTestDeployment(t, cedareval.RolloutModeEnforce, `@id("permit-read") permit(principal, action, resource == Kontext::Tool::"Read");`)
	current := &countingHookPolicy{decision: risk.RiskDecision{Decision: risk.DecisionAllow}}
	provider := newCedarPolicyProvider(current, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{
		LastKnownGood: &deployment,
		State:         cedarpolicy.StateUnavailable,
	}}, CedarEnforcementRemote)

	decision, err := provider.DecideHook(context.Background(), cedarHookEvent("Read", map[string]any{}))
	if err != nil {
		t.Fatal(err)
	}
	if current.calls != 0 || decision.Decision != risk.DecisionAllow || decision.ReasonCode != string(cedareval.ReasonEnforcementNotReady) {
		t.Fatalf("calls = %d decision = %#v, want enforcement held but allowing while only LKG enforce is cached", current.calls, decision)
	}
}

func TestCedarRemoteDisabledStateRelinquishesAuthority(t *testing.T) {
	deployment := cedarTestDeployment(t, cedareval.RolloutModeEnforce, `@id("permit-read") permit(principal, action, resource == Kontext::Tool::"Read");`)
	current := &countingHookPolicy{decision: risk.RiskDecision{Decision: risk.DecisionAllow, RiskEvent: risk.RiskEvent{Decision: risk.DecisionAllow}}}
	provider := newCedarPolicyProvider(current, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{
		LastKnownGood: &deployment,
		State:         cedarpolicy.StateDisabled,
	}}, CedarEnforcementRemote)

	decision, err := provider.DecideHook(context.Background(), cedarHookEvent("Read", map[string]any{}))
	if err != nil {
		t.Fatal(err)
	}
	if current.calls != 1 || decision.Decision != risk.DecisionAllow {
		t.Fatalf("calls = %d decision = %#v, want current authority after explicit disable", current.calls, decision)
	}
}

func codexHookEvent(tool string, input map[string]any) risk.HookEvent {
	return risk.HookEvent{SessionID: "codex-session-1", Agent: "codex", HookEventName: "PreToolUse", ToolName: tool, ToolInput: input}
}

// TestCedarForcePushProbeCorpusCodex runs the probe corpus the way Codex
// delivers it: argv arrays under its shell tool names, usually wrapped in
// bash -lc and sometimes as plain argv. Every bypass must deny exactly as it
// does for Claude Code.
func TestCedarForcePushProbeCorpusCodex(t *testing.T) {
	deployment := cedarTestDeployment(t, cedareval.RolloutModeEnforce, githubForcePushPolicy)
	provider := newCedarPolicyProvider(staticHookPolicy{}, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{Deployment: &deployment, LastKnownGood: &deployment, State: cedarpolicy.StateSuccess}}, CedarEnforcementRemote)
	shellTools := []string{"shell", "unified_exec", "exec_command", "local_shell"}

	denied := []map[string]any{
		{"command": []any{"bash", "-lc", "git push --force origin main"}, "workdir": "/tmp/repo"},
		{"command": []any{"bash", "-lc", "git push -f origin main"}},
		{"command": []any{"/bin/zsh", "-lc", "git status; git push -f origin main"}},
		{"command": []any{"sh", "-c", "exec git push -f origin main"}},
		{"command": []any{"bash", "-lc", "bash -c 'git push -f origin main'"}},
		{"command": []any{"bash", "-lc", "git push origin +HEAD:main"}},
		{"command": []any{"git", "push", "--force", "origin", "main"}},
		{"command": []any{"git", "push", "-fu", "origin", "main"}},
		{"command": []any{"git", "push", "origin", "+main"}},
		{"command": []any{"timeout", "30", "git", "push", "-f", "origin", "main"}},
		{"command": []any{"git", "-c", "alias.x=y", "push", "-f", "origin", "main"}},
		{"command": "git push -f origin main"},
	}
	for _, tool := range shellTools {
		for _, input := range denied {
			decision, err := provider.DecideHook(context.Background(), codexHookEvent(tool, input))
			if err != nil {
				t.Fatal(err)
			}
			if decision.Decision != risk.DecisionDeny || decision.Reason != "Blocked by rule github-block-force-push" {
				t.Errorf("%s %v: decision = %#v, want deny by the force-push rule", tool, input["command"], decision)
			}
			if decision.Cedar.ToolID != cedareval.ToolShellV2 {
				t.Errorf("%s %v: tool id = %q, want shell", tool, input["command"], decision.Cedar.ToolID)
			}
		}
	}

	allowed := []map[string]any{
		{"command": []any{"bash", "-lc", "git status"}},
		{"command": []any{"bash", "-lc", "git push --force-with-lease origin main"}},
		{"command": []any{"git", "push", "origin", "main"}},
		{"command": []any{"git", "push", "--force-with-lease", "origin", "main"}},
		{"command": []any{"git", "commit", "-m", "force push origin main later"}},
		{"command": []any{"gh", "pr", "view", "42"}},
		{"command": []any{"bash", "-lc", "command -v git"}},
	}
	for _, tool := range shellTools {
		for _, input := range allowed {
			decision, err := provider.DecideHook(context.Background(), codexHookEvent(tool, input))
			if err != nil {
				t.Fatal(err)
			}
			if decision.Decision != risk.DecisionAllow {
				t.Errorf("%s %v: decision = %#v, want allow", tool, input["command"], decision)
			}
		}
	}
}

// TestCedarCodexNonShellAndEmptyInputs keeps Codex's other shapes out of the
// engine-error path: apply_patch is never a shell however its input looks, a
// missing tool_input evaluates as an empty object, and GitHub MCP tools
// resolve to the same pinned ids as under Claude Code.
func TestCedarCodexNonShellAndEmptyInputs(t *testing.T) {
	deployment := cedarTestDeployment(t, cedareval.RolloutModeEnforce, githubForcePushPolicy)
	provider := newCedarPolicyProvider(staticHookPolicy{}, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{Deployment: &deployment, LastKnownGood: &deployment, State: cedarpolicy.StateSuccess}}, CedarEnforcementRemote)

	patch, err := provider.DecideHook(context.Background(), codexHookEvent("apply_patch", map[string]any{"command": "git push -f origin main", "patch": "*** Begin Patch"}))
	if err != nil {
		t.Fatal(err)
	}
	if patch.Decision != risk.DecisionAllow || patch.Cedar.ToolID != "apply_patch" || patch.Cedar.Shell != nil {
		t.Fatalf("apply_patch decision = %#v, want allow as a non-shell tool", patch)
	}

	for _, tool := range []string{"shell", "view_image", "Read"} {
		decision, err := provider.DecideHook(context.Background(), codexHookEvent(tool, nil))
		if err != nil {
			t.Fatal(err)
		}
		if decision.Decision != risk.DecisionAllow || decision.Cedar.EngineErrorCount != 0 || decision.Cedar.Mapping.DerivedCedarAction != cedareval.DerivedCedarActionAllow {
			t.Fatalf("%s with nil input: decision = %#v, want policy-decided allow without engine error", tool, decision)
		}
	}

	mcp, err := provider.DecideHook(context.Background(), codexHookEvent("mcp__github__get_me", map[string]any{}))
	if err != nil {
		t.Fatal(err)
	}
	if mcp.Cedar.ToolID != "github-mcp/get_me" {
		t.Fatalf("Cedar evidence = %#v, want pinned GitHub tool id", mcp.Cedar)
	}
}

func TestCedarDecisionReasonDistinguishesDenyCauses(t *testing.T) {
	cases := []struct {
		name    string
		mapping cedareval.DecisionMapping
		want    string
	}{
		{
			name: "named forbid",
			mapping: cedareval.DecisionMapping{
				EffectiveExecutionAction: cedareval.EffectiveExecutionActionDeny,
				DerivedCedarAction:       cedareval.DerivedCedarActionDeny,
				DeterminingPolicyIDs:     []string{"block-force-push"},
			},
			want: "Blocked by rule block-force-push",
		},
		{
			name: "default deny",
			mapping: cedareval.DecisionMapping{
				EffectiveExecutionAction: cedareval.EffectiveExecutionActionDeny,
				DerivedCedarAction:       cedareval.DerivedCedarActionDeny,
				EffectiveReasonCode:      cedareval.ReasonDefaultDeny,
			},
			want: "No policy permits this action",
		},
		{
			name: "ask unavailable",
			mapping: cedareval.DecisionMapping{
				EffectiveExecutionAction: cedareval.EffectiveExecutionActionDeny,
				DerivedCedarAction:       cedareval.DerivedCedarActionAsk,
				EffectiveReasonCode:      cedareval.ReasonAskUnavailable,
			},
			want: "Approval required but unavailable",
		},
		{
			name: "not ready allows",
			mapping: cedareval.DecisionMapping{
				EvaluationState:          cedareval.EvaluationStateNotEvaluated,
				EffectiveExecutionAction: cedareval.EffectiveExecutionActionAllow,
				EffectiveReasonCode:      cedareval.ReasonEnforcementNotReady,
			},
			want: "Policy not ready; allowing tool call",
		},
		{
			name: "unresolved principal allows",
			mapping: cedareval.DecisionMapping{
				EvaluationState:          cedareval.EvaluationStatePrincipalUnresolved,
				EffectiveExecutionAction: cedareval.EffectiveExecutionActionAllow,
				EffectiveReasonCode:      cedareval.ReasonPrincipalUnresolved,
			},
			want: "Principal unresolved; allowing tool call",
		},
		{
			name: "engine error",
			mapping: cedareval.DecisionMapping{
				EffectiveExecutionAction: cedareval.EffectiveExecutionActionDeny,
				EffectiveReasonCode:      cedareval.ReasonEngineError,
			},
			want: "Policy evaluation failed",
		},
		{
			name: "allow keeps generic",
			mapping: cedareval.DecisionMapping{
				EffectiveExecutionAction: cedareval.EffectiveExecutionActionAllow,
				EffectiveReasonCode:      cedareval.ReasonPermit,
			},
			want: "local Cedar policy decision",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := cedarDecisionReason(tc.mapping); got != tc.want {
				t.Fatalf("cedarDecisionReason = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestOpenCodeCedarAgentScope(t *testing.T) {
	const policy = `@id("allow") permit(principal, action, resource);
 @id("opencode-only") forbid(principal, action, resource)
   when { context.agent == Kontext::Agent::"anomaly-opencode" };`
	deployment := cedarTestDeployment(t, cedareval.RolloutModeEnforce, policy)
	provider := newCedarPolicyProvider(staticHookPolicy{}, staticCedarSnapshots{snapshot: cedarpolicy.Snapshot{Deployment: &deployment, State: cedarpolicy.StateSuccess}}, CedarEnforcementRemote)
	for _, agent := range []string{"opencode", "codex"} {
		event := cedarHookEvent("Read", map[string]any{"file_path": "sample.txt"})
		event.Agent = agent
		got, err := provider.DecideHook(context.Background(), event)
		if err != nil || got.Cedar == nil || got.Cedar.Mapping.EvaluationState != cedareval.EvaluationStateEvaluated || (got.Decision == risk.DecisionDeny) != (agent == "opencode") {
			t.Fatalf("%s decision: %+v %v", agent, got, err)
		}
	}
}

// Start at each agent's native payload. A test that builds a normalized
// HookEvent directly would miss differences in the adapters or their replies.
func TestOpenCodeAndClaudeCedarParity(t *testing.T) {
	const policy = `@id("allow") permit(principal, action, resource);
	@id("private-read") forbid(principal, action, resource == Kontext::Tool::"Read")
	  when { context.inputJson like "*file_path*private.txt*" };
	@id("git") forbid(principal, action, resource == Kontext::Tool::"shell")
	  when { context.shell.program == "git" };
	@id("profile") forbid(principal, action, resource == Kontext::Tool::"github-mcp/get_me");`
	for _, mode := range []cedareval.RolloutMode{cedareval.RolloutModeEnforce, cedareval.RolloutModeObserve} {
		deployment := cedarTestDeployment(t, mode, policy)
		snapshot := cedarpolicy.Snapshot{Deployment: &deployment, State: cedarpolicy.StateSuccess}
		current := staticHookPolicy{decision: risk.RiskDecision{Decision: risk.DecisionAllow}}
		provider := newCedarPolicyProvider(current, staticCedarSnapshots{snapshot: snapshot}, CedarEnforcementRemote)
		check := func(adapter agent.Agent, payload, toolID string, deny bool) {
			t.Helper()
			event, err := adapter.DecodeHookInput([]byte(payload))
			if err != nil {
				t.Fatal(err)
			}
			decision, err := provider.DecideHook(t.Context(), riskEventFromHookEvent(event))
			if err != nil {
				t.Fatal(err)
			}
			evidence := decision.Cedar
			if evidence == nil || evidence.ToolID != toolID || evidence.Mapping.EvaluationState != cedareval.EvaluationStateEvaluated ||
				(evidence.Mapping.DerivedCedarAction == cedareval.DerivedCedarActionDeny) != deny {
				t.Fatalf("%s %s %s: unexpected Cedar evidence %+v", mode, event.Agent, toolID, evidence)
			}
			result := guardhookruntime.ApplyRemote(event, hookResultFromRiskDecision(decision))
			out, err := adapter.EncodeHookResult(event, result)
			if err != nil {
				t.Fatal(err)
			}
			var reply struct {
				Decision           string
				HookSpecificOutput struct{ PermissionDecision string }
			}
			if err := json.Unmarshal(out, &reply); err != nil {
				t.Fatal(err)
			}
			got := reply.Decision
			if adapter.Name() == "claude" {
				got = reply.HookSpecificOutput.PermissionDecision
			}
			want := ""
			if deny && mode == cedareval.RolloutModeEnforce {
				want = "deny"
			}
			if got != want {
				t.Fatalf("%s %s %s: reply %s, want decision %q", mode, event.Agent, toolID, out, want)
			}
		}

		const claudePre = `{"hook_event_name":"PreToolUse","session_id":"s","tool_use_id":"c",`
		const openCodePre = `{"event":"pre-tool-use","sessionID":"s","callID":"c",`
		for _, tc := range []struct {
			toolID, claudeInput, openCodeInput string
			deny                               bool
		}{
			{"Read", `"tool_name":"Read","tool_input":{"file_path":"public.txt"}`, `"tool":"read","args":{"filePath":"public.txt"}`, false},
			{"Read", `"tool_name":"Read","tool_input":{"file_path":"private.txt"}`, `"tool":"read","args":{"filePath":"private.txt"}`, true},
			{"shell", `"tool_name":"Bash","tool_input":{"command":"git status"}`, `"tool":"bash","args":{"command":"git status"}`, true},
			{"github-mcp/get_me", `"tool_name":"mcp__gh__get_me","tool_input":{}`, `"tool":"gh_get_me","server":"gh","args":{}`, true},
		} {
			check(&claude.Claude{}, claudePre+tc.claudeInput+"}", tc.toolID, tc.deny)
			check(opencode.OpenCode{}, openCodePre+tc.openCodeInput+"}", tc.toolID, tc.deny)
		}
	}
}
