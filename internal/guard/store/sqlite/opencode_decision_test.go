package sqlite

import (
	"path/filepath"
	"testing"

	"github.com/kontext-security/kontext/internal/cedareval"
	"github.com/kontext-security/kontext/internal/guard/risk"
)

func TestLastOpenCodeDecision(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	store, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	save := func(agent, event, call string, decision risk.RiskDecision) {
		t.Helper()
		if _, err := store.SaveDecision(t.Context(), risk.HookEvent{
			Agent: agent, SessionID: agent + "-session", HookEventName: event, ToolName: "Read", ToolUseID: call,
		}, decision); err != nil {
			t.Fatal(err)
		}
	}
	deny := risk.RiskDecision{Decision: risk.DecisionDeny, Cedar: enforcedDenyCedarEvidence()}
	save("opencode", "PreToolUse", "first", deny)
	first, err := LastOpenCodeDecision(t.Context(), path)
	if err != nil || first.At.IsZero() || first.Result != "deny" || first.AppliedMode != "enforce" || first.CedarAction != "deny" {
		t.Fatalf("enforced decision: %+v, %v", first, err)
	}

	observe := enforcedDenyCedarEvidence()
	observe.AppliedRolloutMode = cedareval.RolloutModeObserve
	observe.ConfiguredRolloutMode = cedareval.RolloutModeObserve
	observe.Mapping.EffectiveExecutionAction = cedareval.EffectiveExecutionActionAllow
	observe.Mapping.EffectiveReasonCode = cedareval.ReasonObserveNonAuthoritative
	save("opencode", "PreToolUse", "second", risk.RiskDecision{Decision: risk.DecisionAllow, Cedar: observe})
	save("opencode", "PostToolUse", "second", risk.RiskDecision{Decision: risk.DecisionAllow})
	save("claude", "PreToolUse", "other", deny)
	last, err := LastOpenCodeDecision(t.Context(), path)
	if err != nil || last.At.Before(first.At) || last.Result != "allow" || last.AppliedMode != "observe" || last.CedarAction != "deny" {
		t.Fatalf("observed decision: %+v, %v", last, err)
	}
}
