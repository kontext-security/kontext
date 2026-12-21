package risk

import (
	"encoding/json"
	"time"

	"github.com/kontext-security/kontext/internal/cedareval"
	"github.com/kontext-security/kontext/internal/guard/decision"
	"github.com/kontext-security/kontext/internal/ledgerfact"
)

type HookEvent struct {
	SessionID     string         `json:"session_id"`
	Agent         string         `json:"agent,omitempty"`
	HookEventName string         `json:"hook_event_name"`
	ToolName      string         `json:"tool_name,omitempty"`
	ToolInput     map[string]any `json:"tool_input,omitempty"`
	ToolResponse  map[string]any `json:"tool_response,omitempty"`
	ToolUseID     string         `json:"tool_use_id,omitempty"`
	CWD           string         `json:"cwd,omitempty"`
	Timestamp     time.Time      `json:"timestamp,omitempty"`
	// Provider-reported hook metadata, not a risk or policy decision. Pointer
	// fields preserve the distinction between missing values and zero/false.
	PermissionMode       string `json:"permission_mode,omitempty"`
	FullDiskAccess       *bool  `json:"full_disk_access,omitempty"`
	DurationMs           *int64 `json:"duration_ms,omitempty"`
	ChildSessionID       string `json:"child_session_id,omitempty"`
	Error                string `json:"error,omitempty"`
	IsInterrupt          *bool  `json:"is_interrupt,omitempty"`
	UserRequest          string `json:"user_request,omitempty"`
	AvailableToolSchemas any    `json:"available_tool_schemas,omitempty"`
	// TurnID is the daemon-minted turn in progress when the event arrived.
	// Annotation only: it is stored on the action, never in its receipt.
	TurnID string `json:"turn_id,omitempty"`
	// TranscriptPath is the agent's transcript for the session, empty when
	// the agent keeps none. Local only: never serialized or recorded.
	TranscriptPath string `json:"-"`
}

type EventType string

const (
	EventCredentialAccess             EventType = "credential_access"
	EventDirectProviderAPICall        EventType = "direct_provider_api_call"
	EventDestructiveProviderOperation EventType = "destructive_provider_operation"
	EventManagedToolCall              EventType = "managed_tool_call"
	EventNormalToolCall               EventType = "normal_tool_call"
	EventUnknown                      EventType = "unknown"
)

const (
	DecisionAllow = decision.Allow
	DecisionDeny  = decision.Deny
)

type Decision = decision.Decision

type AuthorizationDecision string

const (
	AuthorizationDecisionAllow  AuthorizationDecision = "ALLOW"
	AuthorizationDecisionDeny   AuthorizationDecision = "DENY"
	AuthorizationDecisionModify AuthorizationDecision = "MODIFY"
	AuthorizationDecisionStepUp AuthorizationDecision = "STEP_UP"
	AuthorizationDecisionDefer  AuthorizationDecision = "DEFER"
)

const (
	DecisionStageDeterministicDeny = "deterministic_deny"
	DecisionStageAdvisory          = "advisory"
)

type RiskEvent struct {
	Type               EventType `json:"type"`
	Provider           string    `json:"provider,omitempty"`
	ProviderCategory   string    `json:"provider_category,omitempty"`
	Operation          string    `json:"operation,omitempty"`
	OperationClass     string    `json:"operation_class,omitempty"`
	ResourceClass      string    `json:"resource_class,omitempty"`
	Environment        string    `json:"environment,omitempty"`
	CredentialObserved bool      `json:"credential_observed"`
	CredentialSource   string    `json:"credential_source,omitempty"`
	DirectAPICall      bool      `json:"direct_api_call"`
	ExplicitUserIntent bool      `json:"explicit_user_intent"`
	PathClass          string    `json:"path_class,omitempty"`
	CommandSummary     string    `json:"command_summary,omitempty"`
	RequestSummary     string    `json:"request_summary,omitempty"`
	Decision           Decision  `json:"decision,omitempty"`
	ReasonCode         string    `json:"reason_code,omitempty"`
	ModelVersion       string    `json:"model_version,omitempty"`
	GuardID            string    `json:"guard_id,omitempty"`
	RiskScore          *float64  `json:"risk_score,omitempty"`
	Confidence         float64   `json:"confidence,omitempty"`
	Signals            []string  `json:"signals,omitempty"`
	DecisionStage      string    `json:"decision_stage,omitempty"`
	PolicyVersion      string    `json:"policy_version,omitempty"`
	PolicyHash         string    `json:"policy_hash,omitempty"`
	PolicyProfile      string    `json:"policy_profile,omitempty"`
	PolicyRulePack     string    `json:"policy_rule_pack,omitempty"`
	PolicyRuleID       string    `json:"policy_rule_id,omitempty"`
	PolicyRuleCategory string    `json:"policy_rule_category,omitempty"`
	PolicySignals      []string  `json:"policy_signals,omitempty"`
}

type RiskDecision struct {
	Decision     Decision       `json:"decision"`
	Reason       string         `json:"reason"`
	ReasonCode   string         `json:"reason_code"`
	EventID      string         `json:"event_id,omitempty"`
	RiskScore    *float64       `json:"risk_score,omitempty"`
	Threshold    *float64       `json:"threshold,omitempty"`
	ModelVersion string         `json:"model_version,omitempty"`
	GuardID      string         `json:"guard_id,omitempty"`
	RiskEvent    RiskEvent      `json:"risk_event"`
	Cedar        *CedarEvidence `json:"cedar,omitempty"`
	// Classifier is the advisory risk annotation for this action, computed in
	// the decision path but never consulted by it. Plain data on purpose: this
	// package sits below the classifier and must not depend on it.
	Classifier *ClassifierAnnotation `json:"classifier,omitempty"`
	// StepSafety is advisory evidence, excluded from signed decision facts.
	// Managed upload uses a separate Merlin annotation contract.
	StepSafety *StepSafetyAnnotation `json:"-"`
}

type MerlinReviewContext struct {
	UserRequest        string `json:"user_request"`
	InteractionHistory string `json:"interaction_history"`
	Truncated          bool   `json:"truncated"`
}

type StepSafetyAnnotation struct {
	ReviewContext      *MerlinReviewContext
	HistoryOmitted     bool
	UnsafeProbability  *float64
	ShadowDecision     string
	Threshold          float64
	ModelVersion       string
	LatencyMS          float64
	ErrorCode          string
	Enforced           bool
	UserRequestPresent bool
	HistoryPresent     bool
	ToolSchemasPresent bool
}

// CedarEvidence is the local evaluator's decision evidence. It is separate
// from the effective hook decision so observe mode cannot become authority by
// accident.
type CedarEvidence struct {
	ResponseVersion        int                           `json:"responseVersion,omitempty"`
	RequestContractVersion int                           `json:"requestContractVersion,omitempty"`
	PolicyHash             string                        `json:"policyHash,omitempty"`
	DeploymentIdentity     string                        `json:"deploymentIdentity,omitempty"`
	ConfiguredRolloutMode  cedareval.RolloutMode         `json:"configuredRolloutMode,omitempty"`
	AppliedRolloutMode     cedareval.RolloutMode         `json:"appliedRolloutMode"`
	Mapping                cedareval.DecisionMapping     `json:"mapping"`
	ContextDiagnostics     []cedareval.ContextDiagnostic `json:"contextDiagnostics"`
	EngineErrorCount       int                           `json:"engineErrorCount"`
	CacheFetchedAt         time.Time                     `json:"cacheFetchedAt,omitempty"`
	DistributionState      string                        `json:"distributionState,omitempty"`
	CacheStale             bool                          `json:"cacheStale"`
	CacheExpired           bool                          `json:"cacheExpired"`
	CacheInvalid           bool                          `json:"cacheInvalid"`
	EvaluatorVersion       string                        `json:"evaluatorVersion"`
	// ToolID is the catalog identity the hook resolved to (shell, a pinned
	// GitHub MCP tool, or unknown), Shell the projections a shell command
	// was evaluated as, and Tool the catalog tier sent as context.tool.
	// Together they show what the policy actually saw.
	ToolID string                          `json:"toolId,omitempty"`
	Shell  []cedareval.ShellProjectionV2   `json:"shell,omitempty"`
	Tool   *cedareval.ToolClassificationV2 `json:"tool,omitempty"`
	// AlternateToolIDs are the other tool ids the call was also judged as
	// (a cached claude.ai connector URL plus its tool name's readings); any
	// one of them denying denied the call.
	AlternateToolIDs []string `json:"alternateToolIds,omitempty"`
	// AlsoAdmin means the call was judged as Tool and once more with access
	// admin: SQL that deletes and changes administration, or that Kontext
	// cannot read.
	AlsoAdmin bool `json:"alsoAdmin,omitempty"`
	// AlsoActions adds workflow protection without removing the code tier.
	AlsoActions bool `json:"alsoActions,omitempty"`
	AlsoExport  bool `json:"alsoExport,omitempty"`
}

// ClassifierAnnotation is one action's risk annotation. AgentTask and the
// command fields stay local; only the verdict block is uploaded.
type ClassifierAnnotation struct {
	Impact           *ledgerfact.ClassifierImpact `json:"impact,omitempty"`
	SVM              *ClassifierSVM               `json:"svm,omitempty"`
	Operations       *ClassifierOperations        `json:"-"`
	RiskTypes        *ClassifierRiskTypes         `json:"-"`
	RiskTypeError    string                       `json:"-"`
	Command          string                       `json:"-"`
	CommandHash      string                       `json:"-"`
	CommandTruncated bool                         `json:"-"`
	AgentTask        string                       `json:"-"`
}

// ClassifierSVM uses the field names the hosted ingest
// expects. Renaming them breaks the upload contract.
type ClassifierSVM struct {
	Verdict      string  `json:"verdict"`
	Score        float64 `json:"score"`
	Threshold    float64 `json:"threshold"`
	ModelVersion string  `json:"model_version"`
}

// ClassifierOperations is local shadow data, excluded from signed facts and
// uploads until the operation model has been evaluated on fresh traffic.
type ClassifierOperations struct {
	ModelVersion     string   `json:"model_version"`
	ExtractorVersion string   `json:"extractor_version"`
	Head             string   `json:"head"`
	Status           string   `json:"status"`
	Score            *float64 `json:"score,omitempty"`
	Threshold        float64  `json:"threshold"`
	Verdict          string   `json:"verdict,omitempty"`
	OperationCount   int      `json:"operation_count"`
	Shadow           bool     `json:"shadow"`
	CombinedVerdict  string   `json:"combined_verdict,omitempty"`
}

// ClassifierRiskTypes is local derived data, deliberately excluded from the
// signed DecisionFact. It is appended after the fact is written so historical
// facts can be enriched by the same model without rewriting signed evidence.
type ClassifierRiskTypes struct {
	SchemaVersion   string
	Status          string
	RiskTypes       []string
	PrimaryRiskType string
	Scores          []ClassifierRiskTypeScore
	Threshold       float64
	Abstained       bool
	Provenance      ClassifierRiskTypeProvenance
}

type ClassifierRiskTypeScore struct {
	RiskType string
	Score    float64
}

type ClassifierRiskTypeProvenance struct {
	ModelVersion            string
	SourceArtifactSHA256    string
	SourceRevision          string
	SourcePR                string
	AnnotationSHA256        string
	AnnotationSchemaVersion string
	AnnotationPromptVersion string
}

func MarshalInput(value map[string]any) string {
	if len(value) == 0 {
		return ""
	}
	bytes, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return string(bytes)
}
