package server

import (
	"context"
	"errors"
	"log"
	"strings"
	"time"

	"github.com/kontext-security/kontext/internal/cedareval"
	guardhookruntime "github.com/kontext-security/kontext/internal/guard/hookruntime"
	"github.com/kontext-security/kontext/internal/guard/risk"
	"github.com/kontext-security/kontext/internal/guard/riskclassifier"
	"github.com/kontext-security/kontext/internal/guard/stepsafety"
	"github.com/kontext-security/kontext/internal/guard/store/sqlite"
	"github.com/kontext-security/kontext/internal/hook"
	"github.com/kontext-security/kontext/internal/payloadcapture"
	"github.com/kontext-security/kontext/internal/runtimecore"
)

type guardHookRuntime struct {
	store            *sqlite.Store
	policy           PolicyProvider
	currentSessionID string
	mode             string
	classifier       *riskclassifier.Classifier
	stepSafety       *stepsafety.Evaluator
	stepContext      *stepsafety.ContextStore
	// turns caches each session's current turn. Like stepContext, mutable
	// state sits behind a pointer: the runtime is copied by value.
	turns *turnTracker
	// deferRecord, when non-nil, runs every store write for decision-gating
	// hooks — session upsert, annotation, decision row — off the hook
	// response path. Transports defer submission until after writing the
	// response, so a full audit queue cannot hold that response. The decision
	// itself (Cedar) is always computed before
	// the response. Non-blocking hooks keep their synchronous writes: they
	// are already ingested behind an immediate response. The executor owns
	// lifetime (context, draining on shutdown) and reporting the job's
	// error. Nil keeps the historical synchronous behavior.
	deferRecord func(job func(context.Context) error) error
}

func newGuardHookRuntime(store *sqlite.Store, policy PolicyProvider, currentSessionID, mode string, classifier *riskclassifier.Classifier, stepSafety *stepsafety.Evaluator, deferRecord func(job func(context.Context) error) error) guardHookRuntime {
	runtime := guardHookRuntime{
		store:            store,
		policy:           policy,
		currentSessionID: currentSessionID,
		mode:             mode,
		classifier:       classifier,
		stepSafety:       stepSafety,
		turns:            newTurnTracker(),
		deferRecord:      deferRecord,
	}
	if stepSafety != nil {
		runtime.stepContext = stepsafety.NewContextStore()
	}
	return runtime
}

func (r guardHookRuntime) OpenSession(ctx context.Context, session runtimecore.Session) (runtimecore.Session, error) {
	source := string(session.Source)
	if source == "" {
		source = string(runtimecore.SessionSourceDaemonObserved)
	}
	record, err := r.store.OpenSessionWithMode(ctx, session.ID, session.Agent, session.CWD, source, session.ExternalID, r.modeForSession(session.ID))
	if err != nil {
		return runtimecore.Session{}, err
	}
	return runtimecore.Session{
		ID:         record.ID,
		Agent:      record.Agent,
		CWD:        record.CWD,
		Source:     runtimecore.SessionSource(record.Source),
		ExternalID: record.ExternalID,
	}, nil
}

func (r guardHookRuntime) CloseSession(ctx context.Context, sessionID string) error {
	if r.stepContext != nil {
		r.stepContext.CloseSession(sessionID)
	}
	if r.turns != nil {
		r.turns.forget(sqlite.NormalizeSessionID(sessionID))
	}
	return r.store.CloseSession(ctx, sessionID)
}

func (r guardHookRuntime) EnsureSessionForEvent(ctx context.Context, event hook.Event) (hook.Event, error) {
	// A deferred-recording runtime answers decision-gating hooks without
	// touching the store, and the session upsert is a store write like any
	// other: on a cold guard.db it alone can outlive the hook client's budget.
	// The upsert rides along with the deferred decision record instead (see
	// decideAndRecord); only the store's session-ID normalization — a pure
	// function — happens here, so the decision, the classifier, and the
	// eventual rows key alike.
	if r.defersRecording(event.HookName) {
		event.SessionID = sqlite.NormalizeSessionID(event.SessionID)
		return event, nil
	}
	session, err := r.store.EnsureObservedSessionWithMode(ctx, event.SessionID, event.Agent, event.CWD, r.modeForSession(event.SessionID))
	if err != nil {
		return hook.Event{}, err
	}
	event.SessionID = session.ID
	if event.Agent == "" {
		event.Agent = session.Agent
	}
	return event, nil
}

// defersRecording reports whether this event's store writes run off the hook
// response path. Only decision-gating hooks defer: non-blocking hooks are
// already answered before ingestion (async ingest), so deferring their writes
// would only nest one background hop inside another.
func (r guardHookRuntime) defersRecording(hookName hook.HookName) bool {
	return r.deferRecord != nil && hookName.CanBlock()
}

func (r guardHookRuntime) modeForSession(sessionID string) string {
	if sessionID == "" {
		return ""
	}
	if r.currentSessionID != "" && sessionID != r.currentSessionID {
		return ""
	}
	return r.mode
}

func (r guardHookRuntime) EvaluateHook(ctx context.Context, event hook.Event) (hook.Result, error) {
	r.observeStepContext(riskEventFromHookEvent(event))
	decision, err := r.decideAndRecord(ctx, riskEventFromHookEvent(event))
	if err != nil {
		return hook.Result{}, err
	}
	return hookResultFromRiskDecision(decision), nil
}

func (r guardHookRuntime) IngestEvent(ctx context.Context, event hook.Event) (hook.Result, error) {
	if err := r.store.TrackToolTranscript(ctx, event); err != nil {
		log.Printf("tool usage source registration: %v", err)
	}
	decision, err := r.decideAndRecord(ctx, riskEventFromHookEvent(event))
	if err != nil {
		return hook.Result{}, err
	}
	return hookResultFromRiskDecision(decision), nil
}

// ObserveAsyncEvent is deliberately memory-only. localruntime calls it before
// acknowledging PostToolUse so the next PreToolUse cannot race ahead of the
// preceding interaction while SQLite ingestion continues in the background.
func (r guardHookRuntime) ObserveAsyncEvent(event hook.Event) {
	riskEvent := riskEventFromHookEvent(event)
	riskEvent.SessionID = sqlite.NormalizeSessionID(riskEvent.SessionID)
	r.observeStepContext(riskEvent)
}

func (r guardHookRuntime) decideAndRecord(ctx context.Context, event risk.HookEvent) (risk.RiskDecision, error) {
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}
	r.observePrompt(event)
	// Mint before the decision is answered: the turn's first PreToolUse
	// arrives as soon as this hook returns and must find the id.
	event, mintedTurn, unresolvedTurn := r.trackTurn(event)
	decision, err := r.policy.DecideHook(ctx, event)
	if err != nil {
		return risk.RiskDecision{}, err
	}
	// Capture history before releasing the tool. Inference may run later, after
	// subsequent prompts, results, or SessionEnd have changed the context cache.
	stepInput := r.stepSafetyInput(event)
	// Annotate here, between the final decision and the write. Here is the only
	// place that sees Cedar's actual answer, and the only place every path —
	// observe, enforce, managed — passes through, so one call site covers them
	// all. It is also what keeps the classifier advisory: the decision is
	// already settled and annotate may write nothing but its Classifier field.
	if r.defersRecording(hook.HookName(event.HookEventName)) {
		// The decision is settled; nothing after this point may change it.
		// Hand the agent its answer now and run annotation + persistence in
		// the background: classifier inference and a write into a large,
		// possibly cold guard.db both routinely outlive the hook client's
		// budget, and a hook that times out here is treated as a dead daemon:
		// the call fails open without a policy check.
		decision.EventID = sqlite.NewActionID()
		deferredEvent, deferredDecision := event, decision
		recordJob := func(recordCtx context.Context) error {
			// The session upsert EnsureSessionForEvent skipped lands first,
			// mirroring the synchronous order: it carries the mode stamp
			// SaveDecision's own upsert lacks. Backfill, not Ensure: this
			// write can run after a SessionEnd that already closed the
			// session, and it must not reopen it.
			session, sessionErr := r.store.BackfillObservedSessionWithMode(recordCtx, deferredEvent.SessionID, deferredEvent.Agent, deferredEvent.CWD, r.modeForSession(deferredEvent.SessionID))
			if sessionErr == nil && deferredEvent.Agent == "" {
				deferredEvent.Agent = session.Agent
			}
			// The turn lands before the action, so the prompt event's own
			// row carries it.
			r.recordTurn(recordCtx, &deferredEvent, mintedTurn, unresolvedTurn)
			r.annotateStepSafety(recordCtx, stepInput, &deferredDecision)
			r.annotate(recordCtx, deferredEvent, &deferredDecision)
			record, err := r.store.SaveDecision(recordCtx, deferredEvent, deferredDecision)
			if err != nil {
				return errors.Join(sessionErr, err)
			}
			r.recordAnnotation(recordCtx, record.ID, deferredEvent, deferredDecision)
			r.recordStepSafety(recordCtx, record.ID, deferredEvent, deferredDecision)
			return sessionErr
		}
		if !runtimecore.AfterResponse(ctx, func() {
			if err := r.deferRecord(recordJob); err != nil {
				log.Printf("deferred decision submission for %s: %v", deferredDecision.EventID, err)
			}
		}) {
			// Direct callers have no response boundary; they must wait for
			// bounded queue admission and receive any submission failure.
			if err := r.deferRecord(recordJob); err != nil {
				return risk.RiskDecision{}, err
			}
		}
		return decision, nil
	}
	r.recordTurn(ctx, &event, mintedTurn, unresolvedTurn)
	r.annotateStepSafety(ctx, stepInput, &decision)
	r.annotate(ctx, event, &decision)
	record, err := r.store.SaveDecision(ctx, event, decision)
	if err != nil {
		return risk.RiskDecision{}, err
	}
	decision.EventID = record.ID
	r.recordAnnotation(ctx, record.ID, event, decision)
	r.recordStepSafety(ctx, record.ID, event, decision)
	return decision, nil
}

func (r guardHookRuntime) stepSafetyInput(event risk.HookEvent) *stepsafety.Input {
	if r.stepSafety == nil || event.HookEventName != hook.HookPreToolUse.String() {
		return nil
	}
	snapshot := r.stepContext.SnapshotWithCoverage(event.SessionID)
	request := snapshot.UserRequest
	if event.UserRequest != "" {
		request = event.UserRequest
		snapshot.RequestTooLarge = false
	}
	return &stepsafety.Input{
		UserRequest:          request,
		InteractionHistory:   snapshot.InteractionHistory,
		HistoryOmitted:       snapshot.HistoryOmitted,
		RequestTooLarge:      snapshot.RequestTooLarge,
		ToolName:             event.ToolName,
		ToolArguments:        event.ToolInput,
		AvailableToolSchemas: event.AvailableToolSchemas,
	}
}

func (r guardHookRuntime) annotateStepSafety(ctx context.Context, input *stepsafety.Input, decision *risk.RiskDecision) {
	if input == nil {
		return
	}
	result := r.stepSafety.Evaluate(ctx, *input)
	decision.StepSafety = &risk.StepSafetyAnnotation{
		UnsafeProbability:  result.UnsafeProbability,
		ShadowDecision:     result.ShadowDecision,
		Threshold:          result.Threshold,
		ModelVersion:       result.ModelVersion,
		LatencyMS:          result.LatencyMS,
		ErrorCode:          result.ErrorCode,
		Enforced:           false,
		UserRequestPresent: result.UserRequestPresent,
		HistoryPresent:     result.HistoryPresent,
		HistoryOmitted:     result.HistoryOmitted,
		ToolSchemasPresent: result.ToolSchemasPresent,
	}
	// The review context is the user's request and recent history, so it is
	// built, kept and uploaded only where prompts may leave the endpoint.
	if result.ShadowDecision == stepsafety.DecisionUnsafe &&
		payloadcapture.PromptsAllowed(r.store.PayloadCaptureConfiguration()) {
		decision.StepSafety.ReviewContext = merlinReviewContext(input.UserRequest, input.InteractionHistory)
	}
}

func (r guardHookRuntime) observeStepContext(event risk.HookEvent) {
	if r.stepContext == nil {
		return
	}
	switch event.HookEventName {
	case hook.HookUserPromptSubmit.String():
		prompt, _ := event.ToolInput["prompt"].(string)
		r.stepContext.RecordUserRequest(event.SessionID, prompt)
	case hook.HookPostToolUse.String(), hook.HookPostToolUseFailed.String():
		r.stepContext.RecordInteraction(event.SessionID, stepsafety.HistoryEntry{
			ToolName:      event.ToolName,
			ToolArguments: event.ToolInput,
			ToolResponse:  event.ToolResponse,
			Error:         event.Error,
		})
	case hook.HookSessionEnd.String():
		r.stepContext.CloseSession(event.SessionID)
	}
}

func (r guardHookRuntime) recordStepSafety(ctx context.Context, actionID string, event risk.HookEvent, decision risk.RiskDecision) {
	annotation := decision.StepSafety
	if annotation == nil || actionID == "" {
		return
	}
	toolName := redactEvidence(event.ToolName)
	const maxToolNameBytes = 256
	if len(toolName) > maxToolNameBytes {
		cut := maxToolNameBytes
		for cut > 0 && toolName[cut]&0xC0 == 0x80 {
			cut--
		}
		toolName = toolName[:cut]
	}
	_, _ = r.store.SaveStepSafetyVerdict(ctx, sqlite.StepSafetyRecord{
		ReviewContext:      annotation.ReviewContext,
		ActionID:           actionID,
		SessionID:          event.SessionID,
		ToolUseID:          event.ToolUseID,
		ToolName:           toolName,
		UnsafeProbability:  annotation.UnsafeProbability,
		ShadowDecision:     annotation.ShadowDecision,
		Threshold:          annotation.Threshold,
		ModelVersion:       annotation.ModelVersion,
		LatencyMS:          annotation.LatencyMS,
		ErrorCode:          annotation.ErrorCode,
		Enforced:           false,
		UserRequestPresent: annotation.UserRequestPresent,
		HistoryPresent:     annotation.HistoryPresent,
		HistoryOmitted:     annotation.HistoryOmitted,
		ToolSchemasPresent: annotation.ToolSchemasPresent,
	})
}

// annotate attaches the advisory risk verdict to a settled decision. The
// binary SVM runs for every outcome, denies included: a
// deny is precisely the case where knowing whether the models agreed with the
// policy is worth the most, and the annotation cannot change what has already
// been decided. Risk types
// are further gated to binary-risky shell commands inside Classifier.Classify.
func (r guardHookRuntime) annotate(ctx context.Context, event risk.HookEvent, decision *risk.RiskDecision) {
	if r.classifier == nil || event.HookEventName != hook.HookPreToolUse.String() {
		return
	}
	command := risk.CommandFromInput(event.ToolInput)
	if strings.TrimSpace(command) == "" {
		return
	}
	verdicts := r.classifier.Classify(ctx, event.SessionID, event.ToolName, command)
	if verdicts.SVM == nil {
		return
	}
	annotation := &risk.ClassifierAnnotation{
		Impact:           verdicts.Impact,
		RiskTypeError:    verdicts.RiskTypeError,
		Command:          verdicts.Command,
		CommandHash:      verdicts.CommandHash,
		CommandTruncated: verdicts.CommandTruncated,
		AgentTask:        verdicts.AgentTask,
		SVM: &risk.ClassifierSVM{
			Verdict:      verdicts.SVM.Verdict,
			Score:        verdicts.SVM.Score,
			Threshold:    verdicts.SVM.Threshold,
			ModelVersion: verdicts.SVM.ModelVersion,
		},
	}
	if verdicts.RiskTypes != nil {
		annotation.RiskTypes = classifierRiskTypes(verdicts.RiskTypes)
	}
	if verdicts.Operations != nil {
		operation := risk.ClassifierOperations(*verdicts.Operations)
		annotation.Operations = &operation
	}
	decision.Classifier = annotation
}

// recordAnnotation persists the local verdict row. The annotation already rode
// along with the decision into the action row (and its receipt), so this is the
// local-only half: the redacted command, the agent task, and the feedback
// columns the dashboard writes later.
func (r guardHookRuntime) recordAnnotation(ctx context.Context, actionID string, event risk.HookEvent, decision risk.RiskDecision) {
	annotation := decision.Classifier
	if annotation == nil || annotation.SVM == nil || actionID == "" {
		return
	}
	record := riskclassifier.Record{
		ActionID:         actionID,
		SessionID:        event.SessionID,
		ToolUseID:        event.ToolUseID,
		Agent:            event.Agent,
		Command:          annotation.Command,
		CommandHash:      annotation.CommandHash,
		CommandTruncated: annotation.CommandTruncated,
		AgentTask:        annotation.AgentTask,
		Impact:           annotation.Impact,
		RiskTypeError:    annotation.RiskTypeError,
		SVM: &riskclassifier.SVMVerdict{
			Verdict:      annotation.SVM.Verdict,
			Score:        annotation.SVM.Score,
			Threshold:    annotation.SVM.Threshold,
			ModelVersion: annotation.SVM.ModelVersion,
		},
	}
	if annotation.Operations != nil {
		operation := riskclassifier.OperationVerdict(*annotation.Operations)
		record.Operations = &operation
	}
	// Advisory data: a failed write must not fail the tool call.
	_, _ = r.store.SaveClassifierVerdict(ctx, record)
	if annotation.RiskTypes != nil {
		_, _, _ = r.store.SaveRiskTypeAnnotation(ctx, riskclassifier.RiskTypeRecord{
			ActionID:    actionID,
			SessionID:   event.SessionID,
			ToolUseID:   event.ToolUseID,
			CommandHash: annotation.CommandHash,
			InputKind:   riskclassifier.RiskTypeInputRawCommand,
			Verdict:     riskTypeVerdict(annotation.RiskTypes),
		})
	}
}

func classifierRiskTypes(verdict *riskclassifier.RiskTypeVerdict) *risk.ClassifierRiskTypes {
	scores := make([]risk.ClassifierRiskTypeScore, len(verdict.Scores))
	for index, score := range verdict.Scores {
		scores[index] = risk.ClassifierRiskTypeScore{RiskType: score.RiskType, Score: score.Score}
	}
	return &risk.ClassifierRiskTypes{
		SchemaVersion:   verdict.SchemaVersion,
		Status:          verdict.Status,
		RiskTypes:       append([]string{}, verdict.RiskTypes...),
		PrimaryRiskType: verdict.PrimaryRiskType,
		Scores:          scores,
		Threshold:       verdict.Threshold,
		Abstained:       verdict.Abstained,
		Provenance: risk.ClassifierRiskTypeProvenance{
			ModelVersion:            verdict.Provenance.ModelVersion,
			SourceArtifactSHA256:    verdict.Provenance.SourceArtifactSHA256,
			SourceRevision:          verdict.Provenance.SourceRevision,
			SourcePR:                verdict.Provenance.SourcePR,
			AnnotationSHA256:        verdict.Provenance.AnnotationSHA256,
			AnnotationSchemaVersion: verdict.Provenance.AnnotationSchemaVersion,
			AnnotationPromptVersion: verdict.Provenance.AnnotationPromptVersion,
		},
	}
}

func riskTypeVerdict(annotation *risk.ClassifierRiskTypes) riskclassifier.RiskTypeVerdict {
	scores := make([]riskclassifier.RiskTypeScore, len(annotation.Scores))
	for index, score := range annotation.Scores {
		scores[index] = riskclassifier.RiskTypeScore{RiskType: score.RiskType, Score: score.Score}
	}
	return riskclassifier.RiskTypeVerdict{
		SchemaVersion:   annotation.SchemaVersion,
		Status:          annotation.Status,
		RiskTypes:       append([]string{}, annotation.RiskTypes...),
		PrimaryRiskType: annotation.PrimaryRiskType,
		Scores:          scores,
		Threshold:       annotation.Threshold,
		Abstained:       annotation.Abstained,
		Provenance: riskclassifier.RiskTypeProvenance{
			ModelVersion:            annotation.Provenance.ModelVersion,
			SourceArtifactSHA256:    annotation.Provenance.SourceArtifactSHA256,
			SourceRevision:          annotation.Provenance.SourceRevision,
			SourcePR:                annotation.Provenance.SourcePR,
			AnnotationSHA256:        annotation.Provenance.AnnotationSHA256,
			AnnotationSchemaVersion: annotation.Provenance.AnnotationSchemaVersion,
			AnnotationPromptVersion: annotation.Provenance.AnnotationPromptVersion,
		},
	}
}

// observePrompt keeps the session's latest user prompt so classifier records
// carry the agent task that motivated the command.
func (r guardHookRuntime) observePrompt(event risk.HookEvent) {
	if r.classifier == nil || event.HookEventName != "UserPromptSubmit" {
		return
	}
	prompt, _ := event.ToolInput["prompt"].(string)
	r.classifier.RecordPrompt(event.SessionID, prompt)
}

func riskEventFromHookEvent(event hook.Event) risk.HookEvent {
	return risk.HookEvent{
		SessionID:            event.SessionID,
		Agent:                event.Agent,
		HookEventName:        event.HookName.String(),
		ToolName:             event.ToolName,
		ToolInput:            event.ToolInput,
		ToolResponse:         event.ToolResponse,
		ToolUseID:            event.ToolUseID,
		CWD:                  event.CWD,
		PermissionMode:       event.PermissionMode,
		FullDiskAccess:       event.FullDiskAccess,
		DurationMs:           event.DurationMs,
		ChildSessionID:       event.ChildSessionID,
		Error:                event.Error,
		IsInterrupt:          event.IsInterrupt,
		UserRequest:          event.UserRequest,
		AvailableToolSchemas: event.AvailableToolSchemas,
		TranscriptPath:       event.TranscriptPath,
	}
}

func hookEventFromRiskEvent(event risk.HookEvent) hook.Event {
	return hook.Event{
		SessionID:            event.SessionID,
		Agent:                event.Agent,
		HookName:             hook.HookName(event.HookEventName),
		ToolName:             event.ToolName,
		ToolInput:            event.ToolInput,
		ToolResponse:         event.ToolResponse,
		ToolUseID:            event.ToolUseID,
		CWD:                  event.CWD,
		PermissionMode:       event.PermissionMode,
		FullDiskAccess:       event.FullDiskAccess,
		DurationMs:           event.DurationMs,
		ChildSessionID:       event.ChildSessionID,
		Error:                event.Error,
		IsInterrupt:          event.IsInterrupt,
		UserRequest:          event.UserRequest,
		AvailableToolSchemas: event.AvailableToolSchemas,
		TranscriptPath:       event.TranscriptPath,
	}
}

func hookResultFromRiskDecision(decision risk.RiskDecision) hook.Result {
	result := hook.Result{
		Decision:   hook.Decision(decision.Decision),
		Reason:     decision.Reason,
		ReasonCode: decision.ReasonCode,
		EventID:    decision.EventID,
	}
	// A Cedar decision applied under an enforce rollout is authoritative: mark
	// the result so hook edges (which otherwise downgrade every decision to
	// observe) pass the decision through. The client-side transform still owns
	// the final posture per runtime mode.
	if decision.Cedar != nil && decision.Cedar.AppliedRolloutMode == cedareval.RolloutModeEnforce {
		result.Mode = string(guardhookruntime.ModeEnforce)
	}
	return hook.WithMetadata(result, decision)
}

func riskDecisionFromHookResult(result hook.Result) risk.RiskDecision {
	if decision, ok := result.Metadata().(risk.RiskDecision); ok {
		return decision
	}
	return risk.RiskDecision{
		Decision:   risk.Decision(result.Decision),
		Reason:     result.Reason,
		ReasonCode: result.ReasonCode,
		EventID:    result.EventID,
	}
}
