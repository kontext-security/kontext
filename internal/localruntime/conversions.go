package localruntime

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/kontext-security/kontext/internal/hook"
)

func EvaluateRequestFromEvent(event hook.Event) (EvaluateRequest, error) {
	req := EvaluateRequest{
		Type:                "evaluate",
		SessionID:           event.SessionID,
		Agent:               event.Agent,
		HookEvent:           event.HookName.String(),
		ToolName:            event.ToolName,
		ToolUseID:           event.ToolUseID,
		CWD:                 event.CWD,
		TranscriptPath:      event.TranscriptPath,
		AgentTranscriptPath: event.AgentTranscriptPath,
		Model:               event.Model,
		Usage:               event.Usage,
		PermissionMode:      event.PermissionMode,
		FullDiskAccess:      event.FullDiskAccess,
		DurationMs:          event.DurationMs,
		ChildSessionID:      event.ChildSessionID,
		Error:               event.Error,
		IsInterrupt:         event.IsInterrupt,
		UserRequest:         event.UserRequest,
	}

	if event.ToolInput != nil {
		data, err := marshalMap(event.ToolInput)
		if err != nil {
			return EvaluateRequest{}, fmt.Errorf("marshal tool input: %w", err)
		}
		req.ToolInput = data
	}
	if event.ToolResponse != nil {
		data, err := marshalMap(event.ToolResponse)
		if err != nil {
			return EvaluateRequest{}, fmt.Errorf("marshal tool response: %w", err)
		}
		req.ToolResponse = data
	}
	if event.AvailableToolSchemas != nil {
		data, err := json.Marshal(event.AvailableToolSchemas)
		if err != nil {
			return EvaluateRequest{}, fmt.Errorf("marshal available tool schemas: %w", err)
		}
		req.ToolSchemas = data
	}
	return req, nil
}

func EventFromEvaluateRequest(sessionID, fallbackAgent string, req *EvaluateRequest) (hook.Event, error) {
	if req == nil {
		return hook.Event{}, errors.New("evaluate request missing")
	}
	if req.HookEvent == "" {
		return hook.Event{}, errors.New("hook event missing")
	}
	hookName, ok := normalizeHookName(req.HookEvent)
	if !ok {
		return hook.Event{}, fmt.Errorf("unknown hook event %q", req.HookEvent)
	}
	agent := req.Agent
	if agent == "" {
		agent = fallbackAgent
	}
	if sessionID == "" {
		sessionID = req.SessionID
	}
	event := hook.Event{
		SessionID:           sessionID,
		Agent:               agent,
		HookName:            hookName,
		ToolName:            req.ToolName,
		ToolUseID:           req.ToolUseID,
		CWD:                 req.CWD,
		TranscriptPath:      req.TranscriptPath,
		AgentTranscriptPath: req.AgentTranscriptPath,
		Model:               req.Model,
		Usage:               req.Usage,
		PermissionMode:      req.PermissionMode,
		FullDiskAccess:      req.FullDiskAccess,
		DurationMs:          req.DurationMs,
		ChildSessionID:      req.ChildSessionID,
		Error:               req.Error,
		IsInterrupt:         req.IsInterrupt,
		UserRequest:         req.UserRequest,
	}

	var err error
	event.ToolInput, err = rawMap(req.ToolInput)
	if err != nil {
		return hook.Event{}, fmt.Errorf("decode tool input: %w", err)
	}
	event.ToolResponse, err = rawMap(req.ToolResponse)
	if err != nil {
		return hook.Event{}, fmt.Errorf("decode tool response: %w", err)
	}
	if len(req.ToolSchemas) > 0 {
		decoder := json.NewDecoder(bytes.NewReader(req.ToolSchemas))
		decoder.UseNumber()
		if err := decoder.Decode(&event.AvailableToolSchemas); err != nil {
			return hook.Event{}, fmt.Errorf("decode available tool schemas: %w", err)
		}
	}
	return event, nil
}

func EvaluateResultFromResult(result hook.Result) EvaluateResult {
	return EvaluateResult{
		Type:         "result",
		Decision:     string(result.Decision),
		Allowed:      result.Allowed(),
		Reason:       result.Reason,
		ReasonCode:   result.ReasonCode,
		RequestID:    result.RequestID,
		Mode:         result.Mode,
		Epoch:        result.Epoch,
		EventID:      result.EventID,
		UpdatedInput: result.UpdatedInput,
		// Set on the daemon side only; a hook never echoes it back.
		CompactToolOutput: result.CompactToolOutput,
	}
}

func ResultFromEvaluateResult(result EvaluateResult) hook.Result {
	decision, ok := hook.NormalizeDecision(result.Decision)
	if !ok {
		decision = resultFromBool(result.Allowed).Decision
	}
	return hook.Result{
		Decision:          decision,
		Reason:            result.Reason,
		ReasonCode:        result.ReasonCode,
		RequestID:         result.RequestID,
		Mode:              result.Mode,
		Epoch:             result.Epoch,
		EventID:           result.EventID,
		UpdatedInput:      result.UpdatedInput,
		CompactToolOutput: result.CompactToolOutput,
	}
}

func resultFromBool(allowed bool) hook.Result {
	if allowed {
		return hook.Result{Decision: hook.DecisionAllow}
	}
	return hook.Result{Decision: hook.DecisionDeny}
}

func marshalMap(value map[string]any) (json.RawMessage, error) {
	if value == nil {
		return nil, nil
	}
	return json.Marshal(value)
}

func rawMap(data json.RawMessage) (map[string]any, error) {
	if len(data) == 0 {
		return nil, nil
	}
	var value map[string]any
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	return value, nil
}

func normalizeHookName(value string) (hook.HookName, bool) {
	switch hookName := hook.HookName(strings.TrimSpace(value)); hookName {
	case hook.HookSessionStart, hook.HookPreToolUse, hook.HookPostToolUse, hook.HookPostToolUseFailed, hook.HookSessionEnd, hook.HookUserPromptSubmit, hook.HookStop, hook.HookSubagentStop:
		return hookName, true
	default:
		return "", false
	}
}
