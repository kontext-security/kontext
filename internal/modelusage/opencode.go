package modelusage

import (
	"time"

	"github.com/kontext-security/kontext/internal/hook"
)

// OpenCodeRecords maps completed assistant messages to the same per-request
// records the transcript readers produce. Results are consumed by the next
// response, including the final response which may make no calls itself.
func OpenCodeRecords(session string, messages []hook.MessageUsage) []Record {
	if session == "" || len(session) > 256 || len(messages) > 256 {
		return nil
	}
	var records []Record
	var previous []hook.UsageTool
	for _, msg := range messages {
		consumed := previous
		previous = nil
		if !validOpenCodeMessage(msg) {
			continue
		}
		previous = msg.Tools
		if len(msg.Tools)+len(consumed) == 0 {
			continue
		}

		// OpenCode separates visible output and reasoning. Our output count
		// includes reasoning, and thinking is a subset for attribution.
		tokens := Tokens{
			InputUncached: msg.Input, InputCacheRead: msg.CacheRead, InputCacheWrite: msg.CacheWrite,
			Output: msg.Output, Thinking: msg.Reasoning,
		}
		if msg.Output != nil && msg.Reasoning != nil {
			total := *msg.Output + *msg.Reasoning
			tokens.Output = &total
		}
		// A nonzero write has no reported TTL. Preserve that uncertainty.
		if msg.CacheWrite != nil && *msg.CacheWrite == 0 {
			tokens.CacheWrite5m, tokens.CacheWrite1h = msg.CacheWrite, msg.CacheWrite
		}
		r := Record{
			SessionID: session, MessageID: msg.ID, Model: msg.Model,
			Timestamp: time.UnixMilli(msg.Created).UTC().Format(time.RFC3339Nano),
			Tokens:    tokens,
		}
		seen := map[string]bool{}
		add := func(calls []hook.UsageTool) []string {
			var ids []string
			for _, call := range calls {
				ids = append(ids, call.ID)
				if !seen[call.ID] {
					seen[call.ID] = true
					r.Tools = append(r.Tools, Tool{ID: call.ID, Name: call.Name, Type: "tool_use", ServerName: call.Server})
				}
			}
			return ids
		}
		r.ToolUseIDs = add(msg.Tools)
		r.ConsumedToolUseIDs = add(consumed)
		records = append(records, r)
	}
	return records
}

// Reject malformed metadata before it can prevent a batch from uploading.
func validOpenCodeMessage(msg hook.MessageUsage) bool {
	if msg.ID == "" || len(msg.ID) > maxMessageID || msg.Model == "" || len(msg.Model) > 256 ||
		msg.Created <= 0 || time.UnixMilli(msg.Created).UTC().Year() > 9999 || len(msg.Tools) > 256 {
		return false
	}
	const maxTokens = 1_000_000_000
	for _, n := range []*int64{msg.Input, msg.Output, msg.Reasoning, msg.CacheRead, msg.CacheWrite} {
		if n != nil && (*n < 0 || *n > maxTokens) {
			return false
		}
	}
	if msg.Output != nil && msg.Reasoning != nil && *msg.Output+*msg.Reasoning > maxTokens {
		return false
	}
	for _, tool := range msg.Tools {
		if tool.ID == "" || len(tool.ID) > 256 || tool.Name == "" || len(tool.Name) > 512 || len(tool.Server) > 512 {
			return false
		}
	}
	return true
}
