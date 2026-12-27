package modelusage

import (
	"slices"
	"testing"

	"github.com/kontext-security/kontext/internal/hook"
)

func TestOpenCodeUsageParallelCallsAndIncompleteMessages(t *testing.T) {
	writes, negative := int64(11), int64(-1)
	parallel := []hook.UsageTool{{ID: "a", Name: "Read"}, {ID: "b", Name: "mcp__team__list", Server: "team"}}
	rows := OpenCodeRecords("opencode-s", []hook.MessageUsage{
		{ID: "first", Model: "model", Created: 1, CacheWrite: &writes, Tools: parallel},
		{ID: "second", Model: "model", Created: 2, Tools: []hook.UsageTool{{ID: "c", Name: "Read"}}},
		{ID: "bad", Model: "model", Created: 3, Output: &negative, Tools: parallel},
		{ID: "unrelated", Model: "model", Created: 4},
	})
	if len(rows) != 2 || !slices.Equal(rows[0].ToolUseIDs, []string{"a", "b"}) ||
		!slices.Equal(rows[1].ConsumedToolUseIDs, []string{"a", "b"}) || len(rows[1].Tools) != 3 ||
		rows[1].Tools[2].ServerName != "team" {
		t.Fatalf("unexpected tool links: %+v", rows)
	}
	if c := rows[0].Tokens; c.Output != nil || c.CacheWrite5m != nil || c.CacheWrite1h != nil || c.InputCacheWrite == nil || *c.InputCacheWrite != 11 {
		t.Fatalf("invented a count or cache duration: %+v", c)
	}
}
