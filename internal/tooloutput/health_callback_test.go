package tooloutput

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kontext-security/kontext/internal/hook"
)

func TestCompactorOnFailOpenReportsStatusAndTimeout(t *testing.T) {
	var seen []error
	api := newFakeAPI(t, func(Request) (int, any) {
		return http.StatusBadGateway, "upstream failed"
	})
	client, err := NewClient(api.server.URL, "ins_test", func(context.Context) (string, error) {
		return "install-token", nil
	}, api.server.Client())
	if err != nil {
		t.Fatal(err)
	}
	compactor := New(Options{
		Client:     client,
		Enabled:    func() bool { return true },
		Dir:        t.TempDir(),
		OnFailOpen: func(err error) { seen = append(seen, err) },
	})

	event := hook.Event{
		Agent:     "claude",
		HookName:  hook.HookPostToolUse,
		SessionID: testSession,
		ToolUseID: testToolUseID,
		ToolName:  "Bash",
		ToolInput: map[string]any{"command": "cat big.log"},
		ToolResponse: map[string]any{
			"stdout": strings.Repeat("line of verbose command output\n", 120),
		},
	}

	if got := compactor.Compact(context.Background(), event); got != nil {
		t.Fatalf("expected fail-open nil response, got %v", got)
	}
	if len(seen) != 1 {
		t.Fatalf("expected 1 OnFailOpen callback, got %d", len(seen))
	}
	var statusErr interface{ HTTPStatusCode() int }
	if !errors.As(seen[0], &statusErr) || statusErr.HTTPStatusCode() != http.StatusBadGateway {
		t.Fatalf("expected HTTPStatusCode 502, got %v", seen[0])
	}

	// Timeout error propagates context.DeadlineExceeded so HealthTracker increments compaction_timeouts.
	expiredCtx, cancel := context.WithDeadline(context.Background(), compactor.now().Add(-1))
	defer cancel()
	event.ToolUseID = "toolu_02Timeout"
	if got := compactor.Compact(expiredCtx, event); got != nil {
		t.Fatalf("expected fail-open nil on expired context, got %v", got)
	}
	if len(seen) != 2 || !errors.Is(seen[1], context.DeadlineExceeded) {
		t.Fatalf("expected second OnFailOpen to wrap context.DeadlineExceeded, got %v", seen)
	}

	// Local save error (writePrivate failure when save dir is actually a file) also reports fail-open.
	blockingFile := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blockingFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	shortText := "short compacted output"
	okAPI := newFakeAPI(t, func(Request) (int, any) {
		return http.StatusOK, Response{
			Decision: DecisionReplace,
			EventID:  testEventID,
			Text:     &shortText,
		}
	})
	okClient, err := NewClient(okAPI.server.URL, "ins_test", func(context.Context) (string, error) {
		return "install-token", nil
	}, okAPI.server.Client())
	if err != nil {
		t.Fatal(err)
	}
	var localSeen []error
	localCompactor := New(Options{
		Client:     okClient,
		Enabled:    func() bool { return true },
		Dir:        blockingFile,
		OnFailOpen: func(err error) { localSeen = append(localSeen, err) },
	})
	event.ToolUseID = "toolu_03WriteErr"
	if got := localCompactor.Compact(context.Background(), event); got != nil {
		t.Fatalf("expected fail-open nil when writePrivate fails, got %v", got)
	}
	if len(localSeen) != 1 {
		t.Fatalf("expected 1 OnFailOpen callback on writePrivate failure, got %d", len(localSeen))
	}
}
