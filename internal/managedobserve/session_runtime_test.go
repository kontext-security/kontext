package managedobserve

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/kontext-security/kontext/internal/claudeenv"
	"github.com/kontext-security/kontext/internal/hermetic"
	"github.com/kontext-security/kontext/internal/hook"
	"github.com/kontext-security/kontext/internal/localruntime"
)

func TestSessionRuntimeKind(t *testing.T) {
	for name, tc := range map[string]struct {
		remote, entrypoint string
		want               string
	}{
		"a Claude Code cloud session":           {remote: "true", entrypoint: "cli", want: "cloud"},
		"a Cowork task in Anthropic's cloud":    {remote: "true", entrypoint: "remote_cowork", want: "cloud"},
		"the Cowork entrypoint alone":           {entrypoint: "remote_cowork", want: "cloud"},
		"Claude Desktop on someone's computer":  {entrypoint: "claude-desktop", want: ""},
		"a terminal session":                    {entrypoint: "cli", want: ""},
		"a daemon started outside any session":  {want: ""},
		"a remote flag that is not turned on":   {remote: "false", entrypoint: "cli", want: ""},
		"Cowork's VM on the user's own machine": {entrypoint: "local-agent", want: ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(claudeenv.Remote, tc.remote)
			t.Setenv(claudeenv.Entrypoint, tc.entrypoint)
			if got := sessionRuntimeKind(); got != tc.want {
				t.Fatalf("sessionRuntimeKind() = %q, want %q", got, tc.want)
			}
		})
	}
}

// The whole path with a real daemon: started the way a cloud session starts
// it, it uploads the session it observes marked as a cloud session. The
// upload timer never fires, so the upload comes from the turn ending.
func TestACloudSessionIsMarkedInTheUpload(t *testing.T) {
	t.Setenv(claudeenv.Remote, "true")
	t.Setenv(claudeenv.Entrypoint, "cli")

	cloud := &turnEndCloud{enrolmentCloud: enrolmentCloud{alwaysEnrolled: true}}
	ctx, cancel := context.WithCancel(context.Background())
	dir := daemonDir(t)
	server := httptest.NewTLSServer(cloud)
	t.Cleanup(server.Close)
	writeTestManagedConfigWithCloudURL(t, filepath.Join(dir, "managed.json"), server.URL)
	writeTestInstallation(t, filepath.Join(dir, "installation.json"))
	socketPath := filepath.Join(hermetic.SocketDir(t), "kontext.sock")

	errCh := make(chan error, 1)
	go func() {
		errCh <- RunDaemon(ctx, DaemonOptions{
			SocketPath:                    socketPath,
			DBPath:                        filepath.Join(dir, "guard.db"),
			IdleTimeout:                   time.Hour,
			StreamInterval:                time.Hour,
			StreamHTTPClient:              server.Client(),
			PolicyRefreshInterval:         time.Hour,
			PolicyHTTPClient:              server.Client(),
			EndpointConfigRefreshInterval: time.Hour,
			EndpointConfigHTTPClient:      server.Client(),
		})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-errCh:
			if err != nil {
				t.Errorf("RunDaemon() error = %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("RunDaemon did not stop")
		}
	})
	waitForPosts(t, &cloud.enrolmentCloud)

	client := localruntime.NewClient(socketPath)
	client.Timeout = testRuntimeTimeout
	for _, name := range []hook.HookName{hook.HookPreToolUse, hook.HookPostToolUse, hook.HookStop} {
		event := hook.Event{SessionID: "cloud-session", Agent: "claude", HookName: name, CWD: "/home/user"}
		if name != hook.HookStop {
			event.ToolName, event.ToolUseID = "Read", "cloud-call-1"
		}
		if _, err := client.Process(context.Background(), event); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}

	const mark = `"runtime_kind":"cloud"`
	deadline := time.Now().Add(10 * time.Second)
	for !cloud.carried(mark) {
		if time.Now().After(deadline) {
			t.Fatalf("no upload carried %s for the session", mark)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
