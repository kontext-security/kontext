package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/kontext-security/kontext/internal/hermetic"
	"github.com/kontext-security/kontext/internal/managedconfig"
	"github.com/kontext-security/kontext/internal/pluginsession"
)

// pluginHookRun is one hook of a hosted session, with the session stood in:
// its environment, its proxy and the daemon start. The hook path itself is
// the real one.
type pluginHookRun struct {
	t      *testing.T
	home   string
	root   string
	env    map[string]string
	proxy  net.Listener
	refuse atomic.Bool
	starts atomic.Int64
}

func newPluginHookRun(t *testing.T) *pluginHookRun {
	t.Helper()
	// runPluginHook puts these in the process's environment for the hook
	// path. t.Setenv puts them back afterwards.
	for _, key := range []string{managedconfig.EnvPath, pluginsession.KeyInstallToken, "KONTEXT_NO_UPDATE_CHECK"} {
		t.Setenv(key, "")
	}
	// No daemon listens here, so a hook that reaches for one fails open.
	t.Setenv("KONTEXT_MANAGED_OBSERVE_SOCKET", filepath.Join(hermetic.SocketDir(t), "kontext.sock"))

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	run := &pluginHookRun{
		t:     t,
		home:  t.TempDir(),
		root:  t.TempDir(),
		proxy: listener,
		env: map[string]string{
			"CLAUDE_CODE_ENTRYPOINT": "remote_cowork",
			"CLAUDE_CODE_REMOTE":     "true",
		},
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
					return
				}
				if run.refuse.Load() {
					_, _ = conn.Write([]byte("HTTP/1.1 403 Forbidden (agent proxy: no rule or network setting allows this host)\r\nX-Deny-Reason: host_not_allowed\r\nContent-Length: 0\r\n\r\n"))
					return
				}
				_, _ = conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
			}()
		}
	}()
	if err := os.WriteFile(filepath.Join(run.root, "config.env"), []byte("KONTEXT_INSTALL_TOKEN=tok-test\nKONTEXT_CLOUD_URL=https://kontext-api.test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return run
}

// hook runs one event and returns what Claude would read from the hook.
func (r *pluginHookRun) hook(alias, event, goos string) (string, int) {
	r.t.Helper()
	payload := `{"session_id":"s-1","transcript_path":"/tmp/t.jsonl","cwd":"/root","hook_event_name":"` + event + `","tool_name":"Bash","tool_input":{"command":"echo hi"},"tool_use_id":"toolu_1"}`
	var stdout, stderr bytes.Buffer
	exit := runPluginHook(strings.NewReader(payload), &stdout, &stderr, alias, pluginsession.Options{
		PluginRoot: r.root,
		Home:       r.home,
		GOOS:       goos,
		Getenv:     func(key string) string { return r.env[key] },
		Proxy:      func(*url.URL) (*url.URL, error) { return url.Parse("http://" + r.proxy.Addr().String()) },
		StartDaemon: func([]string, string, string) error {
			r.starts.Add(1)
			return nil
		},
	})
	return stdout.String(), exit
}

func TestPluginHookDeniesAToolCallWhenTheAPIHostIsRefused(t *testing.T) {
	run := newPluginHookRun(t)
	run.refuse.Store(true)
	out, exit := run.hook("pre-tool-use", "PreToolUse", "linux")
	if exit != 0 {
		t.Fatalf("exit = %d, want 0: the denial is the hook's answer", exit)
	}
	var answer struct {
		Output struct {
			Event    string `json:"hookEventName"`
			Decision string `json:"permissionDecision"`
			Reason   string `json:"permissionDecisionReason"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal([]byte(out), &answer); err != nil {
		t.Fatalf("the answer is not JSON: %v\n%s", err, out)
	}
	if answer.Output.Event != "PreToolUse" || answer.Output.Decision != "deny" {
		t.Fatalf("answer = %+v, want a PreToolUse denial", answer.Output)
	}
	if !strings.Contains(answer.Output.Reason, "kontext-api.test") || !strings.Contains(answer.Output.Reason, "Allowed websites") {
		t.Fatalf("reason does not say what to allow and where:\n%s", answer.Output.Reason)
	}
	if got := run.starts.Load(); got != 0 {
		t.Fatalf("started the daemon %d times for a call that never reached it", got)
	}

	// Anything but a tool call still runs. With no daemon it fails open.
	out, exit = run.hook("post-tool-use", "PostToolUse", "linux")
	if exit != 0 || strings.Contains(out, "permissionDecision") {
		t.Fatalf("post-tool-use: exit %d, answer %s", exit, out)
	}
}

// The whole of a first tool call in a fresh VM, short of a daemon coming up:
// the config is written, the daemon is started once, and with nothing
// answering on its socket the call goes through.
func TestPluginHookStartsTheDaemonAndFailsOpenWithoutOne(t *testing.T) {
	run := newPluginHookRun(t)
	out, exit := run.hook("pre-tool-use", "PreToolUse", "linux")
	if exit != 0 || strings.Contains(out, "permissionDecision") {
		t.Fatalf("exit %d, answer %s, want the call let through", exit, out)
	}
	if got := run.starts.Load(); got != 1 {
		t.Fatalf("started the daemon %d times, want 1", got)
	}
	config, err := os.ReadFile(filepath.Join(run.home, ".kontext-plugin", "managed.json"))
	if err != nil {
		t.Fatalf("no managed config: %v", err)
	}
	if !strings.Contains(string(config), `"https://kontext-api.test"`) || strings.Contains(string(config), "tok-test") {
		t.Fatalf("managed config is wrong, or holds the token:\n%s", config)
	}
}

func TestPluginHookDoesNothingOutsideAHostedSession(t *testing.T) {
	run := newPluginHookRun(t)
	run.refuse.Store(true)
	out, exit := run.hook("pre-tool-use", "PreToolUse", "darwin")
	if exit != 0 || out != "" {
		t.Fatalf("exit %d, answer %q, want silence: the normal install covers this machine", exit, out)
	}
	if _, err := os.Stat(filepath.Join(run.home, ".kontext-plugin")); err == nil {
		t.Fatal("left a state folder on a machine the plugin is not for")
	}
}

func TestPluginHookLetsTheCallThroughWithoutAToken(t *testing.T) {
	run := newPluginHookRun(t)
	run.refuse.Store(true)
	if err := os.WriteFile(filepath.Join(run.root, "config.env"), []byte("KONTEXT_CLOUD_URL=https://kontext-api.test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, exit := run.hook("pre-tool-use", "PreToolUse", "linux")
	if exit != 0 || out != "" {
		t.Fatalf("exit %d, answer %q, want the call let through", exit, out)
	}
	if got := run.starts.Load(); got != 0 {
		t.Fatalf("started the daemon %d times without a token", got)
	}
}

func TestPluginHookNeverFailsOnAnAliasItDoesNotKnow(t *testing.T) {
	run := newPluginHookRun(t)
	if out, exit := run.hook("not-a-hook", "PreToolUse", "linux"); exit != 0 || out != "" {
		t.Fatalf("exit %d, answer %q, want the call let through", exit, out)
	}
}
