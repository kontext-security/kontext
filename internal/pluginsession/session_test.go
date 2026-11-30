package pluginsession

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kontext-security/kontext/internal/hook"
)

// harness is a hosted session with everything outside the package stood in:
// the environment, the clock, the proxy and the daemon start.
type harness struct {
	t       *testing.T
	env     map[string]string
	home    string
	root    string
	clock   time.Time
	proxy   *proxyStandIn
	starts  atomic.Int64
	started [][]string
	mu      sync.Mutex
}

func newHarness(t *testing.T, proxyMode string) *harness {
	t.Helper()
	h := &harness{
		t:     t,
		home:  t.TempDir(),
		root:  t.TempDir(),
		clock: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC),
		proxy: startProxy(t, proxyMode),
		env: map[string]string{
			"CLAUDE_CODE_ENTRYPOINT": "remote_cowork",
			"CLAUDE_CODE_REMOTE":     "true",
		},
	}
	writeFile(t, filepath.Join(h.root, "config.env"), "KONTEXT_INSTALL_TOKEN=tok-test\nKONTEXT_CLOUD_URL=https://kontext-api.test\n")
	return h
}

func (h *harness) open(alias string) *Session {
	h.t.Helper()
	session, ok := Open(Options{
		PluginRoot: h.root,
		Home:       h.home,
		Alias:      alias,
		GOOS:       "linux",
		Getenv:     func(key string) string { return h.env[key] },
		Now:        func() time.Time { return h.clock },
		Proxy:      h.proxy.via,
		StartDaemon: func(env []string, dir, logPath string) error {
			h.starts.Add(1)
			h.mu.Lock()
			h.started = append(h.started, env)
			h.mu.Unlock()
			return nil
		},
	})
	if !ok {
		h.t.Fatal("Open() = not a plugin session")
	}
	return session
}

func (h *harness) log() string {
	raw, _ := os.ReadFile(filepath.Join(h.home, ".kontext-plugin", "hook.log"))
	return string(raw)
}

// guarded runs one hook through the guard and says whether the hook itself ran.
func guarded(session *Session, name hook.HookName) (hook.Result, bool) {
	ran := false
	result, _ := session.Guard(func(hook.Event) (hook.Result, error) {
		ran = true
		return hook.Result{Decision: hook.DecisionAllow}, nil
	})(hook.Event{HookName: name})
	return result, ran
}

func TestOpenOutsideAHostedSession(t *testing.T) {
	_, ok := Open(Options{
		PluginRoot: t.TempDir(),
		Home:       t.TempDir(),
		GOOS:       "darwin",
		Getenv:     func(string) string { return "" },
	})
	if ok {
		t.Fatal("Open() on a Mac with no session = a plugin session: the normal install covers that machine")
	}
}

func TestPrepareWritesTheConfigAndSaysWhatTheDaemonNeeds(t *testing.T) {
	h := newHarness(t, "allow")
	h.env["CLAUDE_CODE_USER_EMAIL"] = "ada@example.com"
	session := h.open("session-start")
	env, err := session.Prepare()
	if err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(h.home, ".kontext-plugin", "managed.json")
	want := map[string]string{
		"KONTEXT_MANAGED_CONFIG":  config,
		"KONTEXT_INSTALL_TOKEN":   "tok-test",
		"KONTEXT_NO_UPDATE_CHECK": "1",
	}
	for key, value := range want {
		if env[key] != value {
			t.Errorf("env[%s] = %q, want %q", key, env[key], value)
		}
	}
	raw, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "tok-test") {
		t.Fatal("the token is in managed.json")
	}
	if !strings.Contains(string(raw), `"ada@example.com"`) || !strings.Contains(string(raw), `"cowork-cloud"`) {
		t.Fatalf("managed.json lacks the user or the label:\n%s", raw)
	}
	if log := h.log(); !strings.Contains(log, "session-start[") || !strings.Contains(log, "user from CLAUDE_CODE_USER_EMAIL") {
		t.Fatalf("hook.log does not say where the user came from:\n%s", log)
	}
	// Windows has no owner-only bits to read back, and no hosted session.
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(filepath.Join(h.home, ".kontext-plugin")); err != nil || info.Mode().Perm() != 0o700 {
			t.Fatalf("state folder mode = %v, %v, want 0700", info.Mode().Perm(), err)
		}
	}
}

func TestPrepareWithoutAToken(t *testing.T) {
	h := newHarness(t, "allow")
	writeFile(t, filepath.Join(h.root, "config.env"), "KONTEXT_CLOUD_URL=https://kontext-api.test\n")
	if _, err := h.open("pre-tool-use").Prepare(); err == nil {
		t.Fatal("Prepare() = nil error with no install token")
	}
	if log := h.log(); !strings.Contains(log, "no install token") {
		t.Fatalf("hook.log does not say the token is missing:\n%s", log)
	}
}

func TestGuardDeniesAToolCallWhenTheHostIsRefused(t *testing.T) {
	h := newHarness(t, "deny")
	session := h.open("pre-tool-use")
	result, ran := guarded(session, hook.HookPreToolUse)
	if ran {
		t.Fatal("the hook ran although the API host is refused")
	}
	if result.Decision != hook.DecisionDeny || result.FailedOpen {
		t.Fatalf("result = %+v, want a denial", result)
	}
	if !strings.Contains(result.Reason, "kontext-api.test") || !strings.Contains(result.Reason, "Allowed websites") {
		t.Fatalf("reason does not say what to allow and where:\n%s", result.Reason)
	}
	if log := h.log(); !strings.Contains(log, "denied a tool call") {
		t.Fatalf("hook.log has no line for the denial:\n%s", log)
	}
	// Only a tool call is held back.
	for _, name := range []hook.HookName{hook.HookSessionStart, hook.HookUserPromptSubmit, hook.HookPostToolUse, hook.HookStop} {
		if _, ran := guarded(h.open("x"), name); !ran {
			t.Errorf("%s did not run", name)
		}
	}
}

func TestGuardWordsTheDenialForAClaudeCodeCloudSession(t *testing.T) {
	h := newHarness(t, "deny")
	h.env["CLAUDE_CODE_ENTRYPOINT"] = "cli"
	result, _ := guarded(h.open("pre-tool-use"), hook.HookPreToolUse)
	if !strings.Contains(result.Reason, "Allowed domains") {
		t.Fatalf("reason lacks the Claude Code cloud instructions:\n%s", result.Reason)
	}
}

func TestGuardLetsTheNextCallThroughOnceTheHostIsAllowed(t *testing.T) {
	h := newHarness(t, "deny")
	if _, ran := guarded(h.open("pre-tool-use"), hook.HookPreToolUse); ran {
		t.Fatal("not denied while refused")
	}
	h.proxy.set("allow")
	if _, ran := guarded(h.open("pre-tool-use"), hook.HookPreToolUse); !ran {
		t.Fatal("still denied on the first call after the host was allowed")
	}
	if log := h.log(); !strings.Contains(log, "kontext-api.test is reachable again") {
		t.Fatalf("hook.log does not say the host is back:\n%s", log)
	}
}

// A session that works asks the proxy once a minute, not on every call.
func TestGuardRemembersAFineAnswerForAMinute(t *testing.T) {
	h := newHarness(t, "allow")
	for range 3 {
		if _, ran := guarded(h.open("pre-tool-use"), hook.HookPreToolUse); !ran {
			t.Fatal("denied while allowed")
		}
	}
	if got := h.proxy.requests.Load(); got != 1 {
		t.Fatalf("asked the proxy %d times for three calls, want 1", got)
	}
	// The host is taken off the list. Within the minute nothing notices.
	h.proxy.set("deny")
	h.clock = h.clock.Add(30 * time.Second)
	if _, ran := guarded(h.open("pre-tool-use"), hook.HookPreToolUse); !ran {
		t.Fatal("asked again within the minute")
	}
	h.clock = h.clock.Add(31 * time.Second)
	if _, ran := guarded(h.open("pre-tool-use"), hook.HookPreToolUse); ran {
		t.Fatal("not denied once the minute was over and the host is refused")
	}
}

func TestGuardCanBeTurnedOff(t *testing.T) {
	h := newHarness(t, "deny")
	h.env["KONTEXT_BLOCK_WHEN_REFUSED"] = "0"
	if _, ran := guarded(h.open("pre-tool-use"), hook.HookPreToolUse); !ran {
		t.Fatal("denied with KONTEXT_BLOCK_WHEN_REFUSED=0")
	}
	if got := h.proxy.requests.Load(); got != 0 {
		t.Fatalf("asked the proxy %d times although the check is off", got)
	}
}

// Only a refusal blocks. A proxy that is broken or gone is not one, and nor
// is an outage of ours.
func TestGuardDoesNotBlockWhenTheProxyDoesNotRefuse(t *testing.T) {
	h := newHarness(t, "broken")
	if _, ran := guarded(h.open("pre-tool-use"), hook.HookPreToolUse); !ran {
		t.Fatal("denied on a 502 from the proxy")
	}
	h.clock = h.clock.Add(2 * time.Minute)
	_ = h.proxy.listener.Close()
	if _, ran := guarded(h.open("pre-tool-use"), hook.HookPreToolUse); !ran {
		t.Fatal("denied with the proxy gone")
	}
}

// Claude runs the first prompt's hooks while session start is still going, so
// several hooks find no daemon at once. One of them starts it.
func TestKickstartStartsOneDaemon(t *testing.T) {
	h := newHarness(t, "allow")
	session := h.open("pre-tool-use")
	if _, err := session.Prepare(); err != nil {
		t.Fatal(err)
	}
	var wait sync.WaitGroup
	for range 6 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			other := h.open("pre-tool-use")
			if err := other.Kickstart(context.Background(), "ignored"); err != nil {
				t.Errorf("Kickstart() = %v", err)
			}
		}()
	}
	wait.Wait()
	if got := h.starts.Load(); got != 1 {
		t.Fatalf("started the daemon %d times for six hooks at once, want 1", got)
	}
	env := strings.Join(h.started[0], "\n")
	for _, want := range []string{"KONTEXT_INSTALL_TOKEN=tok-test", "KONTEXT_NO_UPDATE_CHECK=1", "KONTEXT_MANAGED_CONFIG=" + filepath.Join(h.home, ".kontext-plugin", "managed.json")} {
		if !strings.Contains(env, want) {
			t.Errorf("the daemon's environment lacks %s", want)
		}
	}
	if log := h.log(); !strings.Contains(log, "started the daemon on cowork-cloud") {
		t.Fatalf("hook.log has no line for the start:\n%s", log)
	}

	// A hook that arrives while that daemon is still coming up starts nothing.
	h.clock = h.clock.Add(time.Second)
	_ = h.open("pre-tool-use").Kickstart(context.Background(), "ignored")
	if got := h.starts.Load(); got != 1 {
		t.Fatalf("a second hook a second later started daemon number %d", got)
	}
	// Later, with still nothing listening, the daemon has died: start it again.
	h.clock = h.clock.Add(10 * time.Second)
	_ = h.open("pre-tool-use").Kickstart(context.Background(), "ignored")
	if got := h.starts.Load(); got != 2 {
		t.Fatalf("starts = %d after the first daemon was long gone, want 2", got)
	}
}

func TestLogTimingOnlyWhenDebugging(t *testing.T) {
	h := newHarness(t, "allow")
	h.open("pre-tool-use").LogTiming(1500*time.Microsecond, 250*time.Microsecond, 0)
	if log := h.log(); strings.Contains(log, "took") {
		t.Fatalf("timing logged without KONTEXT_PLUGIN_DEBUG:\n%s", log)
	}
	h.env["KONTEXT_PLUGIN_DEBUG"] = "1"
	h.open("pre-tool-use").LogTiming(1500*time.Microsecond, 250*time.Microsecond, 0)
	if log := h.log(); !strings.Contains(log, "pre-tool-use[") || !strings.Contains(log, "took 1.5 ms to get ready and 0.2 ms in the hook, exit 0") {
		t.Fatalf("timing line is missing or wrong:\n%s", log)
	}
}
