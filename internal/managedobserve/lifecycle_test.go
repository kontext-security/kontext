package managedobserve

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/kontext-security/kontext/internal/agentinventory"
	"github.com/kontext-security/kontext/internal/claudeenv"
	"github.com/kontext-security/kontext/internal/diagnostic"
	guardhookruntime "github.com/kontext-security/kontext/internal/guard/hookruntime"
	"github.com/kontext-security/kontext/internal/hermetic"
	"github.com/kontext-security/kontext/internal/hook"
	"github.com/kontext-security/kontext/internal/localruntime"
)

func TestLifecycleMissingSocketKickstartsAndFailsOpen(t *testing.T) {
	kickstarts := 0
	lifecycle := Lifecycle{
		SocketPath: filepath.Join(t.TempDir(), "missing.sock"),
		Label:      DefaultLaunchdLabel,
		Kickstart: func(context.Context, string) error {
			kickstarts++
			return nil
		},
	}

	result := lifecycle.Process(context.Background(), hook.Event{
		HookName: hook.HookPreToolUse,
		ToolName: "Bash",
	})

	if kickstarts != 1 {
		t.Fatalf("kickstarts = %d, want 1", kickstarts)
	}
	assertFailedOpen(t, result)
}

func TestLifecyclePollsAfterKickstartWithinDeadline(t *testing.T) {
	socketPath := filepath.Join(hermetic.SocketDir(t), "kontext-managedobserve-delayed-test.sock")
	t.Cleanup(func() { _ = os.Remove(socketPath) })
	ready := make(chan struct{})
	done := make(chan struct{})

	lifecycle := Lifecycle{
		SocketPath: socketPath,
		Label:      DefaultLaunchdLabel,
		Kickstart: func(context.Context, string) error {
			go func() {
				time.Sleep(50 * time.Millisecond)
				ln, err := net.Listen("unix", socketPath)
				if err != nil {
					close(done)
					return
				}
				defer ln.Close()
				defer close(done)
				close(ready)
				for i := 0; i < 2; i++ {
					conn, err := ln.Accept()
					if err != nil {
						return
					}
					if i == 0 {
						_ = conn.Close()
						continue
					}
					var req localruntime.EvaluateRequest
					if err := localruntime.ReadMessage(conn, &req); err == nil {
						_ = localruntime.WriteMessage(conn, localruntime.EvaluateResult{
							Decision: "deny",
							Allowed:  false,
							Reason:   "delayed policy",
						})
					}
					_ = conn.Close()
				}
			}()
			return nil
		},
	}

	result := lifecycle.Process(context.Background(), hook.Event{HookName: hook.HookPreToolUse})
	if result.Decision != hook.DecisionAllow || result.Mode != string(guardhookruntime.ModeObserve) {
		t.Fatalf("result = %+v, want observe allow", result)
	}
	if result.Reason != "Kontext observe mode: would deny; delayed policy" {
		t.Fatalf("reason = %q, want delayed daemon result", result.Reason)
	}
	select {
	case <-ready:
	case <-time.After(time.Second):
		t.Fatal("delayed daemon did not start")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("delayed daemon did not receive request")
	}
}

func TestLifecycleKickstartFailureIsDiagnosedAndFailsOpen(t *testing.T) {
	var output bytes.Buffer
	lifecycle := Lifecycle{
		SocketPath: filepath.Join(t.TempDir(), "missing.sock"),
		Label:      DefaultLaunchdLabel,
		Kickstart: func(context.Context, string) error {
			return errors.New("launchd refused")
		},
		Diagnostic: diagnostic.New(&output, true),
	}

	result := lifecycle.Process(context.Background(), hook.Event{
		HookName: hook.HookPreToolUse,
		ToolName: "Bash",
	})

	assertFailedOpen(t, result)
	if !strings.Contains(output.String(), "managed observe kickstart: launchd refused") {
		t.Fatalf("diagnostic output = %q, want kickstart failure", output.String())
	}
}

func TestLifecycleHealthySocketDoesNotKickstart(t *testing.T) {
	socketPath := filepath.Join(hermetic.SocketDir(t), "kontext-managedobserve-test.sock")
	t.Cleanup(func() { _ = os.Remove(socketPath) })
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		// One probe, then the call: a healthy socket is dialled once.
		probe, err := ln.Accept()
		if err != nil {
			return
		}
		_ = probe.Close()
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var req localruntime.EvaluateRequest
		if err := localruntime.ReadMessage(conn, &req); err != nil {
			return
		}
		_ = localruntime.WriteMessage(conn, localruntime.EvaluateResult{
			Decision: "deny",
			Allowed:  false,
			Reason:   "policy deny",
		})
	}()

	lifecycle := Lifecycle{
		SocketPath: socketPath,
		Label:      DefaultLaunchdLabel,
		Kickstart: func(context.Context, string) error {
			t.Fatal("kickstart should not be called")
			return nil
		},
	}
	result := lifecycle.Process(context.Background(), hook.Event{HookName: hook.HookPreToolUse})
	if result.Decision != hook.DecisionAllow || result.Mode != string(guardhookruntime.ModeObserve) {
		t.Fatalf("result = %+v, want observe allow", result)
	}
	if result.Reason != "Kontext observe mode: would deny; policy deny" {
		t.Fatalf("reason = %q, want observe deny reason", result.Reason)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("server did not receive request")
	}
}

func TestLifecycleEnforcePassesDaemonDenyThroughToAgent(t *testing.T) {
	socketPath := filepath.Join(hermetic.SocketDir(t), "kontext-managedobserve-enforce-test.sock")
	t.Cleanup(func() { _ = os.Remove(socketPath) })
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		// One probe, then the call: a healthy socket is dialled once.
		probe, err := ln.Accept()
		if err != nil {
			return
		}
		_ = probe.Close()
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var req localruntime.EvaluateRequest
		if err := localruntime.ReadMessage(conn, &req); err != nil {
			return
		}
		// In enforce the guard server returns the authoritative decision
		// without an observe transform; the wrapper must not downgrade it.
		_ = localruntime.WriteMessage(conn, localruntime.EvaluateResult{
			Decision: "deny",
			Allowed:  false,
			Reason:   "local Cedar policy decision",
			Mode:     "enforce",
		})
	}()

	lifecycle := Lifecycle{
		SocketPath: socketPath,
		Label:      DefaultLaunchdLabel,
		Mode:       "enforce",
		Kickstart: func(context.Context, string) error {
			t.Fatal("kickstart should not be called")
			return nil
		},
	}
	result := lifecycle.Process(context.Background(), hook.Event{HookName: hook.HookPreToolUse})
	if result.Decision != hook.DecisionDeny {
		t.Fatalf("result = %+v, want enforce deny passed through", result)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("server did not receive request")
	}
}

func TestLifecycleReservesShadowBudgetAfterAuthoritativePolicy(t *testing.T) {
	socketPath := filepath.Join(hermetic.SocketDir(t), "kontext-managedobserve-shadow-budget.sock")
	t.Cleanup(func() { _ = os.Remove(socketPath) })
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	defer listener.Close()

	done := make(chan struct{})
	var answered sync.Once
	// Probes connect without an RPC; the newer restart logic needs only one
	// on a healthy socket.
	go serveEach(listener, func(connection net.Conn) {
		var request localruntime.EvaluateRequest
		if localruntime.ReadMessage(connection, &request) != nil {
			return
		}
		defer answered.Do(func() { close(done) })
		// Longer than the former complete 250 ms PreToolUse budget, but still
		// within the independently reserved shadow-inference window.
		time.Sleep(600 * time.Millisecond)
		_ = localruntime.WriteMessage(connection, localruntime.EvaluateResult{
			Decision: "allow",
			Allowed:  true,
			Reason:   "policy allowed; shadow timed out open",
			Mode:     "enforce",
		})
	})

	lifecycle := Lifecycle{
		SocketPath: socketPath,
		Label:      DefaultLaunchdLabel,
		Mode:       "enforce",
		Kickstart: func(context.Context, string) error {
			t.Fatal("kickstart should not be called")
			return nil
		},
	}
	result := lifecycle.Process(context.Background(), hook.Event{HookName: hook.HookPreToolUse})
	if result.Decision != hook.DecisionAllow || result.Mode != "enforce" {
		t.Fatalf("result = %+v, want authoritative allow after shadow budget", result)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("server did not complete delayed shadow response")
	}
}

func TestLifecycleFailsOpenWhenDaemonUnavailable(t *testing.T) {
	t.Parallel()

	hooks := []hook.HookName{hook.HookPreToolUse, hook.HookUserPromptSubmit, hook.HookPostToolUse}
	for _, mode := range []string{"", "observe", "enforce", "remote"} {
		for _, name := range hooks {
			mode, name := mode, name
			t.Run(mode+"/"+string(name), func(t *testing.T) {
				t.Parallel()
				lifecycle := Lifecycle{
					SocketPath: filepath.Join(hermetic.SocketDir(t), "kontext-managedobserve-down.sock"),
					Label:      DefaultLaunchdLabel,
					Mode:       mode,
					Kickstart:  func(context.Context, string) error { return nil },
				}
				result := lifecycle.Process(context.Background(), hook.Event{HookName: name})
				assertFailedOpen(t, result)
			})
		}
	}
}

func assertFailedOpen(t *testing.T, result hook.Result) {
	t.Helper()
	if result.Decision != hook.DecisionAllow || !result.FailedOpen {
		t.Fatalf("result = %+v, want fail-open allow", result)
	}
}

// A daemon that takes the RPC and closes without answering looks like a
// restart: the hook retries once, then fails open.
func TestLifecycleEnforceFailsOpenWhenDaemonDropsRPC(t *testing.T) {
	socketPath := filepath.Join(hermetic.SocketDir(t), "kontext-managedobserve-enforce-rpc.sock")
	t.Cleanup(func() { _ = os.Remove(socketPath) })
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	defer listener.Close()

	var rpcs atomic.Int32
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			// A goroutine per connection: on Windows the read of a probe can
			// hang past the decision budget, and the retried RPC must not
			// wait behind it.
			go func() {
				defer connection.Close()
				// Probes connect without an RPC.
				var request localruntime.EvaluateRequest
				if localruntime.ReadMessage(connection, &request) == nil {
					rpcs.Add(1)
				}
			}()
		}
	}()

	lifecycle := Lifecycle{
		SocketPath: socketPath,
		Label:      DefaultLaunchdLabel,
		Mode:       "enforce",
		Kickstart: func(context.Context, string) error {
			t.Fatal("kickstart should not be called")
			return nil
		},
	}
	result := lifecycle.Process(context.Background(), hook.Event{HookName: hook.HookPreToolUse})
	assertFailedOpen(t, result)
	if got := rpcs.Load(); got != 2 {
		t.Fatalf("daemon received %d RPCs, want 2: the dropped one and its retry", got)
	}
}

// A daemon that stops cleanly removes its socket file, so a stop that lands
// between the probe and the RPC fails the RPC's dial: ENOENT on Linux and
// macOS, WSAECONNREFUSED on Windows. That is a restart too: the hook waits for
// the successor instead of failing open.
func TestLifecycleRetriesWhenDaemonStopsBetweenProbeAndRPC(t *testing.T) {
	socketPath := filepath.Join(hermetic.SocketDir(t), "kontext-managedobserve-stopped.sock")
	t.Cleanup(func() { _ = os.Remove(socketPath) })
	stopping, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	defer stopping.Close()

	// The dialer reports each connect before it returns, so the daemon stops
	// as soon as the probe connects and before the RPC dials. Closing the
	// listener removes the socket file, as a clean stop does.
	var dials []error
	ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
		ConnectDone: func(_, _ string, err error) {
			dials = append(dials, err)
			if len(dials) == 1 {
				_ = stopping.Close()
			}
		},
	})

	lifecycle := Lifecycle{
		SocketPath: socketPath,
		Label:      DefaultLaunchdLabel,
		Mode:       "enforce",
		Kickstart: func(context.Context, string) error {
			// The successor starts as the daemon does: it removes a stale
			// socket file, then listens.
			_ = os.Remove(socketPath)
			successor, err := net.Listen("unix", socketPath)
			if err != nil {
				return err
			}
			t.Cleanup(func() { _ = successor.Close() })
			go func() {
				for {
					connection, err := successor.Accept()
					if err != nil {
						return
					}
					// A goroutine per connection, as in
					// TestLifecycleEnforceFailsOpenWhenDaemonDropsRPC.
					go func() {
						defer connection.Close()
						// Probes connect without an RPC.
						var request localruntime.EvaluateRequest
						if localruntime.ReadMessage(connection, &request) == nil {
							_ = localruntime.WriteMessage(connection, localruntime.EvaluateResult{Decision: "deny", Reason: "local Cedar policy decision", Mode: "enforce"})
						}
					}()
				}
			}()
			return nil
		},
	}
	result := lifecycle.Process(ctx, hook.Event{HookName: hook.HookPreToolUse, ToolName: "Bash"})
	if len(dials) < 2 || dials[0] != nil || dials[1] == nil {
		t.Fatalf("dials = %v, want the probe to connect and the RPC's dial to find the daemon gone", dials)
	}
	if result.Decision != hook.DecisionDeny || result.FailedOpen {
		t.Fatalf("result = %+v, want the successor's deny after the RPC's dial failed with %v", result, dials[1])
	}
}

// Where the daemon's close lands decides how the dropped RPC fails. Each way
// is a lost connection and gets the retry; a slow reply is not.
func TestConnectionLostCoversDroppedRPCs(t *testing.T) {
	failed := func(step, op string, err error) error {
		return fmt.Errorf("%s: %w", step, &net.OpError{Op: op, Net: "unix", Err: err})
	}
	for name, test := range map[string]struct {
		err  error
		lost bool
	}{
		// A daemon that died leaves its socket file behind; one that stopped
		// cleanly removed it.
		"gone before the dial":    {&net.OpError{Op: "dial", Net: "unix", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}, true},
		"stopped before the dial": {&net.OpError{Op: "dial", Net: "unix", Err: os.NewSyscallError("connect", syscall.ENOENT)}, true},
		"closed before the write": {failed("write length", "write", os.NewSyscallError("write", syscall.EPIPE)), true},
		// macOS only: Linux reports this race as EPIPE.
		"closed during the write": {failed("write payload", "write", os.NewSyscallError("write", syscall.ENOTCONN)), true},
		"closed before the reply": {fmt.Errorf("read length: %w", io.EOF), true},
		"closed mid-reply":        {fmt.Errorf("read payload: %w", io.ErrUnexpectedEOF), true},
		"reset":                   {failed("read length", "read", os.NewSyscallError("read", syscall.ECONNRESET)), true},
		"slow reply":              {failed("read length", "read", os.ErrDeadlineExceeded), false},
		// Only the dial's ENOENT means the socket file went away.
		"another file missing": {&os.PathError{Op: "open", Path: "missing.json", Err: syscall.ENOENT}, false},
	} {
		if got := connectionLost(test.err); got != test.lost {
			t.Errorf("%s: connectionLost(%v) = %v, want %v", name, test.err, got, test.lost)
		}
	}
}

// TestLifecycleEnforceFailsOpenWhenDaemonHangs pins the 2026-10-13 outage: a
// daemon starved under memory pressure kept its socket open but answered
// nothing, and every tool call was denied. A live daemon that misses the
// decision budget must fail open within that budget.
func TestLifecycleEnforceFailsOpenWhenDaemonHangs(t *testing.T) {
	for name, reply := range map[string]func(net.Conn){
		"never replies": func(net.Conn) {},
		"partial frame": func(connection net.Conn) {
			_ = binary.Write(connection, binary.BigEndian, uint32(64))
			_, _ = connection.Write([]byte(`{"decision":`))
		},
	} {
		reply := reply
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			socketPath := filepath.Join(hermetic.SocketDir(t), "kontext-managedobserve-hung.sock")
			t.Cleanup(func() { _ = os.Remove(socketPath) })
			listener, err := net.Listen("unix", socketPath)
			if err != nil {
				t.Fatalf("Listen() error = %v", err)
			}
			release := make(chan struct{})
			t.Cleanup(func() { close(release); _ = listener.Close() })
			go func() {
				for {
					connection, err := listener.Accept()
					if err != nil {
						return
					}
					go func() {
						defer connection.Close()
						var req localruntime.EvaluateRequest
						_ = localruntime.ReadMessage(connection, &req)
						reply(connection)
						<-release
					}()
				}
			}()

			lifecycle := Lifecycle{
				SocketPath: socketPath,
				Label:      DefaultLaunchdLabel,
				Mode:       "enforce",
				Kickstart: func(context.Context, string) error {
					t.Error("kickstart should not be called for a live daemon")
					return nil
				},
			}
			start := time.Now()
			result := lifecycle.Process(context.Background(), hook.Event{HookName: hook.HookPreToolUse, ToolName: "Bash"})
			assertFailedOpen(t, result)
			if elapsed := time.Since(start); elapsed > preToolUseWait+time.Second {
				t.Fatalf("Process() took %s, want it bounded by the %s decision budget", elapsed, preToolUseWait)
			}
		})
	}
}

func TestLifecycleEnforceRejectsNonAuthoritativeDaemonResult(t *testing.T) {
	t.Parallel()

	lifecycle := Lifecycle{Mode: "enforce"}
	event := hook.Event{HookName: hook.HookPreToolUse}
	tests := []struct {
		name   string
		result hook.Result
	}{
		{name: "missing decision", result: hook.Result{Mode: "enforce"}},
		{name: "missing mode", result: hook.Result{Decision: hook.DecisionAllow}},
		{name: "stale observe daemon", result: hook.Result{Decision: hook.DecisionDeny, Mode: "observe"}},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			assertFailedOpen(t, lifecycle.finalize(event, test.result))
		})
	}
}

func TestLifecycleEnforcePromptSubmitDeadDaemonAllowsAfterKickstart(t *testing.T) {
	socketPath := filepath.Join(hermetic.SocketDir(t), "kontext-managedobserve-prompt-down.sock")
	kickstarted := false
	lifecycle := Lifecycle{
		SocketPath: socketPath,
		Label:      DefaultLaunchdLabel,
		Mode:       "enforce",
		Kickstart:  func(context.Context, string) error { kickstarted = true; return nil },
	}
	result := lifecycle.Process(context.Background(), hook.Event{HookName: hook.HookUserPromptSubmit})
	if !kickstarted {
		t.Fatal("prompt submit should kickstart a dead daemon like pre-tool-use does")
	}
	if result.Decision != hook.DecisionAllow {
		t.Fatalf("result = %+v, want allow: a prompt is not a tool call", result)
	}
}

func TestObserveResultFormatsBlockingPromptSubmit(t *testing.T) {
	result := guardhookruntime.ObserveResult(hook.Event{HookName: hook.HookUserPromptSubmit}, hook.Result{
		Decision: hook.DecisionDeny,
		Reason:   "prompt policy",
	})

	if result.Decision != hook.DecisionAllow || result.Mode != string(guardhookruntime.ModeObserve) {
		t.Fatalf("result = %+v, want observe allow", result)
	}
	if result.Reason != "Kontext observe mode: would deny; prompt policy" {
		t.Fatalf("reason = %q, want observe deny reason", result.Reason)
	}
}

func TestActiveRequiresValidManagedConfig(t *testing.T) {
	t.Setenv("KONTEXT_MANAGED_CONFIG", filepath.Join(t.TempDir(), "missing.json"))
	if Active() {
		t.Fatal("Active() = true for missing config")
	}

	path := filepath.Join(t.TempDir(), "managed.json")
	if err := os.WriteFile(path, []byte(`{
  "version": "managed-install-v1",
  "cloud_url": "https://app.kontext.dev",
  "mode": "observe",
  "agent": "claude",
  "credentials": {"install_token_ref": "env:KONTEXT_INSTALL_TOKEN"}
}`), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	t.Setenv("KONTEXT_MANAGED_CONFIG", path)
	if !Active() {
		t.Fatal("Active() = false for valid config")
	}
}

func TestLifecycleRemotePassesThroughEnforceStampedDecisions(t *testing.T) {
	t.Parallel()

	lifecycle := Lifecycle{Mode: "remote"}
	event := hook.Event{HookName: hook.HookPreToolUse}

	deny := lifecycle.finalize(event, hook.Result{Decision: hook.DecisionDeny, Mode: "enforce", Reason: "policy deny"})
	if deny.Decision != hook.DecisionDeny || deny.Mode != "enforce" {
		t.Fatalf("finalize(deny) = %+v, want authoritative deny passed through", deny)
	}

	allow := lifecycle.finalize(event, hook.Result{Decision: hook.DecisionAllow, Mode: "enforce"})
	if allow.Decision != hook.DecisionAllow || allow.Mode != "enforce" {
		t.Fatalf("finalize(allow) = %+v, want authoritative allow passed through", allow)
	}
}

func TestLifecycleRemoteDowngradesUnstampedDecisionsToObserve(t *testing.T) {
	t.Parallel()

	lifecycle := Lifecycle{Mode: "remote"}
	event := hook.Event{HookName: hook.HookPreToolUse}
	tests := []struct {
		name   string
		result hook.Result
	}{
		{name: "unstamped deny", result: hook.Result{Decision: hook.DecisionDeny, Reason: "would deny"}},
		{name: "observe stamped deny", result: hook.Result{Decision: hook.DecisionDeny, Mode: "observe", Reason: "would deny"}},
		{name: "enforce stamp without decision", result: hook.Result{Mode: "enforce"}},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			result := lifecycle.finalize(event, test.result)
			if result.Decision != hook.DecisionAllow || result.Mode != string(guardhookruntime.ModeObserve) {
				t.Fatalf("finalize() = %+v, want observe allow", result)
			}
		})
	}
}

func TestLifecycleRemoteNormalizesEnforceStampOnNonBlockingHook(t *testing.T) {
	t.Parallel()

	lifecycle := Lifecycle{Mode: "remote"}
	result := lifecycle.finalize(hook.Event{HookName: hook.HookPostToolUse}, hook.Result{Decision: hook.DecisionDeny, Mode: "enforce"})
	if result.Decision != hook.DecisionAllow || result.Mode != "enforce" {
		t.Fatalf("finalize() = %+v, want allow for non-blocking hook", result)
	}
}

func TestMain(m *testing.M) {
	// Keep the machine's own apps and CLIs out of every fixture's inventory.
	agentinventory.SystemAppDirs, agentinventory.SystemCLIDirs = nil, nil
	_ = os.Setenv("PATH", "/usr/bin:/bin")
	// Keep the unavailable-daemon tests fast; the restart wait is exercised
	// by TestLifecycleWaitsForDaemonRestartBeyondDecisionBudget.
	daemonRestartWait = 500 * time.Millisecond
	// No test here checks step-safety. Left on, the first daemon starts the
	// shared load of the embedded model; under -race each daemon then holds
	// its socket for the 30 s startup budget and the load keeps the CPU busy
	// long after, so the 2 s waits in the stream tests time out.
	// internal/guard/stepsafety tests the model.
	_ = os.Setenv("KONTEXT_STEP_SAFETY_SHADOW", "false")
	// Point the home at a temp dir and clear the agents' config dir
	// variables, so no test, nor any daemon a test starts, reads the
	// developer's agent configs, Claude Desktop records or Kontext state;
	// the guard server a daemon runs finds the records through the home. A
	// test that needs such files sets a home of its own.
	home, err := hermetic.MainHome()
	if err != nil {
		panic(err)
	}
	// Besides each agent's ConfigEnv, the agent scans follow these.
	dirVars := []string{"CLINE_DATA_DIR", "KIMI_SHARE_DIR", "OPENCLAW_HOME", "XDG_DATA_HOME"}
	for _, agent := range agentinventory.Catalog {
		if agent.ConfigEnv != "" {
			dirVars = append(dirVars, agent.ConfigEnv)
		}
	}
	// Start every test on a machine, wherever the suite itself runs. Inside a
	// session Claude hosts, these would name that session to every daemon and
	// device key here; a test of a hosted session sets them itself.
	dirVars = append(dirVars, claudeenv.Remote, claudeenv.Entrypoint, envClaudeAccount)
	for _, name := range dirVars {
		if err := os.Unsetenv(name); err != nil {
			panic(err)
		}
	}
	code := m.Run()
	_ = os.RemoveAll(home)
	os.Exit(code)
}

func TestLifecycleWaitsForDaemonRestartBeyondDecisionBudget(t *testing.T) {
	// This test must allow a restart beyond the complete (now one-second)
	// decision budget, unlike the short default used by unavailable tests.
	previousRestartWait := daemonRestartWait
	daemonRestartWait = preToolUseWait + time.Second
	t.Cleanup(func() { daemonRestartWait = previousRestartWait })
	socketPath := filepath.Join(hermetic.SocketDir(t), "kontext-managedobserve-restart.sock")
	t.Cleanup(func() { _ = os.Remove(socketPath) })
	done := make(chan struct{})
	lifecycle := Lifecycle{
		SocketPath: socketPath,
		Label:      DefaultLaunchdLabel,
		Mode:       "enforce",
		Kickstart: func(context.Context, string) error {
			go func() {
				// Longer than the complete decision budget, shorter than the
				// restart wait: a daemon coming back from a launchd reload.
				time.Sleep(preToolUseWait + 100*time.Millisecond)
				ln, err := net.Listen("unix", socketPath)
				if err != nil {
					return
				}
				t.Cleanup(func() { _ = ln.Close() })
				var answered sync.Once
				serveEach(ln, func(conn net.Conn) {
					var req localruntime.EvaluateRequest
					if localruntime.ReadMessage(conn, &req) != nil {
						return
					}
					_ = localruntime.WriteMessage(conn, localruntime.EvaluateResult{Decision: "allow", Allowed: true, Reason: "local Cedar policy decision", Mode: "enforce"})
					answered.Do(func() { close(done) })
				})
			}()
			return nil
		},
	}
	result := lifecycle.Process(context.Background(), hook.Event{HookName: hook.HookPreToolUse})
	if result.Decision != hook.DecisionAllow {
		t.Fatalf("result = %+v, want the restarted daemon's allow, not a fail-closed deny", result)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("restarted daemon did not receive the request")
	}
}

// A PostToolUse whose answer offers compaction asks the daemon a second time
// and carries back what it says. Without the offer (an older daemon, the
// switch off) or for any other event, no second call is made.
func TestLifecycleCompactsLargeOutputs(t *testing.T) {
	socketPath := filepath.Join(hermetic.SocketDir(t), "kontext-managedobserve-compaction.sock")
	t.Cleanup(func() { _ = os.Remove(socketPath) })
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	defer listener.Close()
	var compactions atomic.Int32
	replacement := json.RawMessage(`{"stdout":"short","stderr":""}`)
	go serveEach(listener, func(conn net.Conn) {
		var request localruntime.EvaluateRequest
		if localruntime.ReadMessage(conn, &request) != nil {
			return
		}
		if request.Type == localruntime.CompactRequestType {
			compactions.Add(1)
			_ = localruntime.WriteMessage(conn, localruntime.CompactResult{Type: "compact_result", UpdatedToolOutput: replacement})
			return
		}
		var response map[string]any
		_ = json.Unmarshal(request.ToolResponse, &response)
		offer := request.HookEvent == "PostToolUse" && response["stderr"] != "no offer"
		_ = localruntime.WriteMessage(conn, localruntime.EvaluateResult{Decision: "allow", Allowed: true, CompactToolOutput: offer})
	})

	lifecycle := Lifecycle{SocketPath: socketPath, Label: DefaultLaunchdLabel}
	large := strings.Repeat("output line\n", 300)
	event := hook.Event{Agent: "claude", HookName: hook.HookPostToolUse, ToolName: "Bash", ToolUseID: "toolu_1",
		ToolResponse: map[string]any{"stdout": large, "stderr": ""}}
	result := lifecycle.Process(context.Background(), event)
	if result.UpdatedToolOutput["stdout"] != "short" || compactions.Load() != 1 {
		t.Fatalf("result = %+v after %d compactions", result, compactions.Load())
	}

	codex := hook.Event{Agent: "codex", HookName: hook.HookPostToolUse, ToolName: "Bash", ToolUseID: "call_1",
		ToolResponse: map[string]any{"content": large}}
	if result := lifecycle.Process(context.Background(), codex); result.UpdatedToolOutput == nil || compactions.Load() != 2 {
		t.Fatalf("codex result = %+v after %d compactions", result, compactions.Load())
	}

	small := event
	small.ToolResponse = map[string]any{"stdout": "ok"}
	codeMode := codex
	codeMode.ToolUseID = "exec-0b3c"
	unoffered := event
	unoffered.ToolResponse = map[string]any{"stdout": large, "stderr": "no offer"}
	for _, other := range []hook.Event{small, codeMode, unoffered, {Agent: "claude", HookName: hook.HookPreToolUse, ToolName: "Bash"}} {
		if result := lifecycle.Process(context.Background(), other); result.UpdatedToolOutput != nil {
			t.Fatalf("%+v got %+v", other, result)
		}
	}
	if compactions.Load() != 2 {
		t.Fatalf("compactions = %d, want no more", compactions.Load())
	}
}

// A daemon that is not there leaves the output unchanged, quickly.
func TestLifecycleCompactionWithoutDaemonLeavesOutput(t *testing.T) {
	lifecycle := Lifecycle{SocketPath: filepath.Join(t.TempDir(), "missing.sock"), Label: DefaultLaunchdLabel,
		Kickstart: func(context.Context, string) error { return nil }}
	started := time.Now()
	result := lifecycle.Process(context.Background(), hook.Event{Agent: "claude", HookName: hook.HookPostToolUse, ToolName: "Bash",
		ToolResponse: map[string]any{"stdout": strings.Repeat("x", 4096)}})
	if result.UpdatedToolOutput != nil {
		t.Fatalf("result = %+v", result)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("took %v", elapsed)
	}
}

// serveEach is a fake daemon's accept loop: it hands every connection to
// handle in its own goroutine, as the daemon serves them, and closes it
// after. The hook's probe is a connection that sends nothing, and on Windows
// a read of one can hang, so no call may wait behind it; the deadline ends
// such a read before it outlives the test by much.
func serveEach(listener net.Listener, handle func(net.Conn)) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			handle(conn)
		}()
	}
}
