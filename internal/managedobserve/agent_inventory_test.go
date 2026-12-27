package managedobserve

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/kontext-security/kontext/internal/agentinventory"
	"github.com/kontext-security/kontext/internal/antigravitymanaged"
	"github.com/kontext-security/kontext/internal/codexmanaged"
	"github.com/kontext-security/kontext/internal/cursormanaged"
	"github.com/kontext-security/kontext/internal/guard/store/sqlite"
	"github.com/kontext-security/kontext/internal/hermetic"
	"github.com/kontext-security/kontext/internal/managedconfig"
	"github.com/kontext-security/kontext/internal/opencodemanaged"
	"github.com/kontext-security/kontext/internal/privacyfolder"
)

func TestAgentInventoryRefresh(t *testing.T) {
	home := t.TempDir()
	hermetic.SetHome(t, home)
	for _, d := range agentinventory.Catalog {
		if d.ConfigEnv != "" {
			t.Setenv(d.ConfigEnv, "")
		}
	}
	t.Setenv("OPENCLAW_HOME", "")
	t.Setenv("KONTEXT_AGENT_INVENTORY_INTERVAL", "20ms")
	if err := os.Mkdir(filepath.Join(home, ".cursor"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".cursor", "mcp.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	holder := &agentInventoryHolder{}
	if _, ok := holder.Fact(); ok {
		t.Fatal("fact before scan")
	}
	ready, done := make(chan struct{}), make(chan struct{})
	dbPath := filepath.Join(home, "guard.db")
	go func() { defer close(done); holder.run(ctx, DaemonOptions{}, dbPath, ready) }()
	t.Cleanup(func() { cancel(); <-done })
	select {
	case <-ready:
	case <-time.After(time.Second):
		t.Fatal("initial scan did not finish")
	}
	inv, ok := holder.Fact()
	if !ok || len(inv.Agents) != 1 || inv.Agents[0].ID != "cursor" {
		t.Fatalf("initial fact=%+v, %t", inv, ok)
	}
	if err := os.RemoveAll(filepath.Join(home, ".cursor")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		current, _ := holder.Fact()
		if len(current.Agents) == 0 {
			if len(inv.Agents) != 1 {
				t.Fatal("refresh mutated earlier fact")
			}
			if saved := LoadAgentInventory(dbPath); saved == nil || len(saved.Agents) != 0 {
				t.Fatalf("breadcrumb=%+v", saved)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("inventory did not refresh")
}

func TestAgentWiring(t *testing.T) {
	home := t.TempDir()
	hermetic.SetHome(t, home)
	previousDropIn, previousFile := managedSettingsDropInPath, managedSettingsFilePath
	managedSettingsDropInPath, managedSettingsFilePath = filepath.Join(home, "missing-dropin"), filepath.Join(home, "missing-file")
	t.Cleanup(func() { managedSettingsDropInPath, managedSettingsFilePath = previousDropIn, previousFile })
	evaluators := agentWiring(codexmanaged.InstallationPaths{SystemHooks: filepath.Join(home, "system-hooks.json"), UserHooks: filepath.Join(home, ".codex/hooks.json")}, nil, managedconfig.ScopeSystem)
	for _, id := range []string{"claude_code", "claude_cowork", "codex"} {
		if got := evaluators[id](); got != agentinventory.WiredNo {
			t.Fatalf("%s=%s", id, got)
		}
	}
	if err := os.WriteFile(managedSettingsFilePath, []byte(`{"hooks": {}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// A read failure is unknown, shared by both Claude variants.
	if err := os.Mkdir(managedSettingsDropInPath, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"claude_code", "claude_cowork"} {
		if got := evaluators[id](); got != agentinventory.WiredError {
			t.Fatalf("%s=%s", id, got)
		}
	}
	path, err := codexmanaged.UserHooksPath()
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		data []byte
		want agentinventory.Wired
	}{
		{[]byte(`{`), agentinventory.WiredError},
		{[]byte(`{"hooks":{}}`), agentinventory.WiredNo},
		{mustCodexHooks(t), agentinventory.WiredYes},
	} {
		if err := os.WriteFile(path, tt.data, 0o600); err != nil {
			t.Fatal(err)
		}
		if got := evaluators["codex"](); got != tt.want {
			t.Fatalf("codex=%s,want %s", got, tt.want)
		}
	}
}

func TestAgentWiringRecognizesSystemCodexHooks(t *testing.T) {
	dir := t.TempDir()
	paths := codexmanaged.InstallationPaths{SystemHooks: filepath.Join(dir, "system.json"), UserHooks: filepath.Join(dir, "user.json")}
	if err := os.WriteFile(paths.SystemHooks, mustCodexHooks(t), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.UserHooks, []byte(`{"hooks":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if got := agentWiring(paths, nil, managedconfig.ScopeSystem)["codex"](); got != agentinventory.WiredYes {
		t.Fatalf("wired=%s", got)
	}
	if err := os.Remove(paths.SystemHooks); err != nil {
		t.Fatal(err)
	}
	if got := agentWiring(paths, nil, managedconfig.ScopeSystem)["codex"](); got != agentinventory.WiredNo {
		t.Fatalf("wired=%s", got)
	}
}

// codexHookBinary names Kontext's CLI as Codex's hooks name it on the OS the
// tests run on: on Windows the hooks are written for PowerShell and start
// kontext.exe, so the fixtures test the form a Windows machine has.
func codexHookBinary(path string) string {
	if codexmanaged.PowerShellForm {
		return path + ".exe"
	}
	return path
}

func mustCodexHooks(t *testing.T) []byte {
	t.Helper()
	data, err := json.Marshal(codexmanaged.Template(codexHookBinary("/opt/homebrew/bin/kontext")))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestDoctorReadsInventoryWithoutScanning(t *testing.T) {
	e := newDoctorTestEnv(t)
	if err := os.Mkdir(filepath.Join(e.dir, ".cursor"), 0o700); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	_, report := printStatus(&out, "dev", e.options())
	if report.Agents != nil || !strings.Contains(out.String(), "agents: not scanned yet") {
		t.Fatalf("report=%+v, text=%s", report.Agents, &out)
	}
	inv := agentinventory.Inventory{Agents: []agentinventory.Agent{{ID: "cursor", ConfigPath: "~/.cursor", Wired: agentinventory.WiredUnsupported}}, ReportedAt: e.now.Add(-4 * time.Minute).Format(time.RFC3339), Incomplete: true}
	if err := writeJSONBreadcrumb(AgentInventoryPath(e.dbPath), inv); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	_, report = printStatus(&out, "dev", e.options())
	if report.Agents == nil || len(report.Agents.Agents) != 1 || !strings.Contains(out.String(), "Cursor (unsupported)") || !strings.Contains(out.String(), "(incomplete)") {
		t.Fatalf("report=%+v, text=%s", report.Agents, &out)
	}
	if err := os.WriteFile(AgentInventoryPath(e.dbPath), []byte(`{`), 0o600); err != nil {
		t.Fatal(err)
	}
	if LoadAgentInventory(e.dbPath) != nil {
		t.Fatal("corrupt breadcrumb must be absent")
	}
}

func TestCoworkInventoryUsesLatestSessionPlacement(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	hermetic.SetHome(t, home)
	for _, d := range agentinventory.Catalog {
		if d.ConfigEnv != "" {
			t.Setenv(d.ConfigEnv, "")
		}
	}
	t.Setenv("OPENCLAW_HOME", "")
	sidecarDir := filepath.Join(home, "Library/Application Support/Claude/local-agent-mode-sessions/account-fixture/org-fixture")
	if err := os.MkdirAll(sidecarDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeSidecar := func(name string, createdAt int64, hostLoopMode bool) {
		t.Helper()
		data, err := json.Marshal(map[string]any{
			"createdAt": createdAt, "lastActivityAt": createdAt,
			"hostLoopMode": hostLoopMode, "cliSessionId": "host-hook",
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sidecarDir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	createdAt := time.Now().UnixMilli()
	writeSidecar("local_vm.json", createdAt, false)
	dbPath := filepath.Join(home, "guard.db")
	store, err := sqlite.OpenStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx, cancel := context.WithCancel(context.Background())
	holder := &agentInventoryHolder{}
	ready, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		holder.run(ctx, DaemonOptions{AgentInventoryInterval: 20 * time.Millisecond}, dbPath, ready)
	}()
	defer func() { cancel(); <-done }()
	select {
	case <-ready:
	case <-time.After(2 * time.Second):
		t.Fatal("initial scan did not finish")
	}
	inv, _ := holder.Fact()
	if len(inv.Agents) != 1 || inv.Agents[0].Sandboxed == nil || !*inv.Agents[0].Sandboxed {
		t.Fatalf("VM sidecar: %+v", inv)
	}
	// isCoworkHookContext emits "cowork"; the store canonicalizes it while the
	// sidecar keeps the same session ID.
	if _, err := store.EnsureObservedSession(ctx, "host-hook", "cowork", "/tmp"); err != nil {
		t.Fatal(err)
	}
	writeSidecar("local_host.json", createdAt+1, true)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		inv, _ := holder.Fact()
		if len(inv.Agents) == 1 && inv.Agents[0].Sandboxed != nil && !*inv.Agents[0].Sandboxed {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("newer host sidecar did not override the VM sidecar")
}

func TestAgentWiringCodexLayers(t *testing.T) {
	valid := mustCodexHooks(t)
	other, err := codexmanaged.TemplateJSON(codexHookBinary("/Applications/Kontext/runtime/bin/kontext"))
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := codexmanaged.TemplateJSON("/enterprise/other-agent")
	if err != nil {
		t.Fatal(err)
	}
	// Self-serve leaves out of the user file what the machine-wide one covers.
	split := func(event string) (system, user []byte) {
		machine := codexmanaged.Template(codexHookBinary("/opt/homebrew/bin/kontext"))
		rest := codexmanaged.Settings{Hooks: map[string][]codexmanaged.MatcherGroup{event: machine.Hooks[event]}}
		delete(machine.Hooks, event)
		system, _ = json.Marshal(machine)
		user, _ = json.Marshal(rest)
		return system, user
	}
	partialSystem, promptOnly := split("UserPromptSubmit")
	// A broken Kontext hook leaves its file's other hooks running: here Stop
	// runs session-start, and PreToolUse names another binary.
	flawed := codexmanaged.Template(codexHookBinary("/opt/homebrew/bin/kontext"))
	flawed.Hooks["Stop"] = flawed.Hooks["SessionStart"]
	flawed.Hooks["PreToolUse"] = codexmanaged.Template(codexHookBinary("/Applications/Kontext/runtime/bin/kontext")).Hooks["PreToolUse"]
	flawedSystem, _ := json.Marshal(flawed)
	_, stopOnly := split("Stop")
	for _, tc := range []struct {
		name         string
		system, user []byte
		want         agentinventory.Wired
	}{
		{"split across both", partialSystem, promptOnly, agentinventory.WiredYes},
		{"partial system only", partialSystem, nil, agentinventory.WiredNo},
		{"partial system with foreign user", partialSystem, foreign, agentinventory.WiredNo},
		{"system with a broken hook, its event in user", flawedSystem, stopOnly, agentinventory.WiredYes},
		{"system with a broken hook only", flawedSystem, nil, agentinventory.WiredNo},
		{"system only", valid, nil, agentinventory.WiredYes},
		{"user only", nil, valid, agentinventory.WiredYes},
		{"both same", valid, valid, agentinventory.WiredYes},
		{"both different", valid, other, agentinventory.WiredYes},
		{"foreign system with valid user", foreign, valid, agentinventory.WiredYes},
		{"valid system with foreign user", valid, foreign, agentinventory.WiredYes},
		{"malformed system with valid user", []byte(`{`), valid, agentinventory.WiredYes},
		{"valid system with malformed user", valid, []byte(`{`), agentinventory.WiredYes},
		{"foreign only", foreign, nil, agentinventory.WiredNo},
		{"both foreign", foreign, foreign, agentinventory.WiredNo},
		{"malformed only", nil, []byte(`{`), agentinventory.WiredError},
		{"neither", nil, nil, agentinventory.WiredNo},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			paths := codexmanaged.InstallationPaths{SystemHooks: filepath.Join(dir, "system.json"), UserHooks: filepath.Join(dir, "user.json")}
			for path, raw := range map[string][]byte{paths.SystemHooks: tc.system, paths.UserHooks: tc.user} {
				if raw != nil {
					if err := os.WriteFile(path, raw, 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			if got := agentWiring(paths, nil, managedconfig.ScopeSystem)["codex"](); got != tc.want {
				t.Fatalf("wired=%s, want %s", got, tc.want)
			}
		})
	}
}

// The background scan never stats a hook binary in a privacy-guarded folder.
func TestCursorWiredSkipsGuardedBinaries(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the macOS privacy-folder guard does not read Windows paths")
	}
	enabled := privacyfolder.Enabled
	privacyfolder.Enabled = true
	t.Cleanup(func() { privacyfolder.Enabled = enabled })
	home := t.TempDir()
	hermetic.SetHome(t, home)
	swapCursorSystemHooks(t, filepath.Join(home, "missing", "hooks.json"))
	settings := map[string]any{}
	if err := cursormanaged.MergeManagedHooks(settings, filepath.Join(home, "Downloads", "kontext")); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(settings)
	if err := os.MkdirAll(filepath.Join(home, ".cursor"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".cursor", "hooks.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := cursorWired(managedconfig.ScopeUser); got != agentinventory.WiredError {
		t.Fatalf("cursorWired = %v, want %v for a binary in ~/Downloads", got, agentinventory.WiredError)
	}
}

// A complete machine-wide Cursor set wires Cursor whatever the user's file holds.
func TestCursorWiredCompleteMachineSetIgnoresUserFile(t *testing.T) {
	hermetic.NotOnWindows(t, "ENG-1001", "Cursor's and Antigravity's hooks aren't written on Windows yet")
	home := t.TempDir()
	hermetic.SetHome(t, home)
	binary := filepath.Join(home, "bin", "kontext")
	if err := os.MkdirAll(filepath.Dir(binary), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binary, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	machine := map[string]any{}
	if err := cursormanaged.MergeManagedHooks(machine, binary); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(machine)
	system := filepath.Join(home, "system", "hooks.json")
	if err := os.MkdirAll(filepath.Dir(system), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(system, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	swapCursorSystemHooks(t, system)
	if err := os.MkdirAll(filepath.Join(home, ".cursor"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".cursor", "hooks.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := cursorWired(managedconfig.ScopeUser); got != agentinventory.WiredYes {
		t.Fatalf("cursorWired = %v, want %v", got, agentinventory.WiredYes)
	}
}

func swapCursorSystemHooks(t *testing.T, path string) {
	t.Helper()
	previous := cursorSystemHooksPath
	cursorSystemHooksPath = path
	t.Cleanup(func() { cursorSystemHooksPath = previous })
}

func TestOpenCodeWiringExport(t *testing.T) {
	for _, tc := range []struct {
		flag string
		want agentinventory.Wired
	}{{"", agentinventory.WiredUnsupported}, {"1", agentinventory.WiredNo}} {
		t.Run(string(tc.want), func(t *testing.T) {
			t.Setenv("KONTEXT_OPENCODE_EXPORTS", tc.flag)
			checkOpenCodeWiringExport(t, tc.want)
		})
	}
}

func checkOpenCodeWiringExport(t *testing.T, want agentinventory.Wired) {
	t.Helper()
	hermetic.NotOnWindows(t, "ENG-1001", "OpenCode plugins aren't installed on Windows yet")
	home := hermetic.Home(t)
	for _, d := range agentinventory.Catalog {
		if d.ConfigEnv != "" {
			t.Setenv(d.ConfigEnv, "")
		}
	}
	t.Setenv("OPENCLAW_HOME", "")
	dir := filepath.Join(home, ".config", "opencode")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "opencode.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	holder := &agentInventoryHolder{}
	dbPath := filepath.Join(home, "guard.db")
	ready, done := make(chan struct{}), make(chan struct{})
	go func() { defer close(done); holder.run(ctx, DaemonOptions{}, dbPath, ready) }()
	t.Cleanup(func() { cancel(); <-done })
	select {
	case <-ready:
	case <-time.After(10 * time.Second):
		t.Fatal("initial scan did not finish")
	}
	local := LoadAgentInventory(dbPath)
	if local == nil || len(local.Agents) != 1 || local.Agents[0].ID != "opencode" || local.Agents[0].Wired != agentinventory.WiredNo {
		t.Fatalf("local inventory = %+v", local)
	}
	remote, ok := holder.Fact()
	if !ok || len(remote.Agents) != 1 || remote.Agents[0].ID != "opencode" || remote.Agents[0].Wired != want {
		t.Fatalf("upload inventory = %+v", remote)
	}
}

func TestOpenCodeWired(t *testing.T) {
	hermetic.NotOnWindows(t, "ENG-1001", "OpenCode plugins aren't installed on Windows yet")
	home := hermetic.Home(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	path := opencodemanaged.UserHooksPath(home)
	if got := openCodeWired(); got != agentinventory.WiredNo {
		t.Fatalf("no file = %s", got)
	}
	binary := hermetic.KontextBinary(t, t.TempDir())
	raw, err := opencodemanaged.Template(binary)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, scope := range []managedconfig.Scope{managedconfig.ScopeUser, managedconfig.ScopeSystem} {
		if got := AgentWiring(scope)["opencode"](); got != agentinventory.WiredYes {
			t.Fatalf("%s installed = %s", scope, got)
		}
	}
	if err := os.Remove(binary); err != nil {
		t.Fatal(err)
	}
	if got := openCodeWired(); got != agentinventory.WiredError {
		t.Fatalf("deleted binary = %s", got)
	}
	if err := os.WriteFile(path, []byte("my own plugin"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := openCodeWired(); got != agentinventory.WiredNo {
		t.Fatalf("foreign plugin = %s", got)
	}
}

// Antigravity's hooks live only in the user's home, at every scope. Ways this can
// misreport, each pinned below: a hook switched off in the app's settings counts
// as wired; a hook naming a deleted binary counts as wired, though it now passes
// every call unrecorded; an unreadable file counts as simply absent.
func TestAntigravityWired(t *testing.T) {
	hermetic.NotOnWindows(t, "ENG-1001", "Cursor's and Antigravity's hooks aren't written on Windows yet")
	home := hermetic.Home(t)
	path := antigravitymanaged.UserHooksPath(home)
	if got := antigravityWired(); got != agentinventory.WiredNo {
		t.Fatalf("no file = %s", got)
	}
	binary := filepath.Join(home, "bin", "kontext")
	if err := os.MkdirAll(filepath.Dir(binary), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binary, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(settings map[string]any) {
		t.Helper()
		raw, err := json.Marshal(settings)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	settings := map[string]any{}
	if err := antigravitymanaged.MergeManagedHooks(settings, binary); err != nil {
		t.Fatal(err)
	}
	write(settings)
	if got := antigravityWired(); got != agentinventory.WiredYes {
		t.Fatalf("installed = %s", got)
	}
	settings[antigravitymanaged.HookName].(map[string]any)["enabled"] = false
	write(settings)
	if got := antigravityWired(); got != agentinventory.WiredNo {
		t.Fatalf("switched off = %s", got)
	}
	delete(settings[antigravitymanaged.HookName].(map[string]any), "enabled")
	write(settings)
	if err := os.Remove(binary); err != nil {
		t.Fatal(err)
	}
	if got := antigravityWired(); got != agentinventory.WiredError {
		t.Fatalf("deleted binary = %s", got)
	}
	if err := os.WriteFile(path, []byte("not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := antigravityWired(); got != agentinventory.WiredError {
		t.Fatalf("malformed = %s", got)
	}
}
