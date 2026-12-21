package managedobserve

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/kontext-security/kontext/internal/agentinventory"
	"github.com/kontext-security/kontext/internal/autostart"
	"github.com/kontext-security/kontext/internal/guard/risk"
	sqlitestore "github.com/kontext-security/kontext/internal/guard/store/sqlite"
	"github.com/kontext-security/kontext/internal/hermetic"
	"github.com/kontext-security/kontext/internal/installation"
	"github.com/kontext-security/kontext/internal/managedconfig"
	"github.com/kontext-security/kontext/internal/managedstream"
)

func TestDoctorHomebrewOutdated(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Homebrew doesn't run on Windows")
	}
	for _, name := range []string{"outdated", "up to date", "brew error", "brew missing", "not Homebrew", "untrusted tap"} {
		t.Run(name, func(t *testing.T) {
			env := newDoctorTestEnv(t)
			env.writeDaemonStatus(t, os.Getpid(), "1.2.3")
			stubHomebrewBuild(t)
			if name == "not Homebrew" || name == "untrusted tap" {
				homebrewBuild = func() bool { return false }
			}
			if name == "brew missing" {
				statPath = func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
			}
			calls := 0
			runCommand = func(_ context.Context, _ []string, _ string, args ...string) (string, error) {
				calls++
				// The trust check only reads; brew info never trusts a package.
				if args[0] == "info" {
					if !reflect.DeepEqual(args, []string{"info", "--json=v2", "--formula", homebrewFormula}) {
						t.Fatalf("trust check = %v", args)
					}
					if name == "untrusted tap" {
						return "Error: Refusing to load formula kontext-security/tap/kontext from untrusted tap kontext-security/tap.", errors.New("exit status 1")
					}
					return "{}", nil
				}
				if !reflect.DeepEqual(args, []string{"outdated", "--formula", "--json=v2", "kontext"}) {
					t.Fatalf("doctor must not update or upgrade: %v", args)
				}
				if name == "brew error" {
					return "", errors.New("brew failed")
				}
				if name == "up to date" {
					return `{"formulae":[],"casks":[]}`, nil
				}
				return `{"formulae":[{"name":"kontext","installed_versions":["1.2.3"],"current_version":"1.2.4"}],"casks":[]}`, nil
			}
			var out bytes.Buffer
			status, report := printStatus(&out, "1.2.3", env.options())
			warning := "kontext 1.2.3 is outdated; 1.2.4 is available. Run: brew upgrade kontext"
			wantWarning := name == "outdated"
			if got := strings.Contains(out.String(), "WARNING: "+warning); got != wantWarning {
				t.Fatalf("warning = %v, want %v:\n%s", got, wantWarning, out.String())
			}
			if got := strings.Contains(strings.Join(report.Warnings, "\n"), warning); got != wantWarning {
				t.Fatalf("report warnings = %v", report.Warnings)
			}
			want := map[string]string{
				"brew error":    "Homebrew update: unknown",
				"brew missing":  "auto-update: off (",
				"not Homebrew":  "auto-update: on (tap formula",
				"outdated":      "auto-update: off (homebrew-core",
				"untrusted tap": "WARNING: Homebrew does not trust kontext-security/tap/kontext, so it cannot update Kontext. Run: /opt/homebrew/bin/brew trust --formula kontext-security/tap/kontext",
			}[name]
			if !strings.Contains(out.String(), want) {
				t.Fatalf("missing %q:\n%s", want, out.String())
			}
			if (name == "brew error" || name == "brew missing") && !status.Healthy {
				t.Fatalf("brew failure made doctor unhealthy:\n%s", out.String())
			}
			// A tap build asks brew only whether it trusts the tap; its updater reports the rest.
			if name == "not Homebrew" && (calls != 1 || strings.Contains(out.String(), warning) || strings.Contains(out.String(), "brew trust")) {
				t.Fatalf("tap build: calls %d, output %s", calls, out.String())
			}
		})
	}
}

func TestPrintStatusReportsInstallationLoadError(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "managed.json")
	installationPath := filepath.Join(dir, "installation.json")

	writeTestManagedConfig(t, configPath)
	if err := os.WriteFile(installationPath, []byte(`{"installation_id":`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(managedconfig.EnvPath, configPath)
	t.Setenv(installation.EnvPath, installationPath)
	t.Setenv("KONTEXT_INSTALL_TOKEN", "test-install-token")

	var out bytes.Buffer
	PrintStatus(&out, "1.2.3")
	output := out.String()
	if !strings.Contains(output, "installation: ERROR") {
		t.Fatalf("PrintStatus() output = %q, want installation error", output)
	}
	if strings.Contains(output, "installation: not created yet") {
		t.Fatalf("PrintStatus() output = %q, must not hide invalid state as missing", output)
	}
	if strings.Contains(output, "\n  organization:") {
		t.Fatalf("PrintStatus() output = %q, must not print local organization", output)
	}
}

// A downgraded endpoint still loads, so the only thing standing between the
// operator and a silently wrong posture is this warning.
func TestPrintStatusWarnsOnUnsupportedConfigMode(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "managed.json")
	writeTestManagedConfig(t, configPath)
	config, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	degraded := strings.Replace(string(config), `"mode": "observe"`, `"mode": "some-future-posture"`, 1)
	if err := os.WriteFile(configPath, []byte(degraded), 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	status, report := Diagnose(&out, "1.2.3")
	output := out.String()
	if !strings.Contains(output, `WARNING: config requests mode "some-future-posture"`) {
		t.Fatalf("PrintStatus() output = %q, want unsupported mode warning", output)
	}
	// A consumer of doctor --json reads healthy: false here; the report has to
	// say why.
	if !strings.Contains(strings.Join(report.Warnings, "\n"), `config requests mode "some-future-posture"`) {
		t.Fatalf("report warnings = %v, want the unsupported mode warning", report.Warnings)
	}
	if strings.Contains(output, "config: ERROR") {
		t.Fatalf("PrintStatus() output = %q, an unsupported mode must not read as an unloadable config", output)
	}
	if status.Healthy {
		t.Fatal("PrintStatus() reported healthy while running a posture the operator did not choose")
	}
	// Reinstalling is the only fix; --fix must not offer a daemon restart that
	// cannot possibly help.
	if status.Repairable {
		t.Fatal("PrintStatus() reported a downgraded endpoint as repairable")
	}
}

// The complement: a healthy install must stay quiet, or the warning is noise.
func TestPrintStatusDoesNotWarnOnSupportedConfigMode(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "managed.json")
	writeTestManagedConfig(t, configPath)

	var out bytes.Buffer
	PrintStatus(&out, "1.2.3")
	if output := out.String(); strings.Contains(output, "config requests mode") {
		t.Fatalf("PrintStatus() output = %q, want no unsupported mode warning", output)
	}
}

// The identity check this whole breadcrumb exists for. Table-driven because the
// interesting behavior is entirely in which signal wins.
func TestDaemonSkew(t *testing.T) {
	const revisionA = "cac15fd669a7e4b0bfbdd78413d25fc0999e3a11"
	const revisionB = "f7be605aaaa1111bbbb2222cccc3333dddd4444e"

	for name, test := range map[string]struct {
		status            DaemonStatus
		installedVersion  string
		installedRevision string
		installedModified bool
		wantStale         bool
		wantContains      string
	}{
		"same revision is not skew even when versions differ": {
			// A rebuild of one source can be labeled twice. The source is what
			// matters, so this must stay quiet.
			status:            DaemonStatus{Version: "0.0.0-staging.20260730.9", Revision: revisionA},
			installedVersion:  "0.0.0-staging.20260731.15",
			installedRevision: revisionA,
			wantStale:         false,
		},
		"different revision is skew even when versions match": {
			// The case a version comparison cannot see: two builds sharing a
			// label. Date-stamped channels and "dev" both produce it.
			status:            DaemonStatus{Version: "dev", Revision: revisionA},
			installedVersion:  "dev",
			installedRevision: revisionB,
			wantStale:         true,
			wantContains:      "daemon is running build vdev cac15fd6 but vdev f7be605a is installed",
		},
		"falls back to version when the daemon predates the revision field": {
			status:            DaemonStatus{Version: "0.14.1"},
			installedVersion:  "0.16.0",
			installedRevision: revisionB,
			wantStale:         true,
			wantContains:      "daemon is running v0.14.1 but v0.16.0 is installed",
		},
		"unstamped installed binary still compares versions": {
			status:            DaemonStatus{Version: "0.14.1", Revision: revisionA},
			installedVersion:  "0.16.0",
			installedRevision: "",
			wantStale:         true,
			wantContains:      "daemon is running v0.14.1 but v0.16.0 is installed",
		},
		// Warning on a missing stamp would make the check unusable for anyone
		// building with -buildvcs=false.
		"no revisions and equal versions is not skew": {
			status:           DaemonStatus{Version: "0.16.0"},
			installedVersion: "0.16.0",
			wantStale:        false,
		},
		"dev builds with no stamps stay quiet": {
			status:           DaemonStatus{Version: "dev"},
			installedVersion: "dev",
			wantStale:        false,
		},
		// A dirty tree makes equality unprovable, not false. Warning here would
		// fire on every local build and leave `doctor --fix` unable to verify a
		// restart, so it stays quiet and the readout marks it "+modified".
		"same revision from modified trees is unproven, not skew": {
			status:            DaemonStatus{Version: "dev", Revision: revisionA, Modified: true},
			installedVersion:  "dev",
			installedRevision: revisionA,
			installedModified: true,
			wantStale:         false,
		},
		// Different revisions are still conclusive whatever the tree state, and
		// the message must show which side is not a clean build.
		"different revisions from modified trees are still skew": {
			status:            DaemonStatus{Version: "dev", Revision: revisionA, Modified: true},
			installedVersion:  "dev",
			installedRevision: revisionB,
			installedModified: true,
			wantStale:         true,
			wantContains:      "daemon is running build vdev cac15fd6+modified but vdev f7be605a+modified is installed",
		},
	} {
		t.Run(name, func(t *testing.T) {
			status := test.status
			reason, stale := daemonSkew(&status, test.installedVersion, test.installedRevision, test.installedModified)
			if stale != test.wantStale {
				t.Fatalf("daemonSkew() stale = %v, want %v (reason %q)", stale, test.wantStale, reason)
			}
			if test.wantContains != "" && !strings.Contains(reason, test.wantContains) {
				t.Fatalf("daemonSkew() reason = %q, want it to contain %q", reason, test.wantContains)
			}
		})
	}
}

func TestDescribeDaemonBuildIncludesRevisionWhenRecorded(t *testing.T) {
	withRevision := DaemonStatus{Version: "0.14.1", Revision: "cac15fd669a7e4b0bfbdd78413d25fc0999e3a11"}
	if got, want := describeDaemonBuild(&withRevision), "v0.14.1 cac15fd6"; got != want {
		t.Fatalf("describeDaemonBuild() = %q, want %q", got, want)
	}
	// A daemon built from a dirty tree must not read as an exact build: this is
	// the reader's only cue that comparing it to the installed binary is
	// approximate.
	modified := DaemonStatus{Version: "0.14.1", Revision: "cac15fd669a7e4b0bfbdd78413d25fc0999e3a11", Modified: true}
	if got, want := describeDaemonBuild(&modified), "v0.14.1 cac15fd6+modified"; got != want {
		t.Fatalf("describeDaemonBuild() = %q, want %q", got, want)
	}
	// Daemons started before the field existed must render exactly as before.
	legacy := DaemonStatus{Version: "0.14.1"}
	if got, want := describeDaemonBuild(&legacy), "v0.14.1"; got != want {
		t.Fatalf("describeDaemonBuild() = %q, want %q", got, want)
	}
}

func TestPrintStatusDaemonVersionMatch(t *testing.T) {
	env := newDoctorTestEnv(t)
	env.writeDaemonStatus(t, os.Getpid(), "1.2.3")

	var out bytes.Buffer
	status, _ := printStatus(&out, "1.2.3", env.options())

	output := out.String()
	if !status.Healthy || status.Repairable {
		t.Fatalf("status = %+v, want healthy and not repairable", status)
	}
	if !strings.Contains(output, "  daemon: running (v1.2.3, pid ") {
		t.Fatalf("output = %q, want daemon version and pid", output)
	}
	if strings.Contains(output, "WARNING: daemon is running") {
		t.Fatalf("output = %q, want no version warning", output)
	}
}

func TestPrintStatusDaemonVersionMismatch(t *testing.T) {
	env := newDoctorTestEnv(t)
	env.writeDaemonStatus(t, os.Getpid(), "1.2.2")

	var out bytes.Buffer
	status, _ := printStatus(&out, "1.2.3", env.options())

	output := out.String()
	if status.Healthy || status.Repairable != wantAutomaticDaemonRepair() {
		t.Fatalf("status = %+v, want unhealthy and repairable=%v", status, wantAutomaticDaemonRepair())
	}
	if !strings.Contains(output, "WARNING: daemon is running v1.2.2 but v1.2.3 is installed") {
		t.Fatalf("output = %q, want mismatch warning", output)
	}
}

func TestPrintStatusDaemonDevVersionDoesNotWarn(t *testing.T) {
	env := newDoctorTestEnv(t)
	env.writeDaemonStatus(t, os.Getpid(), "dev")

	var out bytes.Buffer
	status, _ := printStatus(&out, "1.2.3", env.options())

	output := out.String()
	if !status.Healthy || status.Repairable {
		t.Fatalf("status = %+v, want healthy and not repairable", status)
	}
	if strings.Contains(output, "WARNING: daemon is running") {
		t.Fatalf("output = %q, want no dev mismatch warning", output)
	}
}

func TestPrintStatusDaemonDeadPIDTreatedAsUnknownAndFixable(t *testing.T) {
	env := newDoctorTestEnv(t)
	env.writeDaemonStatus(t, deadPID(t), "1.2.2")

	var out bytes.Buffer
	status, _ := printStatus(&out, "1.2.3", env.options())

	output := out.String()
	if status.Healthy || status.Repairable != wantAutomaticDaemonRepair() {
		t.Fatalf("status = %+v, want unhealthy and repairable=%v", status, wantAutomaticDaemonRepair())
	}
	if !strings.Contains(output, "  daemon: running\n") {
		t.Fatalf("output = %q, want plain running line", output)
	}
	if strings.Contains(output, "pid ") {
		t.Fatalf("output = %q, want no dead-pid status details", output)
	}
	if !strings.Contains(output, "WARNING: daemon version is unknown") {
		t.Fatalf("output = %q, want unknown-version warning", output)
	}
}

// The hook only kickstarts the agent, which cannot revive one launchd has
// unloaded. Doctor must not promise the next session will start it then.
func TestPrintStatusDaemonDownReadoutFollowsLaunchdState(t *testing.T) {
	const restartPromise = "  daemon: not running (it starts with your next Claude Code session)\n"
	const unloaded = "  daemon: stopped (launchd has unloaded its agent, so your next Claude Code session will not start it; "
	selfServeRemedy := "restart it through its managing installation)"
	if wantAutomaticDaemonRepair() {
		selfServeRemedy = "run `launchctl bootstrap gui/"
	}
	for _, tc := range []struct {
		name   string
		scope  managedconfig.Scope
		loaded func() (bool, error)
		want   string
	}{
		{"loaded", managedconfig.ScopeUser, func() (bool, error) { return true, nil }, restartPromise},
		{"unknown", managedconfig.ScopeUser, func() (bool, error) { return false, errors.New("launchctl timed out") }, restartPromise},
		{"unloaded self-serve", managedconfig.ScopeUser, func() (bool, error) { return false, nil }, unloaded + selfServeRemedy},
		{"unloaded org-managed", managedconfig.ScopeSystem, func() (bool, error) { return false, nil }, unloaded + "restart it through its managing installation)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// launchd's states are read on macOS and Linux; Windows has its own
			// line (TestDoctorJudgesAWindowsUserInstallByItsSignInEntry).
			if runtimeGOOS == "windows" {
				runtimeGOOS = "linux"
				t.Cleanup(func() { runtimeGOOS = runtime.GOOS })
			}
			env := newDoctorTestEnv(t)
			opts := env.options()
			opts.Dial = func(string, string, time.Duration) (net.Conn, error) {
				return nil, syscall.ECONNREFUSED
			}
			opts.LoadConfig = env.loadConfig(tc.scope)
			opts.LaunchAgentLoaded = tc.loaded

			var out bytes.Buffer
			status, report := printStatus(&out, "1.2.3", opts)

			output := out.String()
			if !strings.Contains(output, tc.want) {
				t.Fatalf("output = %q, want %q", output, tc.want)
			}
			if tc.want != restartPromise && strings.Contains(output, restartPromise) {
				t.Fatalf("output = %q, must not promise a restart for an unloaded agent", output)
			}
			if status.Healthy || report.DaemonRunning {
				t.Fatalf("status = %+v, report.DaemonRunning = %v, want unhealthy and not running", status, report.DaemonRunning)
			}
		})
	}
}

func TestLaunchctlPrintMeansAbsent(t *testing.T) {
	for output, want := range map[string]bool{
		"Bad request.\nCould not find service \"security.kontext.managed-observe\" in domain for user gui: 501\n": true,
		"Service is not loaded.":         true,
		"No such service":                true,
		"Unrecognized target specifier.": false,
		"":                               false,
	} {
		if got := LaunchctlPrintMeansAbsent(output); got != want {
			t.Errorf("LaunchctlPrintMeansAbsent(%q) = %v, want %v", output, got, want)
		}
	}
}

func TestPIDAliveRejectsNonPositivePID(t *testing.T) {
	for _, pid := range []int{0, -1} {
		if pidAlive(pid) {
			t.Fatalf("pidAlive(%d) = true, want false", pid)
		}
	}
}

func TestPrintStatusDaemonWithoutBreadcrumbIsFixable(t *testing.T) {
	// A serving daemon that never wrote daemon-status.json predates the
	// breadcrumb feature — the first-upgrade case doctor --fix must handle.
	env := newDoctorTestEnv(t)

	var out bytes.Buffer
	status, _ := printStatus(&out, "1.2.3", env.options())

	output := out.String()
	if status.Healthy || status.Repairable != wantAutomaticDaemonRepair() {
		t.Fatalf("status = %+v, want unhealthy and repairable=%v", status, wantAutomaticDaemonRepair())
	}
	wantWarning := "WARNING: daemon version is unknown — it likely predates v1.2.3"
	if !wantAutomaticDaemonRepair() {
		wantWarning = "WARNING: daemon version is unknown — restart it through its managing installation"
	}
	// A user install on Windows has no managing installation: setup restarts it.
	if runtime.GOOS == "windows" {
		wantWarning = "WARNING: daemon version is unknown — run `kontext setup` to restart it"
	}
	if !strings.Contains(output, wantWarning) {
		t.Fatalf("output = %q, want warning %q", output, wantWarning)
	}
}

func TestPrintStatusDaemonWithoutBreadcrumbDevInstallDoesNotWarn(t *testing.T) {
	env := newDoctorTestEnv(t)

	var out bytes.Buffer
	status, _ := printStatus(&out, "dev", env.options())

	output := out.String()
	if !status.Healthy || status.Repairable {
		t.Fatalf("status = %+v, want healthy and not repairable", status)
	}
	if strings.Contains(output, "WARNING: daemon version is unknown") {
		t.Fatalf("output = %q, want no warning for dev install", output)
	}
}

func TestPrintStatusHeartbeatFreshAndExportUpToDate(t *testing.T) {
	env := newDoctorTestEnv(t)
	env.writeDaemonStatus(t, os.Getpid(), "1.2.3")
	cursor := env.seedLedger(t)
	if err := managedstream.SaveState(managedstream.DefaultStatePathForDB(env.dbPath), managedstream.State{
		UpdatedAfter:    &cursor.UpdatedAt,
		ActionID:        cursor.ActionID,
		LastHeartbeatAt: env.now.Add(-20 * time.Second).Format(time.RFC3339Nano),
	}); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	status, _ := printStatus(&out, "1.2.3", env.options())

	output := out.String()
	if !status.Healthy || status.Repairable {
		t.Fatalf("status = %+v, want healthy and not repairable", status)
	}
	if !strings.Contains(output, "  heartbeat: 20s ago") {
		t.Fatalf("output = %q, want fresh heartbeat", output)
	}
	if !strings.Contains(output, "  export: up to date (0 pending)") {
		t.Fatalf("output = %q, want export up to date", output)
	}
}

func TestDoctorOpenCodeDecision(t *testing.T) {
	hermetic.NotOnWindows(t, "ENG-1001", "OpenCode plugins aren't installed on Windows yet")
	env := newDoctorTestEnv(t)
	env.writeDaemonStatus(t, os.Getpid(), "1.2.3")
	var out bytes.Buffer
	printStatus(&out, "1.2.3", env.options())
	if strings.Contains(out.String(), "OpenCode last pre-tool decision") {
		t.Fatal("doctor reported an undiscovered agent")
	}
	if err := writeJSONBreadcrumb(AgentInventoryPath(env.dbPath), agentinventory.Inventory{
		ReportedAt: env.now.Format(time.RFC3339),
		Agents:     []agentinventory.Agent{{ID: "opencode", Wired: agentinventory.WiredYes}},
	}); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	status, _ := printStatus(&out, "1.2.3", env.options())
	if !status.Healthy || !strings.Contains(out.String(), "OpenCode last pre-tool decision: unknown") {
		t.Fatalf("expected a healthy install with no runtime evidence: %s", &out)
	}
	if _, err := os.Stat(env.dbPath); !os.IsNotExist(err) {
		t.Fatalf("doctor created a missing store: %v", err)
	}
	store, err := sqlitestore.OpenStore(env.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := store.SaveDecision(t.Context(), risk.HookEvent{
		Agent: "opencode", SessionID: "opencode-test", HookEventName: "PreToolUse", ToolName: "Read", ToolUseID: "call",
	}, risk.RiskDecision{Decision: risk.DecisionAllow}); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	printStatus(&out, "1.2.3", env.options())
	if !strings.Contains(out.String(), "OpenCode last pre-tool decision: allow at ") || !strings.Contains(out.String(), "Cedar mode disabled, verdict none") {
		t.Fatalf("missing recorded decision: %s", &out)
	}
}

func TestPrintStatusHeartbeatOldAndExportLagging(t *testing.T) {
	env := newDoctorTestEnv(t)
	env.writeDaemonStatus(t, os.Getpid(), "1.2.3")
	env.seedLedger(t)
	updatedAfter := time.Unix(0, 0).UTC()
	if err := managedstream.SaveState(managedstream.DefaultStatePathForDB(env.dbPath), managedstream.State{
		UpdatedAfter:    &updatedAfter,
		LastHeartbeatAt: env.now.Add(-6 * time.Minute).Format(time.RFC3339Nano),
	}); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	status, _ := printStatus(&out, "1.2.3", env.options())

	output := out.String()
	if status.Healthy || status.Repairable {
		t.Fatalf("status = %+v, want unhealthy and not repairable", status)
	}
	if !strings.Contains(output, "WARNING: last heartbeat was 6m0s ago") {
		t.Fatalf("output = %q, want old heartbeat warning", output)
	}
	if !strings.Contains(output, "WARNING: export lagging") || !strings.Contains(output, "events pending") {
		t.Fatalf("output = %q, want export lag warning", output)
	}
}

func TestPrintStatusExportPendingWithinThresholdReportsFacts(t *testing.T) {
	env := newDoctorTestEnv(t)
	env.writeDaemonStatus(t, os.Getpid(), "1.2.3")
	env.seedLedger(t)
	// Cursor a minute behind the just-seeded event: pending but not lagging.
	updatedAfter := time.Now().UTC().Add(-time.Minute)
	if err := managedstream.SaveState(managedstream.DefaultStatePathForDB(env.dbPath), managedstream.State{
		UpdatedAfter:    &updatedAfter,
		LastHeartbeatAt: env.now.Add(-20 * time.Second).Format(time.RFC3339Nano),
	}); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	printStatus(&out, "1.2.3", env.options())

	output := out.String()
	if !strings.Contains(output, "pending (cursor ") {
		t.Fatalf("output = %q, want pending facts line", output)
	}
	if strings.Contains(output, "export: up to date") {
		t.Fatalf("output = %q, want no up-to-date claim while rows are pending", output)
	}
	if strings.Contains(output, "WARNING: export lagging") {
		t.Fatalf("output = %q, want no lag warning under threshold", output)
	}
}

func TestWaitForDaemonRestartSucceeds(t *testing.T) {
	env := newDoctorTestEnv(t)
	env.writeDaemonStatus(t, os.Getpid(), "1.2.3")
	// Unix socket paths cap at 104 bytes on macOS; t.TempDir is too deep.
	socketDir := hermetic.SocketDir(t)
	socketPath := filepath.Join(socketDir, "kontext.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	t.Cleanup(func() { listener.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	status, err := WaitForDaemonRestart(ctx, env.dbPath, socketPath, "1.2.3")
	if err != nil {
		t.Fatalf("WaitForDaemonRestart() error = %v", err)
	}
	if status.Version != "1.2.3" || status.PID != os.Getpid() {
		t.Fatalf("status = %+v, want current pid on v1.2.3", status)
	}
}

func TestWaitForDaemonRestartTimesOutWithoutDaemon(t *testing.T) {
	env := newDoctorTestEnv(t)

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := WaitForDaemonRestart(ctx, env.dbPath, env.socketPath, "1.2.3"); err == nil {
		t.Fatal("WaitForDaemonRestart() error = nil, want timeout")
	}
}

// Config scope decides the org-managed callout, and it must come from the
// injected loader — not from whatever managed.json this Mac happens to have
// under /Library. Before doctorOptions.LoadConfig existed, a developer with the
// customer .pkg installed silently ran every doctor test at system scope and
// saw this warning flip them all red.
func TestPrintStatusOrgManagedWarningFollowsConfigScope(t *testing.T) {
	const orgManagedWarning = "WARNING: this Mac is organization-managed but a self-serve agent is also installed"

	// Everything except scope is healthy, so scope is the only thing that can
	// move Healthy.
	newHealthyEnv := func(t *testing.T) doctorTestEnv {
		t.Helper()
		env := newDoctorTestEnv(t)
		env.writeDaemonStatus(t, os.Getpid(), "1.2.3")
		cursor := env.seedLedger(t)
		if err := managedstream.SaveState(managedstream.DefaultStatePathForDB(env.dbPath), managedstream.State{
			UpdatedAfter:    &cursor.UpdatedAt,
			ActionID:        cursor.ActionID,
			LastHeartbeatAt: env.now.Add(-20 * time.Second).Format(time.RFC3339Nano),
		}); err != nil {
			t.Fatal(err)
		}
		return env
	}

	t.Run("user scope is a plain self-serve install", func(t *testing.T) {
		env := newHealthyEnv(t)

		var out bytes.Buffer
		status, _ := printStatus(&out, "1.2.3", env.options())

		output := out.String()
		if !status.Healthy || !status.SelfServe {
			t.Fatalf("status = %+v, want healthy and self-serve; output = %q", status, output)
		}
		if strings.Contains(output, orgManagedWarning) {
			t.Fatalf("output = %q, want no org-managed warning at user scope", output)
		}
	})

	t.Run("system scope plus a user agent is a conflict", func(t *testing.T) {
		env := newHealthyEnv(t)
		opts := env.options()
		opts.LoadConfig = env.loadConfig(managedconfig.ScopeSystem)

		var out bytes.Buffer
		status, _ := printStatus(&out, "1.2.3", opts)

		output := out.String()
		if status.Healthy || status.SelfServe {
			t.Fatalf("status = %+v, want unhealthy and not self-serve; output = %q", status, output)
		}
		if !strings.Contains(output, orgManagedWarning) {
			t.Fatalf("output = %q, want warning %q", output, orgManagedWarning)
		}
	})
}

type doctorTestEnv struct {
	dir        string
	dbPath     string
	socketPath string
	configPath string
	// daemonProgram is what this env's sign-in entry starts on Windows.
	daemonProgram string
	now           time.Time
}

func wantAutomaticDaemonRepair() bool {
	return runtime.GOOS == "darwin"
}

func newDoctorTestEnv(t *testing.T) doctorTestEnv {
	t.Helper()
	dir := t.TempDir()
	hermetic.SetHome(t, dir)
	configPath := filepath.Join(hermetic.StateDir(dir), "managed.json")
	installationPath := filepath.Join(dir, "installation.json")
	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestManagedConfig(t, configPath)
	t.Setenv(managedconfig.EnvPath, "")
	writeTestInstallation(t, installationPath)
	t.Setenv(installation.EnvPath, installationPath)
	if err := managedstream.SaveState(managedstream.DefaultStatePathForDB(filepath.Join(dir, "guard.db")), managedstream.State{
		LastHeartbeatAt: time.Date(2026, 7, 9, 11, 59, 40, 0, time.UTC).Format(time.RFC3339Nano),
	}); err != nil {
		t.Fatal(err)
	}
	daemonProgram := filepath.Join(dir, "kontextw.exe")
	if err := os.WriteFile(daemonProgram, nil, 0o700); err != nil {
		t.Fatal(err)
	}
	return doctorTestEnv{
		daemonProgram: daemonProgram,
		dir:           dir,
		dbPath:        filepath.Join(dir, "guard.db"),
		socketPath:    filepath.Join(dir, "kontext.sock"),
		configPath:    configPath,
		now:           time.Date(2026, 7, 9, 12, 0, 0, 0, time.UTC),
	}
}

// loadConfig reads this env's fixture at a caller-chosen scope. Tests must not
// go through managedconfig.ResolvePath: it prefers an existing system config,
// so on any Mac with a real pkg install the fixture would lose to
// /Library/Application Support/Kontext/managed.json.
func (e doctorTestEnv) loadConfig(scope managedconfig.Scope) func() (managedconfig.LoadedConfig, error) {
	return func() (managedconfig.LoadedConfig, error) {
		loaded, err := managedconfig.LoadFile(e.configPath)
		if err != nil {
			return managedconfig.LoadedConfig{}, err
		}
		loaded.Scope = scope
		return loaded, nil
	}
}

func (e doctorTestEnv) options() doctorOptions {
	return doctorOptions{
		DBPath:     e.dbPath,
		SocketPath: e.socketPath,
		Dial: func(string, string, time.Duration) (net.Conn, error) {
			client, server := net.Pipe()
			_ = server.Close()
			return client, nil
		},
		Now:                func() time.Time { return e.now },
		LaunchAgentPresent: func() bool { return true },
		LaunchAgentLoaded:  func() (bool, error) { return true, nil },
		AutostartEntry:     func() (string, error) { return autostart.Command(e.daemonProgram), nil },
		LoadConfig:         e.loadConfig(managedconfig.ScopeUser),
	}
}

func (e doctorTestEnv) writeDaemonStatus(t *testing.T, pid int, version string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(DaemonStatusPath(e.dbPath)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeJSONBreadcrumb(DaemonStatusPath(e.dbPath), DaemonStatus{
		Version: version,
		PID:     pid,
		// A daemon that has been up for an hour at the env's now, so its
		// heartbeat is judged as a running daemon's, not as one that has
		// just started.
		StartedAt: "2026-07-09T11:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}
}

func (e doctorTestEnv) seedLedger(t *testing.T) *sqlitestore.LedgerCursor {
	t.Helper()
	store, err := sqlitestore.OpenStore(e.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := store.SaveDecision(context.Background(), risk.HookEvent{
		SessionID:     "s1",
		HookEventName: "PreToolUse",
		ToolName:      "Read",
		ToolUseID:     "tool-1",
	}, risk.RiskDecision{
		Decision:   risk.DecisionAllow,
		Reason:     "ok",
		ReasonCode: "normal_tool_call",
		RiskEvent:  risk.RiskEvent{Type: risk.EventNormalToolCall},
	}); err != nil {
		t.Fatal(err)
	}
	batch, err := store.LedgerBatch(context.Background(), sqlitestore.LedgerExportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if batch.Cursor == nil {
		t.Fatal("LedgerBatch cursor = nil")
	}
	return batch.Cursor
}

func deadPID(t *testing.T) int {
	t.Helper()
	for pid := os.Getpid() + 100000; pid < os.Getpid()+101000; pid++ {
		if !pidAlive(pid) {
			return pid
		}
	}
	t.Fatal("could not find a dead pid")
	return 0
}

// After the user runs the brew trust command, doctor stops repeating the
// update check that failed before it; the next check runs within the hour.
func TestDoctorDropsAFixedTrustFailure(t *testing.T) {
	for _, tc := range []struct {
		name      string
		trusted   bool
		timeout   bool
		wantTrust int
	}{
		{name: "trusted since the failed check", trusted: true},
		{name: "still untrusted", wantTrust: 1},
		// A check that did not answer verified nothing: the saved failure stays.
		{name: "trust check timed out", timeout: true, wantTrust: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetUpdaterSeams(t)
			runtimeGOOS = "darwin"
			homebrewBuild = func() bool { return false }
			t.Setenv(envNoUpdateCheck, "")
			executablePath = func() (string, error) { return "/opt/homebrew/bin/kontext", nil }
			evalSymlinksPath = func(string) (string, error) { return "/opt/homebrew/Caskroom/kontext/1.17.0/kontext", nil }
			statPath = func(string) (os.FileInfo, error) { return fakeFileInfo{name: "brew"}, nil }
			state := filepath.Join(t.TempDir(), "update-check.json")
			updateStatePath = func() string { return state }
			install := homebrewInstall{brewPath: "/opt/homebrew/bin/brew", kind: "--cask"}
			if err := writeJSONBreadcrumb(state, UpdateState{CheckedAt: time.Now(), Source: "cask", Error: tapTrustError(install).Error()}); err != nil {
				t.Fatal(err)
			}
			runCommand = func(_ context.Context, _ []string, _ string, args ...string) (string, error) {
				switch {
				case tc.trusted:
					return "{}", nil
				case tc.timeout:
					return "", context.DeadlineExceeded
				}
				return "Error: Refusing to load cask kontext-security/tap/kontext from untrusted tap kontext-security/tap.", errors.New("exit status 1")
			}
			var out bytes.Buffer
			printAutoUpdate(&out, func(format string, args ...any) { fmt.Fprintf(&out, "WARNING: "+format+"\n", args...) })
			if got := strings.Count(out.String(), "brew trust --cask"); got != tc.wantTrust {
				t.Fatalf("brew trust lines = %d, want %d:\n%s", got, tc.wantTrust, out.String())
			}
		})
	}
}

// A user install on Windows is judged by its sign-in entry, not by a launch
// agent it cannot have: the entry has to be there and start a program that
// exists. A stopped daemon starts with the next Claude Code session or the
// next sign-in; a machine-wide install's is left to its logon task. An older
// daemon is restarted by `kontext setup`.
func TestDoctorJudgesAWindowsUserInstallByItsSignInEntry(t *testing.T) {
	program := filepath.Join(t.TempDir(), "kontextw.exe")
	if err := os.WriteFile(program, nil, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name        string
		entry       string
		err         error
		wantHealthy bool
		wantLine    string
	}{
		{name: "entry present", entry: autostart.Command(program), wantHealthy: true, wantLine: "sign-in entry: present"},
		{name: "entry missing", wantLine: "sign-in entry: missing"},
		{name: "entry names a program that is gone", entry: autostart.Command(program + ".old"), wantLine: "sign-in entry: starts a program that is not there"},
		{name: "entry written by hand", entry: program + " " + autostart.DaemonSubcommand, wantLine: "sign-in entry: not the one `kontext setup` writes"},
		{name: "entry unreadable", err: errors.New("access denied"), wantLine: "sign-in entry: could not be read (access denied)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetUpdaterSeams(t)
			runtimeGOOS = "windows"
			env := newDoctorTestEnv(t)
			env.writeDaemonStatus(t, os.Getpid(), "1.2.3")
			opts := env.options()
			opts.LaunchAgentPresent = func() bool { return false }
			opts.AutostartEntry = func() (string, error) { return tc.entry, tc.err }

			var out bytes.Buffer
			status, _ := printStatus(&out, "1.2.3", opts)
			if strings.Contains(out.String(), "launch agent") {
				t.Errorf("doctor speaks of a launch agent on Windows:\n%s", out.String())
			}
			if !strings.Contains(out.String(), tc.wantLine) {
				t.Errorf("output lacks %q:\n%s", tc.wantLine, out.String())
			}
			if status.Healthy != tc.wantHealthy {
				t.Errorf("healthy = %v, want %v:\n%s", status.Healthy, tc.wantHealthy, out.String())
			}
		})
	}

	windows := func(t *testing.T, scope managedconfig.Scope, entry string) (doctorTestEnv, doctorOptions) {
		resetUpdaterSeams(t)
		runtimeGOOS = "windows"
		env := newDoctorTestEnv(t)
		opts := env.options()
		opts.LoadConfig = env.loadConfig(scope)
		opts.AutostartEntry = func() (string, error) { return entry, nil }
		return env, opts
	}
	down := func(string, string, time.Duration) (net.Conn, error) { return nil, errors.New("nothing listens") }

	t.Run("daemon down", func(t *testing.T) {
		_, opts := windows(t, managedconfig.ScopeUser, autostart.Command(program))
		opts.Dial = down
		var out bytes.Buffer
		printStatus(&out, "1.2.3", opts)
		if !strings.Contains(out.String(), "daemon: not running (it starts with your next Claude Code session, or when you sign in)") {
			t.Errorf("the stopped daemon's line is wrong for Windows:\n%s", out.String())
		}
	})

	t.Run("daemon down, machine-wide install", func(t *testing.T) {
		_, opts := windows(t, managedconfig.ScopeSystem, "")
		opts.Dial = down
		var out bytes.Buffer
		printStatus(&out, "1.2.3", opts)
		if strings.Contains(out.String(), "next Claude Code session") || !strings.Contains(out.String(), "daemon: not running (the installer's logon task starts it)") {
			t.Errorf("the stopped daemon's line is wrong for a machine-wide install:\n%s", out.String())
		}
		if strings.Contains(out.String(), "sign-in entry") {
			t.Errorf("a machine-wide install without an entry speaks of one:\n%s", out.String())
		}
	})

	t.Run("an older daemon is restarted by setup", func(t *testing.T) {
		env, opts := windows(t, managedconfig.ScopeUser, autostart.Command(program))
		env.writeDaemonStatus(t, os.Getpid(), "1.2.2")
		var out bytes.Buffer
		status, _ := printStatus(&out, "1.2.3", opts)
		if !strings.Contains(out.String(), "run `kontext setup` to restart it") || strings.Contains(out.String(), "managing installation") {
			t.Errorf("the remedy for an older daemon is wrong:\n%s", out.String())
		}
		if status.Repairable {
			t.Error("doctor offers an automatic repair it does not have on Windows")
		}
	})

	t.Run("an entry left beside a machine-wide install", func(t *testing.T) {
		_, opts := windows(t, managedconfig.ScopeSystem, autostart.Command(program))
		var out bytes.Buffer
		status, _ := printStatus(&out, "1.2.3", opts)
		if !strings.Contains(out.String(), "a sign-in entry of your own setup is also there") || status.Healthy {
			t.Errorf("the leftover entry is not reported (healthy %v):\n%s", status.Healthy, out.String())
		}
	})
}

// A daemon that has just started is not judged by the heartbeat of the one
// before it: the record outlives the daemon, and after a stop of more than
// five minutes it read as a stalled daemon until the first beat of the new
// one. Once the grace is over, the record counts again.
func TestPrintHeartbeatGivesAFreshDaemonTimeForItsFirstBeat(t *testing.T) {
	now := time.Date(2026, 7, 9, 12, 0, 0, 0, time.UTC)
	at := func(ago time.Duration) string { return now.Add(-ago).Format(time.RFC3339Nano) }
	for _, tc := range []struct {
		name        string
		lastBeat    string
		daemonUp    time.Duration // how long the running daemon has been up; 0 = not known, negative = a start in the future
		wantOK      bool
		wantAge     bool
		wantLine    string
		wantWarning bool
	}{
		{name: "the beat of the daemon before, fourteen minutes old", lastBeat: at(14 * time.Minute), daemonUp: 21 * time.Second,
			wantOK: true, wantLine: "heartbeat: none yet from this daemon (it started 21s ago; the last one before it was 14m0s ago)"},
		{name: "no beat on record, fresh daemon", daemonUp: 5 * time.Second,
			wantOK: true, wantLine: "heartbeat: none yet (the daemon started 5s ago)"},
		{name: "its own first beat", lastBeat: at(10 * time.Second), daemonUp: 50 * time.Second,
			wantOK: true, wantAge: true, wantLine: "heartbeat: 10s ago"},
		{name: "the grace is over and still no beat of its own", lastBeat: at(14 * time.Minute), daemonUp: heartbeatGrace + time.Second,
			wantAge: true, wantLine: "heartbeat: 14m0s ago", wantWarning: true},
		{name: "the grace is over and never a beat", daemonUp: heartbeatGrace + time.Second,
			wantLine: "heartbeat: none recorded yet"},
		{name: "an old beat, daemon start not known", lastBeat: at(14 * time.Minute),
			wantAge: true, wantLine: "heartbeat: 14m0s ago", wantWarning: true},
		{name: "no beat, daemon start not known",
			wantLine: "heartbeat: none recorded yet"},
		{name: "a daemon start in the future, after a clock change", lastBeat: at(14 * time.Minute), daemonUp: -time.Minute,
			wantAge: true, wantLine: "heartbeat: 14m0s ago", wantWarning: true},
		{name: "a long-running daemon that stopped beating", lastBeat: at(6 * time.Minute), daemonUp: time.Hour,
			wantAge: true, wantLine: "heartbeat: 6m0s ago", wantWarning: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var started time.Time
			if tc.daemonUp != 0 {
				started = now.Add(-tc.daemonUp)
			}
			var out bytes.Buffer
			warned := false
			ok, age := printHeartbeat(&out, managedstream.State{LastHeartbeatAt: tc.lastBeat}, now, started, func(string, ...any) { warned = true })
			if ok != tc.wantOK || (age != nil) != tc.wantAge || warned != tc.wantWarning {
				t.Errorf("ok %v, age recorded %v, warned %v; want %v, %v, %v", ok, age != nil, warned, tc.wantOK, tc.wantAge, tc.wantWarning)
			}
			if !strings.Contains(out.String(), tc.wantLine) {
				t.Errorf("output %q lacks %q", out.String(), tc.wantLine)
			}
		})
	}
}

// The whole readout: a daemon restarted after a long stop is healthy at once.
func TestPrintStatusIsHealthyRightAfterADaemonRestart(t *testing.T) {
	env := newDoctorTestEnv(t)
	if err := os.MkdirAll(filepath.Dir(DaemonStatusPath(env.dbPath)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeJSONBreadcrumb(DaemonStatusPath(env.dbPath), DaemonStatus{
		Version: "1.2.3", PID: os.Getpid(), StartedAt: env.now.Add(-21 * time.Second).Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	cursor := env.seedLedger(t)
	if err := managedstream.SaveState(managedstream.DefaultStatePathForDB(env.dbPath), managedstream.State{
		UpdatedAfter:    &cursor.UpdatedAt,
		ActionID:        cursor.ActionID,
		LastHeartbeatAt: env.now.Add(-14 * time.Minute).Format(time.RFC3339Nano),
	}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	status, _ := printStatus(&out, "1.2.3", env.options())
	if !status.Healthy || strings.Contains(out.String(), "may be stalled") || !strings.Contains(out.String(), "heartbeat: none yet from this daemon") {
		t.Fatalf("healthy %v:\n%s", status.Healthy, out.String())
	}
}
