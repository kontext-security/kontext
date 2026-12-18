package managedobserve

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/kontext-security/kontext/internal/claudeenv"
	"github.com/kontext-security/kontext/internal/diagnostic"
	"github.com/kontext-security/kontext/internal/hermetic"
	"github.com/kontext-security/kontext/internal/hook"
	"github.com/kontext-security/kontext/internal/ledgerping"
	"github.com/kontext-security/kontext/internal/localruntime"
)

const (
	hostedAccount = "7c9e6679-7425-40de-944b-e07fc1f90ae7"
	// The vectors internal/deviceid pins for hostedAccount in org_acme.
	coworkCloudKey     = "dk_lfvaeyYg4NmmmgLUe75VE-qajetKw69G0gnob3IYQ70"
	claudeCodeCloudKey = "dk_f0BohbHGuoYAsVghG22sLoXuc1jBHB194fWlggtsc1Y"
	// What a Mac with testUUID derives in org_acme.
	machineKey = "dk_UGFHI3h-97Mpwk-odh5SGTOJwzLHaxCx_lW2QY5Vtzk"
)

// session gives the test the environment of a session Claude starts: the
// operating system its processes run on and what Claude names there. The home
// holds no Claude config, so only the environment can name an account.
func session(t *testing.T, goos, entrypoint, remote, account string) {
	t.Helper()
	previous := hostGOOS
	hostGOOS = goos
	t.Cleanup(func() { hostGOOS = previous })
	patientClaudeConfig(t)
	hermetic.Home(t)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv(claudeenv.Entrypoint, entrypoint)
	t.Setenv(claudeenv.Remote, remote)
	t.Setenv(envClaudeAccount, account)
	t.Setenv(envNoClaudeAccount, "")
}

// noHardware fails the test if the device key reads this machine's hardware
// id, and counts workspace pings, which answer for org_acme.
func noHardware(t *testing.T) *int {
	t.Helper()
	pings := 0
	stubDeviceKeyResolution(t,
		func(context.Context) (string, error) {
			t.Error("read the platform UUID in a hosted session, which has none")
			return "", errors.New("no ioreg in a hosted VM")
		},
		func(context.Context, *http.Client, string, string, string) (ledgerping.Response, error) {
			pings++
			return ledgerping.Response{OrganizationID: "org_acme"}, nil
		})
	return &pings
}

func resolveKey(source *deviceKeySource) string {
	return source.resolve(context.Background(), "https://api.test", "token", "ins_test", nil, diagnostic.Logger{})
}

// A session Claude hosts starts in a new VM every time, with a new
// installation id and no hardware id. Its key comes from who runs it and what
// kind of session it is, so the hosted API folds that person's earlier
// sessions of the kind into one Inventory row.
func TestHostedSessionDeviceKey(t *testing.T) {
	t.Run("a Cowork cloud task derives its key from the Claude account", func(t *testing.T) {
		pings := noHardware(t)
		session(t, "linux", "remote_cowork", "true", hostedAccount)

		source := &deviceKeySource{}
		if key := resolveKey(source); key != coworkCloudKey {
			t.Fatalf("resolve() = %q, want the pinned Cowork cloud vector %q", key, coworkCloudKey)
		}
		if again := resolveKey(source); again != coworkCloudKey {
			t.Fatalf("second resolve() = %q, want the cached key", again)
		}
		if *pings != 1 {
			t.Fatalf("workspace pings = %d, want the key cached after one", *pings)
		}
	})

	t.Run("the next task of the same person derives the same key", func(t *testing.T) {
		noHardware(t)
		session(t, "linux", "remote_cowork", "true", hostedAccount)
		first := resolveKey(&deviceKeySource{})
		// A new VM: a new daemon with nothing cached, and Claude may spell
		// the account in capitals.
		t.Setenv(envClaudeAccount, "7C9E6679-7425-40DE-944B-E07FC1F90AE7")
		if second := resolveKey(&deviceKeySource{}); second != first || second == "" {
			t.Fatalf("second task derived %q, first %q; the hosted API folds only equal keys", second, first)
		}
	})

	t.Run("each kind of hosted session has a key of its own", func(t *testing.T) {
		noHardware(t)
		keys := map[string]string{}
		for name, env := range map[string][2]string{
			"Cowork cloud":      {"remote_cowork", "true"},
			"Claude Code cloud": {"cli", "true"},
			"Cowork's local VM": {"local-agent", ""},
		} {
			session(t, "linux", env[0], env[1], hostedAccount)
			key := resolveKey(&deviceKeySource{})
			if key == "" {
				t.Fatalf("%s: no key", name)
			}
			for other, otherKey := range keys {
				if otherKey == key {
					t.Fatalf("%s and %s share the key %q, so one would remove the other's row", name, other, key)
				}
			}
			keys[name] = key
		}
		if keys["Claude Code cloud"] != claudeCodeCloudKey {
			t.Fatalf("Claude Code cloud key = %q, want the pinned vector %q", keys["Claude Code cloud"], claudeCodeCloudKey)
		}
	})

	t.Run("another person's task has another key", func(t *testing.T) {
		noHardware(t)
		session(t, "linux", "remote_cowork", "true", "0f8fad5b-d9cb-469f-a165-70867728950e")
		if key := resolveKey(&deviceKeySource{}); key == "" || key == coworkCloudKey {
			t.Fatalf("resolve() = %q, want a key that differs from the other person's", key)
		}
	})

	t.Run("a session that names no account sends no key, and asks nothing", func(t *testing.T) {
		pings := noHardware(t)
		session(t, "linux", "remote_cowork", "true", "")

		source := &deviceKeySource{}
		if key := resolveKey(source); key != "" {
			t.Fatalf("resolve() = %q, want no key without an account to derive it from", key)
		}
		if *pings != 0 {
			t.Fatalf("workspace pings = %d, want none with nothing to derive", *pings)
		}
		// Not cached as a failure: the key follows once the account is known.
		t.Setenv(envClaudeAccount, hostedAccount)
		if key := resolveKey(source); key != coworkCloudKey {
			t.Fatalf("resolve() once the account is known = %q, want %q", key, coworkCloudKey)
		}
	})

	t.Run("with account reporting off no key is derived from the account", func(t *testing.T) {
		pings := noHardware(t)
		session(t, "linux", "remote_cowork", "true", hostedAccount)
		t.Setenv(envNoClaudeAccount, "1")
		if key := resolveKey(&deviceKeySource{}); key != "" || *pings != 0 {
			t.Fatalf("resolve() = %q after %d pings, want neither under %s", key, *pings, envNoClaudeAccount)
		}
	})

	t.Run("retries after a failed workspace ping", func(t *testing.T) {
		pingErr := errors.New("cannot reach backend")
		stubDeviceKeyResolution(t,
			func(context.Context) (string, error) { return "", errors.New("no ioreg in a hosted VM") },
			func(context.Context, *http.Client, string, string, string) (ledgerping.Response, error) {
				return ledgerping.Response{OrganizationID: "org_acme"}, pingErr
			})
		session(t, "linux", "remote_cowork", "true", hostedAccount)

		source := &deviceKeySource{}
		if key := resolveKey(source); key != "" {
			t.Fatalf("resolve() = %q, want empty while the workspace is unreachable", key)
		}
		pingErr = nil
		if key := resolveKey(source); key != coworkCloudKey {
			t.Fatalf("resolve() after the network came up = %q, want %q", key, coworkCloudKey)
		}
	})

	t.Run("the kill switch reports nothing", func(t *testing.T) {
		noHardware(t)
		session(t, "linux", "remote_cowork", "true", hostedAccount)
		t.Setenv(envNoDeviceKey, "1")
		for _, source := range []*deviceKeySource{{}, {hooks: newHookKeyBox()}} {
			if key := resolveKey(source); key != "" {
				t.Fatalf("resolve() = %q, want empty under %s", key, envNoDeviceKey)
			}
		}
	})

	// K_dev must be a secret of the machine. An account id is sent to the
	// hosted API, so nothing derived from it may key the hook inventory.
	t.Run("derives no K_dev", func(t *testing.T) {
		noHardware(t)
		session(t, "linux", "remote_cowork", "true", hostedAccount)
		source := &deviceKeySource{hooks: newHookKeyBox()}
		if key := resolveKey(source); key != coworkCloudKey {
			t.Fatalf("resolve() = %q, want %q", key, coworkCloudKey)
		}
		if got := source.hooks.get(); len(got) != 0 {
			t.Fatalf("K_dev = %x, want none in a hosted session", got)
		}
		select {
		case <-source.hooks.ready:
			t.Fatal("K_dev box is ready with no key")
		default:
		}
	})
}

// On someone's own machine the key stays the hardware's, also when Claude
// names an account there and also inside Claude Desktop.
func TestAMachineKeepsItsHardwareKey(t *testing.T) {
	const testUUID = "0F3A45B2-1C4D-4E5F-8A9B-0C1D2E3F4A5B"
	for name, tc := range map[string]struct{ goos, entrypoint, remote string }{
		"a Mac running Claude Desktop":         {"darwin", "claude-desktop", ""},
		"a Mac in a terminal":                  {"darwin", "cli", ""},
		"a Linux machine in a terminal":        {"linux", "cli", ""},
		"a Mac whose session is marked remote": {"darwin", "cli", "true"},
		"a daemon started outside any session": {"darwin", "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			stubDeviceKeyResolution(t,
				func(context.Context) (string, error) { return testUUID, nil },
				func(context.Context, *http.Client, string, string, string) (ledgerping.Response, error) {
					return ledgerping.Response{OrganizationID: "org_acme"}, nil
				})
			session(t, tc.goos, tc.entrypoint, tc.remote, hostedAccount)
			source := &deviceKeySource{hooks: newHookKeyBox()}
			if key := resolveKey(source); key != machineKey {
				t.Fatalf("resolve() = %q, want the hardware's pinned vector %q", key, machineKey)
			}
			if len(source.hooks.get()) == 0 {
				t.Fatal("no K_dev on a machine")
			}
		})
	}
}

// hostedCloud is the hosted API as a session's daemon sees it: it answers
// the workspace ping, which the key's derivation needs, and keeps uploads.
type hostedCloud struct{ turnEndCloud }

func (c *hostedCloud) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == ledgerping.Path {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"organization_id":"org_acme"}`))
		return
	}
	c.turnEndCloud.ServeHTTP(w, r)
}

// The whole path with a real daemon, started the way a Cowork cloud task
// starts it: its uploads carry the key of the person's Cowork cloud tasks.
func TestAHostedSessionUploadsItsPersonsKey(t *testing.T) {
	session(t, "linux", "remote_cowork", "true", hostedAccount)

	cloud := &hostedCloud{turnEndCloud{enrolmentCloud: enrolmentCloud{alwaysEnrolled: true}}}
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
		event := hook.Event{SessionID: "hosted-session", Agent: "claude", HookName: name, CWD: "/home/claude"}
		if name != hook.HookStop {
			event.ToolName, event.ToolUseID = "Read", "hosted-call-1"
		}
		if _, err := client.Process(context.Background(), event); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}

	key := []byte(`"device_key":"` + coworkCloudKey + `"`)
	account := []byte(`"claude_account_id":"` + hostedAccount + `"`)
	deadline := time.Now().Add(10 * time.Second)
	for {
		cloud.mu.Lock()
		var carried bool
		for _, body := range cloud.uploads {
			carried = carried || bytes.Contains(body, key) && bytes.Contains(body, account)
		}
		cloud.mu.Unlock()
		if carried {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no upload carried %s beside %s", key, account)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
