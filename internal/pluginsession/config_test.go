package pluginsession

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/kontext-security/kontext/internal/managedconfig"
	"github.com/kontext-security/kontext/internal/setup"
)

func settingsOf(values map[string]string) Settings {
	return LoadSettings("", func(key string) string { return values[key] })
}

func TestTheDefaultAPIIsTheOneSetupUses(t *testing.T) {
	if got := settingsOf(nil).CloudURL(); got != setup.DefaultCloudURL {
		t.Fatalf("default cloud URL = %q, setup uses %q", got, setup.DefaultCloudURL)
	}
}

func TestResolveEmail(t *testing.T) {
	home := t.TempDir()
	writeFile(t, filepath.Join(home, ".claude.json"), `{"oauthAccount": {"emailAddress": "From.Config@Example.com"}}`)
	for name, tc := range map[string]struct {
		env        map[string]string
		home       string
		want, from string
	}{
		"the plugin's own setting first":      {env: map[string]string{"KONTEXT_USER_EMAIL": "set@example.com", "CLAUDE_CODE_USER_EMAIL": "claude@example.com"}, home: home, want: "set@example.com", from: "KONTEXT_USER_EMAIL"},
		"then what Claude says":               {env: map[string]string{"CLAUDE_CODE_USER_EMAIL": " claude@example.com "}, home: home, want: "claude@example.com", from: "CLAUDE_CODE_USER_EMAIL"},
		"then Claude's config file":           {home: home, want: "From.Config@Example.com", from: ".claude.json"},
		"something that is not an address":    {env: map[string]string{"CLAUDE_CODE_USER_EMAIL": "not-an-address"}, home: home, want: "From.Config@Example.com", from: ".claude.json"},
		"a Cowork cloud task, which has none": {home: t.TempDir(), from: "none"},
	} {
		t.Run(name, func(t *testing.T) {
			got, from := ResolveEmail(settingsOf(tc.env), func(key string) string { return tc.env[key] }, tc.home)
			if got != tc.want || from != tc.from {
				t.Fatalf("ResolveEmail() = %q from %q, want %q from %q", got, from, tc.want, tc.from)
			}
		})
	}
}

// The config dir Claude was pointed at is where its config file is.
func TestResolveEmailFollowsClaudesConfigDir(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, ".claude.json"), `{"oauthAccount": {"emailAddress": "moved@example.com"}}`)
	env := map[string]string{"CLAUDE_CONFIG_DIR": dir}
	got, _ := ResolveEmail(settingsOf(nil), func(key string) string { return env[key] }, t.TempDir())
	if got != "moved@example.com" {
		t.Fatalf("ResolveEmail() = %q, want the address in CLAUDE_CONFIG_DIR", got)
	}
}

func TestDeviceLabel(t *testing.T) {
	const account = "0f8fad5b-d9cb-469f-a165-70867728950e"
	for name, tc := range map[string]struct {
		env  map[string]string
		want string
	}{
		"the session kind and the account":     {env: map[string]string{"CLAUDE_CODE_ACCOUNT_UUID": account}, want: "cowork-cloud " + account},
		"an account in capitals":               {env: map[string]string{"CLAUDE_CODE_ACCOUNT_UUID": "0F8FAD5B-D9CB-469F-A165-70867728950E"}, want: "cowork-cloud " + account},
		"no account":                           {want: "cowork-cloud"},
		"an account that is not an account id": {env: map[string]string{"CLAUDE_CODE_ACCOUNT_UUID": "someone@example.com"}, want: "cowork-cloud"},
		"a label the zip sets":                 {env: map[string]string{"KONTEXT_DEVICE_LABEL": "build box", "CLAUDE_CODE_ACCOUNT_UUID": account}, want: "build box"},
	} {
		t.Run(name, func(t *testing.T) {
			got := DeviceLabel(settingsOf(tc.env), SurfaceCoworkCloud, func(key string) string { return tc.env[key] })
			if got != tc.want {
				t.Fatalf("DeviceLabel() = %q, want %q", got, tc.want)
			}
		})
	}
}

// What is written has to be a config the daemon accepts, so it goes through
// the daemon's own parser.
func TestWriteManagedConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "managed.json")
	settings := settingsOf(map[string]string{"KONTEXT_CLOUD_URL": "https://api.example.test", "KONTEXT_MODE": "enforce"})
	changed, err := WriteManagedConfig(path, settings, "cowork-cloud 0f8fad5b", "ada@example.com")
	if err != nil || !changed {
		t.Fatalf("WriteManagedConfig() = %v, %v, want a first write", changed, err)
	}
	loaded, err := managedconfig.LoadFile(path)
	if err != nil {
		t.Fatalf("the daemon's parser refuses the config: %v", err)
	}
	cfg := loaded.Config
	if cfg.CloudURL != "https://api.example.test" || cfg.Mode != "enforce" || cfg.Agent != managedconfig.Agent {
		t.Errorf("config = %+v", cfg)
	}
	if cfg.Device.Label != "cowork-cloud 0f8fad5b" || cfg.Device.UserEmail != "ada@example.com" {
		t.Errorf("device = %+v", cfg.Device)
	}
	if got := cfg.Credentials.InstallTokenRef.String(); got != "env:KONTEXT_INSTALL_TOKEN" {
		t.Errorf("token ref = %q, want a reference and never the token", got)
	}
	if !cfg.HookRepairOff() {
		t.Error("hook repair is on: the daemon would write hook files into a VM whose hooks the plugin owns")
	}
	// Windows has no owner-only bits to read back, and no hosted session.
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("mode = %v, %v, want 0600", info.Mode().Perm(), err)
		}
	}

	changed, err = WriteManagedConfig(path, settings, "cowork-cloud 0f8fad5b", "ada@example.com")
	if err != nil || changed {
		t.Fatalf("second write = %v, %v, want nothing rewritten for the same content", changed, err)
	}
	changed, err = WriteManagedConfig(path, settings, "cowork-cloud 0f8fad5b", "grace@example.com")
	if err != nil || !changed {
		t.Fatalf("write with another user = %v, %v, want a rewrite", changed, err)
	}
}

func TestWriteManagedConfigDeclaresALocalPlainHTTPAddress(t *testing.T) {
	path := filepath.Join(t.TempDir(), "managed.json")
	if _, err := WriteManagedConfig(path, settingsOf(map[string]string{"KONTEXT_CLOUD_URL": "http://127.0.0.1:4610"}), "label", ""); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var written map[string]any
	if err := json.Unmarshal(raw, &written); err != nil {
		t.Fatal(err)
	}
	if written["allow_http_loopback"] != true {
		t.Fatalf("allow_http_loopback = %v, want true for a loopback http address", written["allow_http_loopback"])
	}
	if _, has := written["device"].(map[string]any)["user_email"]; has {
		t.Error("user_email is written although there is none")
	}
}

func TestWriteManagedConfigRefusesWhatTheDaemonWould(t *testing.T) {
	path := filepath.Join(t.TempDir(), "managed.json")
	for name, values := range map[string]map[string]string{
		"plain http to another machine": {"KONTEXT_CLOUD_URL": "http://api.example.test"},
		"a mode nobody knows":           {"KONTEXT_MODE": "sideways"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := WriteManagedConfig(path, settingsOf(values), "label", ""); err == nil {
				t.Fatal("WriteManagedConfig() = nil error")
			}
			if _, err := os.Stat(path); err == nil {
				t.Fatal("a refused config was written")
			}
		})
	}
}
