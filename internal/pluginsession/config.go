package pluginsession

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/kontext-security/kontext/internal/managedconfig"
)

const (
	envClaudeUserEmail = "CLAUDE_CODE_USER_EMAIL"
	envClaudeAccount   = "CLAUDE_CODE_ACCOUNT_UUID"
	envClaudeConfigDir = "CLAUDE_CONFIG_DIR"
	// maxClaudeConfigBytes bounds the read of Claude's config, which grows
	// with a session's history.
	maxClaudeConfigBytes = 64 << 20
)

var (
	emailPattern   = regexp.MustCompile(`^[^\s@]+@[^\s@]+$`)
	accountPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	labelStrip     = regexp.MustCompile(`[^A-Za-z0-9 ._@-]`)
)

// ResolveEmail finds the session's user and says where it came from: the
// plugin's own setting, what Claude puts in the environment, or the account
// in Claude's config file. A Cowork cloud task has none of the three. Its
// user is found on the server, from the Claude account the daemon reports.
func ResolveEmail(settings Settings, getenv func(string) string, home string) (email, from string) {
	if value := strings.TrimSpace(settings.Get(KeyUserEmail)); emailPattern.MatchString(value) {
		return value, KeyUserEmail
	}
	if value := strings.TrimSpace(getenv(envClaudeUserEmail)); emailPattern.MatchString(value) {
		return value, envClaudeUserEmail
	}
	if value := claudeConfigEmail(getenv, home); emailPattern.MatchString(value) {
		return value, ".claude.json"
	}
	return "", "none"
}

func claudeConfigEmail(getenv func(string) string, home string) string {
	dir := getenv(envClaudeConfigDir)
	if dir == "" {
		dir = home
	}
	if dir == "" {
		return ""
	}
	path := filepath.Join(dir, ".claude.json")
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxClaudeConfigBytes {
		return ""
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var config struct {
		OAuthAccount struct {
			EmailAddress string `json:"emailAddress"`
		} `json:"oauthAccount"`
	}
	if json.Unmarshal(raw, &config) != nil {
		return ""
	}
	return strings.TrimSpace(config.OAuthAccount.EmailAddress)
}

// AccountID is the claude.ai account Claude names for the session, or "".
func AccountID(getenv func(string) string) string {
	id := strings.ToLower(strings.TrimSpace(getenv(envClaudeAccount)))
	if accountPattern.MatchString(id) {
		return id
	}
	return ""
}

// DeviceLabel names the endpoint in Inventory: the kind of session and the
// Claude account, so a session no laptop matches can still be traced to an
// account. A label the zip sets replaces it.
func DeviceLabel(settings Settings, surface Surface, getenv func(string) string) string {
	if label := strings.TrimSpace(labelStrip.ReplaceAllString(settings.Get(KeyDeviceLabel), "")); label != "" {
		return label
	}
	if account := AccountID(getenv); account != "" {
		return string(surface) + " " + account
	}
	return string(surface)
}

// WriteManagedConfig writes the daemon's config for this session and reports
// whether the file changed. The token is never in it, only a reference to
// the environment variable that holds it. Settings the daemon would refuse
// are an error here, and then nothing is written.
func WriteManagedConfig(path string, settings Settings, label, email string) (bool, error) {
	cloudURL, mode := settings.CloudURL(), settings.Mode()
	loopback := plainLoopback(cloudURL)
	if err := managedconfig.ValidateCloudURL(cloudURL, loopback); err != nil {
		return false, err
	}
	if err := managedconfig.ValidateMode(mode); err != nil {
		return false, err
	}
	repair := false
	data, err := json.MarshalIndent(managedconfig.Config{
		Version:           managedconfig.Version,
		CloudURL:          cloudURL,
		Mode:              mode,
		Agent:             managedconfig.Agent,
		AllowHTTPLoopback: loopback,
		Credentials: managedconfig.Credentials{
			InstallTokenRef: managedconfig.TokenRef{Source: "env", Name: KeyInstallToken},
		},
		Device: managedconfig.Device{Label: label, UserEmail: email},
		// The plugin owns the hooks of this VM. The daemon repairing hook
		// files here would write into a home that is gone with the session.
		HookRepair: &repair,
	}, "", "  ")
	if err != nil {
		return false, err
	}
	data = append(data, '\n')
	if _, err := managedconfig.Parse(data); err != nil {
		return false, fmt.Errorf("managed config: %w", err)
	}
	if current, err := os.ReadFile(path); err == nil && bytes.Equal(current, data) {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return false, err
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".managed-*.json")
	if err != nil {
		return false, err
	}
	defer os.Remove(temp.Name())
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return false, err
	}
	if err := errors.Join(temp.Chmod(0o600), temp.Close()); err != nil {
		return false, err
	}
	return true, os.Rename(temp.Name(), path)
}

// plainLoopback reports an http address on this machine, which the daemon
// accepts only when its config says so. It is what a local test stack uses.
func plainLoopback(cloudURL string) bool {
	parsed, err := url.Parse(cloudURL)
	if err != nil || parsed.Scheme != "http" {
		return false
	}
	host := parsed.Hostname()
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
