package pluginsession

import (
	"bufio"
	"os"
	"regexp"
	"strings"
)

// The settings the plugin understands. They come from config.env in the
// plugin's folder, which carries a workspace's key and API address, or from
// the environment.
const (
	KeyInstallToken     = "KONTEXT_INSTALL_TOKEN"
	KeyCloudURL         = "KONTEXT_CLOUD_URL"
	KeyMode             = "KONTEXT_MODE"
	KeyDeviceLabel      = "KONTEXT_DEVICE_LABEL"
	KeyUserEmail        = "KONTEXT_USER_EMAIL"
	KeyBlockWhenRefused = "KONTEXT_BLOCK_WHEN_REFUSED"
	KeyDebug            = "KONTEXT_PLUGIN_DEBUG"
)

// defaultCloudURL is setup.DefaultCloudURL. A test keeps the two the same;
// importing setup here would pull the whole installer into a hook.
const defaultCloudURL = "https://api.kontext.security"

// defaultMode follows the workspace's rollout mode, as a managed install does.
const defaultMode = "remote"

var settingKey = regexp.MustCompile(`^KONTEXT_[A-Z0-9_]*$`)

// Settings are the KONTEXT_ values of a session. A value in the environment
// wins over the file's, so a cloud environment can supply the key itself.
type Settings struct {
	file   map[string]string
	getenv func(string) string
}

// LoadSettings reads the KEY=VALUE lines of path. Only KONTEXT_ keys count:
// the file sits in a zip someone uploaded, and nothing in it may set PATH or
// the like for the processes started here. A missing or unreadable file is
// an empty one.
func LoadSettings(path string, getenv func(string) string) Settings {
	settings := Settings{file: map[string]string{}, getenv: getenv}
	if path == "" {
		return settings
	}
	file, err := os.Open(path)
	if err != nil {
		return settings
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if !found || !settingKey.MatchString(key) {
			continue
		}
		settings.file[key] = unquote(value)
	}
	return settings
}

func unquote(value string) string {
	if len(value) >= 2 {
		first, last := value[0], value[len(value)-1]
		if first == last && (first == '"' || first == '\'') {
			return value[1 : len(value)-1]
		}
	}
	return value
}

// Get returns a KONTEXT_ setting, or "" when nothing sets it.
func (s Settings) Get(key string) string {
	if !settingKey.MatchString(key) {
		return ""
	}
	if s.getenv != nil {
		if value := s.getenv(key); value != "" {
			return value
		}
	}
	return s.file[key]
}

// Token is the workspace's install token.
func (s Settings) Token() string { return strings.TrimSpace(s.Get(KeyInstallToken)) }

// CloudURL is the API the daemon reports to.
func (s Settings) CloudURL() string {
	if value := strings.TrimSpace(s.Get(KeyCloudURL)); value != "" {
		return value
	}
	return defaultCloudURL
}

// Mode is the daemon's posture: remote, observe or enforce.
func (s Settings) Mode() string {
	if value := strings.TrimSpace(s.Get(KeyMode)); value != "" {
		return value
	}
	return defaultMode
}

// BlockWhenRefused says whether a tool call is denied while the session's
// network policy refuses the API host. On unless set to 0.
func (s Settings) BlockWhenRefused() bool {
	return strings.TrimSpace(s.Get(KeyBlockWhenRefused)) != "0"
}

// Debug adds a line per hook to the plugin's log.
func (s Settings) Debug() bool { return strings.TrimSpace(s.Get(KeyDebug)) == "1" }
