package pluginsession

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/kontext-security/kontext/internal/instancelock"
	"github.com/kontext-security/kontext/internal/managedconfig"
)

// stateDirName is the plugin's folder in the session's home: the runnable
// copy of the binary, the daemon's config, and the logs.
const stateDirName = ".kontext-plugin"

// daemonStartWindow is how long a start counts as still coming up. A hook
// that finds no daemon within it starts none of its own. It is longer than a
// hook waits for the daemon, so the hooks of one burst share one start.
const daemonStartWindow = 5 * time.Second

// ErrNoToken means the plugin has no install token, so there is nothing a
// daemon could do.
var ErrNoToken = errors.New("no install token")

// Options are what a session needs from outside. Everything but PluginRoot
// and Alias has a default, and tests replace the rest.
type Options struct {
	// PluginRoot is the plugin's folder, where config.env is.
	PluginRoot string
	// Alias is the hook's name, for the log.
	Alias string
	// Home is the user's home directory.
	Home    string
	GOOS    string
	Getenv  func(string) string
	Environ func() []string
	Now     func() time.Time
	// Proxy returns the proxy a request to the URL goes through, or nil.
	Proxy func(*url.URL) (*url.URL, error)
	// StartDaemon starts the daemon so that it outlives this hook, with env
	// as its environment, dir as its working directory and logPath for its
	// output.
	StartDaemon func(env []string, dir, logPath string) error
}

// Session is one hook's view of the hosted session it runs in.
type Session struct {
	Surface  Surface
	Settings Settings
	// StateDir is the plugin's folder in the session's home.
	StateDir string

	opts Options
}

// Open reads the session a hook runs in. False means this is no hosted
// session and the plugin has nothing to do.
func Open(opts Options) (*Session, bool) {
	if opts.Getenv == nil {
		opts.Getenv = os.Getenv
	}
	if opts.Environ == nil {
		opts.Environ = os.Environ
	}
	if opts.GOOS == "" {
		opts.GOOS = runtime.GOOS
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Proxy == nil {
		opts.Proxy = proxyFromEnvironment
	}
	if opts.StartDaemon == nil {
		opts.StartDaemon = startDetached
	}
	surface, ok := DetectSurface(opts.Getenv, opts.GOOS)
	if !ok {
		return nil, false
	}
	if opts.Home == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, false
		}
		opts.Home = home
	}
	configEnv := ""
	if opts.PluginRoot != "" {
		configEnv = filepath.Join(opts.PluginRoot, "config.env")
	}
	session := &Session{
		Surface:  surface,
		Settings: LoadSettings(configEnv, opts.Getenv),
		StateDir: filepath.Join(opts.Home, stateDirName),
		opts:     opts,
	}
	if session.Settings.Debug() {
		session.Logf("hook on %s", surface)
	}
	return session, true
}

// proxyFromEnvironment is the proxy the daemon's own requests take.
func proxyFromEnvironment(target *url.URL) (*url.URL, error) {
	return http.ProxyFromEnvironment(&http.Request{URL: target})
}

// ConfigPath is where the daemon's config for this session is written.
func (s *Session) ConfigPath() string { return filepath.Join(s.StateDir, "managed.json") }

// Environ is what the daemon and the hook need in their environment to find
// this session's config and token.
func (s *Session) Environ() map[string]string {
	return map[string]string{
		managedconfig.EnvPath: s.ConfigPath(),
		KeyInstallToken:       s.Settings.Token(),
		// Nothing here could install an update, and the VM is gone with the
		// session.
		"KONTEXT_NO_UPDATE_CHECK": "1",
	}
}

// Prepare writes the daemon's config and returns the environment the rest of
// the hook has to run in. It fails when there is no token or the settings
// are ones the daemon would refuse. The caller then lets the hook through.
func (s *Session) Prepare() (map[string]string, error) {
	if err := os.MkdirAll(s.StateDir, 0o700); err != nil {
		return nil, err
	}
	// The plugin's script makes this folder before the binary runs. Its logs
	// name the workspace's API and the user, so only this user reads them.
	if err := os.Chmod(s.StateDir, 0o700); err != nil {
		return nil, err
	}
	if s.Settings.Token() == "" {
		s.Logf("no install token: set %s in config.env or in the environment", KeyInstallToken)
		return nil, ErrNoToken
	}
	email, from := ResolveEmail(s.Settings, s.opts.Getenv, s.opts.Home)
	label := DeviceLabel(s.Settings, s.Surface, s.opts.Getenv)
	changed, err := WriteManagedConfig(s.ConfigPath(), s.Settings, label, email)
	if err != nil {
		s.Logf("config not written: %v", err)
		return nil, err
	}
	if changed {
		account := AccountID(s.opts.Getenv)
		if account == "" {
			account = "none"
		}
		s.Logf("wrote config: %s, mode %s, user from %s, account id %s", s.Settings.CloudURL(), s.Settings.Mode(), from, account)
	}
	return s.Environ(), nil
}

// Kickstart starts the daemon when a hook finds none listening. It has the
// shape of managedobserve.Lifecycle.Kickstart, which waits for the daemon's
// socket afterwards. Hooks are separate processes and several can find no
// daemon at the same instant, so the start is claimed under a lock and
// stamped: the others start nothing and wait for the same daemon.
func (s *Session) Kickstart(context.Context, string) error {
	if err := os.MkdirAll(s.StateDir, 0o700); err != nil {
		return err
	}
	lock, err := instancelock.Acquire(filepath.Join(s.StateDir, "daemon-start.lock"), 0)
	if err != nil {
		var held *instancelock.HeldError
		if errors.As(err, &held) {
			return nil
		}
		return err
	}
	defer lock.Release()

	stamp := filepath.Join(s.StateDir, "daemon-start.stamp")
	now := s.opts.Now()
	if started, ok := readTime(stamp); ok {
		if age := now.Sub(started); age >= 0 && age < daemonStartWindow {
			return nil
		}
	}
	// Before the start, so hooks that arrive while the daemon loads see it.
	if err := os.WriteFile(stamp, []byte(now.UTC().Format(time.RFC3339Nano)+"\n"), 0o600); err != nil {
		return err
	}
	env := mergeEnv(s.opts.Environ(), s.Environ())
	if err := s.opts.StartDaemon(env, s.StateDir, filepath.Join(s.StateDir, "daemon.log")); err != nil {
		_ = os.Remove(stamp)
		return fmt.Errorf("start the daemon: %w", err)
	}
	s.Logf("started the daemon on %s", s.Surface)
	return nil
}

// mergeEnv returns base with the set values in place of its own.
func mergeEnv(base []string, set map[string]string) []string {
	merged := make([]string, 0, len(base)+len(set))
	for _, entry := range base {
		key, _, _ := strings.Cut(entry, "=")
		if _, replaced := set[key]; !replaced {
			merged = append(merged, entry)
		}
	}
	for key, value := range set {
		merged = append(merged, key+"="+value)
	}
	return merged
}

func readTime(path string) (time.Time, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}, false
	}
	at, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(raw)))
	return at, err == nil
}

// Logf appends a line to the plugin's log. Nothing the plugin does may fail
// a hook, so a log that cannot be written is silently not written.
func (s *Session) Logf(format string, args ...any) {
	if err := os.MkdirAll(s.StateDir, 0o700); err != nil {
		return
	}
	file, err := os.OpenFile(filepath.Join(s.StateDir, "hook.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer file.Close()
	line := fmt.Sprintf(format, args...)
	fmt.Fprintf(file, "%s %s[%d] %s\n", s.opts.Now().UTC().Format("2006-01-02T15:04:05Z"), s.opts.Alias, os.Getpid(), line)
}

// LogTiming records, when debugging is on, what the plugin cost before the
// hook and what the hook itself took, which includes waiting for a daemon it
// had to start. Tenths of a millisecond, because a hook with a daemon already
// running takes less than one.
func (s *Session) LogTiming(ready, hook time.Duration, exit int) {
	if s.Settings.Debug() {
		s.Logf("took %.1f ms to get ready and %.1f ms in the hook, exit %d", milliseconds(ready), milliseconds(hook), exit)
	}
}

func milliseconds(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }
