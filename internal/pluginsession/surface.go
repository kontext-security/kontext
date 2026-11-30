// Package pluginsession is what the Kontext plugin for Claude does on every
// hook of a session that Claude hosts: a Cowork task or a Claude Code session
// in a Linux VM with nothing installed. There is no installer and no service
// manager there, so the hook itself writes the daemon's config, starts the
// daemon and then answers as any other hook does.
//
// The plugin's script only makes the bundled binary runnable and calls
// `kontext plugin-hook`. Everything else is here.
package pluginsession

import "github.com/kontext-security/kontext/internal/claudeenv"

// Surface is the kind of hosted session a hook runs in. It is the endpoint's
// label in the dashboard, and it picks the wording of what the user is told.
type Surface string

const (
	// SurfaceCoworkCloud is a Cowork task in Anthropic's cloud.
	SurfaceCoworkCloud Surface = "cowork-cloud"
	// SurfaceCoworkLocalVM is Cowork's VM on the user's own machine, when
	// Claude runs its loop inside that VM.
	SurfaceCoworkLocalVM Surface = "cowork-local-vm"
	// SurfaceClaudeCodeCloud is a Claude Code session in Anthropic's cloud.
	SurfaceClaudeCodeCloud Surface = "claude-code-cloud"
)

// DetectSurface says which hosted session this is, or false when it is none.
// Every hosted session is a Linux VM. On macOS and Windows the hooks run on
// the user's machine, where the regular install covers them, so the plugin
// stays out of the way there.
func DetectSurface(getenv func(string) string, goos string) (Surface, bool) {
	if goos != "linux" {
		return "", false
	}
	switch getenv(claudeenv.Entrypoint) {
	case claudeenv.EntrypointCoworkCloud:
		return SurfaceCoworkCloud, true
	case "local-agent", "local_agent":
		return SurfaceCoworkLocalVM, true
	}
	if claudeenv.Cloud(getenv) {
		return SurfaceClaudeCodeCloud, true
	}
	return "", false
}
