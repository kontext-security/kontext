// Package claudeenv names what Claude puts in the environment of the
// processes it starts, where that says something about the session: whether
// Claude hosts it, and where.
package claudeenv

const (
	// Entrypoint is how the session was started. Claude sets it for every
	// process it runs, hooks included.
	Entrypoint = "CLAUDE_CODE_ENTRYPOINT"
	// Remote is "true" in a session that runs in Anthropic's cloud: a Claude
	// Code cloud session, and a Cowork task that runs there.
	Remote = "CLAUDE_CODE_REMOTE"

	// EntrypointCoworkCloud is the entrypoint of a Cowork task that runs in
	// Anthropic's cloud. Such a task runs in a Linux VM where no path names
	// Cowork, so this is the only marker a hook has there.
	EntrypointCoworkCloud = "remote_cowork"
)

// CoworkCloud reports a Cowork task that runs in Anthropic's cloud.
func CoworkCloud(getenv func(string) string) bool {
	return getenv(Entrypoint) == EntrypointCoworkCloud
}

// Cloud reports a session in a VM that Anthropic hosts, as opposed to a
// machine of the user's: a Claude Code cloud session or a Cowork cloud task.
// Cowork's VM on the user's own machine is not one.
func Cloud(getenv func(string) string) bool {
	return getenv(Remote) == "true" || CoworkCloud(getenv)
}

// The kinds of session Claude hosts in a Linux VM with nothing installed,
// where only Kontext's plugin can run. Each names its endpoints in the
// dashboard and is part of the key that folds one person's sessions of a
// kind into one Inventory row, so a name here must not change.
const (
	// SurfaceCoworkCloud is a Cowork task in Anthropic's cloud.
	SurfaceCoworkCloud = "cowork-cloud"
	// SurfaceCoworkLocalVM is Cowork's VM on the user's own machine, when
	// Claude runs its loop inside that VM.
	SurfaceCoworkLocalVM = "cowork-local-vm"
	// SurfaceClaudeCodeCloud is a Claude Code session in Anthropic's cloud.
	SurfaceClaudeCodeCloud = "claude-code-cloud"
)

// HostedSurface says which hosted session this is, or false when it is none.
// Every hosted session is a Linux VM. On macOS and Windows the hooks run on
// the user's machine, where the regular install covers them.
func HostedSurface(getenv func(string) string, goos string) (string, bool) {
	if goos != "linux" {
		return "", false
	}
	switch getenv(Entrypoint) {
	case EntrypointCoworkCloud:
		return SurfaceCoworkCloud, true
	case "local-agent", "local_agent":
		return SurfaceCoworkLocalVM, true
	}
	if Cloud(getenv) {
		return SurfaceClaudeCodeCloud, true
	}
	return "", false
}
