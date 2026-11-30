package pluginsession

import "testing"

func TestDetectSurface(t *testing.T) {
	for name, tc := range map[string]struct {
		entrypoint, remote, goos string
		want                     Surface
		ok                       bool
	}{
		"a Cowork task in Anthropic's cloud":    {entrypoint: "remote_cowork", remote: "true", goos: "linux", want: SurfaceCoworkCloud, ok: true},
		"the Cowork entrypoint alone":           {entrypoint: "remote_cowork", goos: "linux", want: SurfaceCoworkCloud, ok: true},
		"a Claude Code cloud session":           {entrypoint: "cli", remote: "true", goos: "linux", want: SurfaceClaudeCodeCloud, ok: true},
		"Cowork's VM on the user's machine":     {entrypoint: "local-agent", goos: "linux", want: SurfaceCoworkLocalVM, ok: true},
		"the same VM, entrypoint spelt with _":  {entrypoint: "local_agent", goos: "linux", want: SurfaceCoworkLocalVM, ok: true},
		"Claude Desktop on a Mac":               {entrypoint: "claude-desktop", goos: "darwin"},
		"Cowork's loop on the Mac itself":       {entrypoint: "local-agent", goos: "darwin"},
		"a terminal session on Linux":           {entrypoint: "cli", goos: "linux"},
		"a remote flag that is not turned on":   {entrypoint: "cli", remote: "false", goos: "linux"},
		"a cloud session reported from Windows": {entrypoint: "cli", remote: "true", goos: "windows"},
		"nothing set":                           {goos: "linux"},
	} {
		t.Run(name, func(t *testing.T) {
			env := map[string]string{"CLAUDE_CODE_ENTRYPOINT": tc.entrypoint, "CLAUDE_CODE_REMOTE": tc.remote}
			got, ok := DetectSurface(func(key string) string { return env[key] }, tc.goos)
			if got != tc.want || ok != tc.ok {
				t.Fatalf("DetectSurface() = %q, %v, want %q, %v", got, ok, tc.want, tc.ok)
			}
		})
	}
}
