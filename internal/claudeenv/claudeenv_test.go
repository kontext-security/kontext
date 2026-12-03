package claudeenv

import "testing"

func TestCloud(t *testing.T) {
	for name, tc := range map[string]struct {
		remote, entrypoint string
		cloud, cowork      bool
	}{
		"a Claude Code cloud session":           {remote: "true", entrypoint: "cli", cloud: true},
		"a Cowork task in Anthropic's cloud":    {remote: "true", entrypoint: "remote_cowork", cloud: true, cowork: true},
		"the Cowork entrypoint alone":           {entrypoint: "remote_cowork", cloud: true, cowork: true},
		"Claude Desktop on someone's computer":  {entrypoint: "claude-desktop"},
		"a remote flag that is not turned on":   {remote: "false", entrypoint: "cli"},
		"Cowork's VM on the user's own machine": {entrypoint: "local-agent"},
		"nothing set":                           {},
	} {
		t.Run(name, func(t *testing.T) {
			env := map[string]string{Remote: tc.remote, Entrypoint: tc.entrypoint}
			getenv := func(key string) string { return env[key] }
			if got := Cloud(getenv); got != tc.cloud {
				t.Errorf("Cloud() = %v, want %v", got, tc.cloud)
			}
			if got := CoworkCloud(getenv); got != tc.cowork {
				t.Errorf("CoworkCloud() = %v, want %v", got, tc.cowork)
			}
		})
	}
}

// internal/pluginsession tests every case through DetectSurface. This pins
// the names, which are part of a key the hosted API stores.
func TestHostedSurfaceNames(t *testing.T) {
	for name, tc := range map[string]struct {
		entrypoint, remote, goos string
		want                     string
	}{
		"a Cowork task in Anthropic's cloud": {entrypoint: "remote_cowork", remote: "true", goos: "linux", want: "cowork-cloud"},
		"a Claude Code cloud session":        {entrypoint: "cli", remote: "true", goos: "linux", want: "claude-code-cloud"},
		"Cowork's VM on the user's machine":  {entrypoint: "local-agent", goos: "linux", want: "cowork-local-vm"},
		"a Mac, whatever Claude names there": {entrypoint: "remote_cowork", remote: "true", goos: "darwin"},
		"a terminal session on Linux":        {entrypoint: "cli", goos: "linux"},
	} {
		t.Run(name, func(t *testing.T) {
			env := map[string]string{Remote: tc.remote, Entrypoint: tc.entrypoint}
			got, ok := HostedSurface(func(key string) string { return env[key] }, tc.goos)
			if got != tc.want || ok != (tc.want != "") {
				t.Fatalf("HostedSurface() = %q, %v, want %q", got, ok, tc.want)
			}
		})
	}
}
