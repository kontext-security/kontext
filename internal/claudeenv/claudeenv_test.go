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
