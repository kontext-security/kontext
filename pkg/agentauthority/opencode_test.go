package agentauthority

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestOpenCodeAuthority(t *testing.T) {
	home := fixtureHome(t, "home_empty")
	for _, k := range []string{"XDG_CONFIG_HOME", "OPENCODE_CONFIG", "OPENCODE_CONFIG_DIR", "OPENCODE_DISABLE_PROJECT_CONFIG"} {
		t.Setenv(k, "")
	}
	const base = ".config/opencode/"
	writeFixture(t, home, base+"opencode.json", `{
	  "permission":{"bash":{"*":"ask","rm *":"allow","sudo *":"allow"}},
	  "plugin":[["@example/reviewer@1",{"key":"never recorded"}]],
	  "mcp":{"disabled":{"command":["node"]},"docs":{"url":"https://docs.example.test/mcp?token=hidden"}}
	}`)
	writeFixture(t, home, base+"opencode.jsonc", `{"mcp":{"disabled":{"enabled":false}},"permission":{"bash":{"sudo *":"deny"}}}`)
	writeFixture(t, home, base+"plugins/audit.ts", "throw new Error('never loaded')")
	writeFixture(t, home, base+"plugins/readme.txt", "ignore")
	root := "private-parent/example/"
	writeFixture(t, home, root+".git", "")
	writeFixture(t, home, root+"opencode.json", `{"mcp":{"project":{"command":["old"]}}}`)
	writeFixture(t, home, root+".opencode/opencode.jsonc", `{"mcp":{"project":{"command":["updated"]}},"permission":"allow"}`)
	writeFixture(t, home, root+".opencode/plugins/other.js", "never loaded")
	outside := fixtureHome(t, "home_empty")
	writeFixture(t, outside, "opencode.json", `{"mcp":{"unrelated":{"command":["ignored"]}}}`)
	scanner := &Scanner{OpenCodeProjects: func(context.Context) ([]string, error) {
		return []string{filepath.Join(home, root), outside}, nil
	}}
	run := func() Report {
		return scanner.Scan(t.Context(), home, Environment{}, []AgentLocation{{ID: "opencode", ConfigPath: "~/.config/opencode"}}, fixtureTime)
	}
	for i := 0; i < 2; i++ {
		r := run()
		for _, kind := range []string{"plugins", "permissions", "mcp"} {
			assertSource(t, r, "opencode/"+kind, StatusComplete)
		}
		a := r.Agents[0]
		if len(a.MCPServers) != 2 || a.MCPServers[0].Name != "docs" || a.MCPServers[1].Name != "project" {
			t.Fatalf("servers: %+v", a.MCPServers)
		}
		if m := a.MCPServers[1]; m.Project == nil || *m.Project != "example" || m.Command == nil || *m.Command != "updated" || m.Scope != "project" {
			t.Fatalf("project server: %+v", m)
		}
		if p := a.Permissions; p.DefaultMode == nil || *p.DefaultMode != "default" || p.DenyCount != 1 || len(p.Allow) != 1 || p.Allow[0].Risk != "delete" {
			t.Fatalf("permissions: %+v", p)
		}
		var names []string
		for _, plugin := range a.Plugins {
			names = append(names, plugin.Name)
		}
		if !slices.Equal(names, []string{"@example/reviewer", "audit.ts", "other.js"}) {
			t.Fatalf("plugins: %v", names)
		}
		data, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		for _, excluded := range []string{"never recorded", "never loaded", "hidden", "private-parent", "unrelated"} {
			if strings.Contains(string(data), excluded) {
				t.Fatalf("included %q", excluded)
			}
		}
	}
	writeFixture(t, home, ".opencode/opencode.json", `{"permission":{"bash":"deny"}}`)
	if p := run().Agents[0].Permissions; p.DefaultMode == nil || *p.DefaultMode != "default" || len(p.Allow) != 0 || p.DenyCount != 0 {
		t.Fatalf("scalar Bash permission retained earlier command rules: %+v", p)
	}
	t.Setenv("OPENCODE_CONFIG_DIR", home)
	writeFixture(t, home, "plugins/unrelated.js", "ignore")
	t.Setenv("OPENCODE_DISABLE_PROJECT_CONFIG", "true")
	if a := run().Agents[0]; len(a.MCPServers) != 1 || len(a.Plugins) != 2 {
		t.Fatalf("project files remained visible: %+v", a)
	}
}

func TestOpenCodeIgnoresUnobservedProject(t *testing.T) {
	home := fixtureHome(t, "home_empty")
	t.Setenv("OPENCODE_CONFIG_DIR", "")
	t.Setenv("OPENCODE_CONFIG", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	writeFixture(t, home, "source/opencode.json", `{"permission":"allow"}`)
	writeFixture(t, home, ".config/opencode/plugins/kontext.js", "generated")
	called := false
	scanner := Scanner{OpenCodeProjects: func(context.Context) ([]string, error) {
		called = true
		return nil, os.ErrPermission
	}}
	location := AgentLocation{ID: "opencode", ConfigPath: "~/.config/opencode", Absent: true}
	r := scanner.Scan(t.Context(), home, Environment{}, []AgentLocation{location}, fixtureTime)
	if called || len(r.Agents) != 0 {
		t.Fatalf("absent agent reported: %+v", r.Agents)
	}
}
