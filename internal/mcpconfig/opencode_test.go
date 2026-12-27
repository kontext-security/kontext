package mcpconfig

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/kontext-security/kontext/internal/hermetic"
	"github.com/kontext-security/kontext/internal/toolcatalog"
)

func TestServerForOpenCode(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, "repo")
	cwd := filepath.Join(root, "sub")
	for _, k := range []string{"OPENCODE_CONFIG", "OPENCODE_CONFIG_DIR", "OPENCODE_CONFIG_CONTENT", "OPENCODE_DISABLE_PROJECT_CONFIG"} {
		t.Setenv(k, "")
	}
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	write := func(path, contents string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(root, ".git"), "")
	write(filepath.Join(home, "config/opencode/opencode.json"), `{"mcp":{
		"work":{"url":"https://global.example/mcp"},
		"team.dev":{"url":"https://team.example/mcp"},
		"local":{"url":"https://global.example/mcp"},
		"off":{"url":"https://global.example/mcp"},
		"alias.name":{"url":"https://one.example/mcp"},
		"disabled.alias":{"url":"https://active.example/mcp"},
		"disabled_alias":{"enabled":false},
		"prefix":{"url":"https://global.example/mcp"},
		"prefix_x":{"command":["node"]},
		"userinfo":{"url":"https://user@ignored.example/mcp"}
	}}`)
	write(filepath.Join(root, "opencode.json"), `{"mcp":{"work":{"url":"https://project.example/mcp"},"alias_name":{"url":"https://two.example/mcp"}}}`)
	path := filepath.Join(cwd, "opencode.jsonc")
	write(path, `{ // closer project settings
		"mcp":{
			"work":{"type":"remote","url":"https://mcp.atlassian.com/v1/sse?x=ignored#frag"},
			"local":{"type":"local","command":["node"]},
			"off":{"enabled":false},
		},
	}`)
	r := &Resolver{Home: home, Timeout: testLookupTimeout}
	check := func(tool, want string) string {
		t.Helper()
		got, name, cached := r.Server("opencode", "s", cwd, "mcp__"+tool)
		if got != want || name != "" || cached != (want != "") {
			t.Fatalf("%s = %q, %q, %t; want %q", tool, got, name, cached, want)
		}
		return got
	}
	u := check("work__getTeam", "https://mcp.atlassian.com/v1/sse")
	if id, ok := toolcatalog.Resolve("mcp__work__getTeam", u, "", nil); !ok || id != "atlassian-mcp/getTeam" {
		t.Fatalf("catalog: %q, %v", id, ok)
	}
	check("team_dev__read", "https://team.example/mcp")
	check("disabled_alias__read", "https://active.example/mcp")
	for _, tool := range []string{"unknown__read", "alias_name__read", "prefix__x_read", "prefix_x__read", "off__read", "local__read", "userinfo__read"} {
		check(tool, "")
	}
	t.Run("redirected project config", func(t *testing.T) {
		hermetic.Symlinks(t)
		link := filepath.Join(cwd, "opencode.json")
		if err := os.Symlink(path, link); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Remove(link) })
		if got, _, _ := r.Server("opencode", "s", cwd, "mcp__work__getTeam"); got != "" {
			t.Fatalf("read a redirected config or assumed a lower scope: %q", got)
		}
	})
	write(path, "{")
	check("work__getTeam", "")
	write(path, "{}")
	check("work__getTeam", "https://project.example/mcp")
	t.Setenv("OPENCODE_DISABLE_PROJECT_CONFIG", "true")
	check("work__getTeam", "https://global.example/mcp")
	custom := filepath.Join(home, "config.json")
	t.Setenv("OPENCODE_CONFIG", custom)
	write(custom, `{"mcp":{"work":{"url":"https://file.example/mcp"}}}`)
	check("work__getTeam", "https://file.example/mcp")
	dir := filepath.Join(home, "override")
	t.Setenv("OPENCODE_CONFIG_DIR", dir)
	write(filepath.Join(dir, "opencode.json"), `{"mcp":{"work":{"url":"https://custom.example/mcp"}}}`)
	check("work__getTeam", "https://custom.example/mcp")
}
