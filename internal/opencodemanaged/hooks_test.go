package opencodemanaged

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/kontext-security/kontext/internal/hermetic"
)

func TestPluginOwnershipAndPath(t *testing.T) {
	home := hermetic.Home(t)
	t.Setenv("XDG_CONFIG_HOME", "relative")
	if got := UserHooksPath(home); got != filepath.Join(home, ".config", "opencode", "plugins", "kontext.js") {
		t.Fatal(got)
	}
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	if got := UserHooksPath(home); got != filepath.Join(xdg, "opencode", "plugins", "kontext.js") {
		t.Fatal(got)
	}
	if got := UserHooksPath("~"); got != filepath.Join("~", ".config", "opencode", "plugins", "kontext.js") {
		t.Fatal(got)
	}
	binary := filepath.Join(home, "A path with ' quotes $HOME", "kontext")
	data, err := Template(binary)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ValidateInstalled(data); err != nil || got != binary {
		t.Fatalf("%q %v", got, err)
	}
	if IsManaged(nil) || IsManaged(append(data, ' ')) || IsManaged(bytes.Replace(data, []byte("execFile"), []byte("other"), 1)) {
		t.Fatal("accepted a modified or foreign plugin")
	}
	for _, bad := range []string{"kontext", filepath.Join(home, "different"), ""} {
		if _, err := Template(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

// Run the generated module against a test executable. No OpenCode install,
// network access or real account is needed.
func TestOpenCodePluginLifecycle(t *testing.T) {
	hermetic.NotOnWindows(t, "ENG-1001", "OpenCode plugins aren't installed on Windows yet")
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node unavailable")
	}
	home := hermetic.Home(t)
	dir := filepath.Join(home, "quoted ' path $HOME")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(dir, "kontext")
	const fake = `#!/bin/sh
[ "$#" = 4 ] && [ "$1" = hook ] && [ "$2" = --agent ] && [ "$3" = opencode ] || exit 1
input=$(cat)
printf '%s\n' "$input" >> events
case "$4:$input" in
 pre-tool-use:*'"callID":"call_1"'*) printf '%s' '{"decision":"deny","reason":"test policy"}' ;;
 pre-tool-use:*'"callID":"call_3"'*) exit 1 ;;
 *) printf '{}' ;;
esac
`
	if err := os.WriteFile(binary, []byte(fake), 0700); err != nil {
		t.Fatal(err)
	}
	data, err := Template(binary)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "plugin.mjs"), data, 0600); err != nil {
		t.Fatal(err)
	}
	test, err := filepath.Abs("testdata/lifecycle.mjs")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(node, test)
	cmd.Dir = home
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + home}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}
