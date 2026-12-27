package agentauthority

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestOpenCodeProjectConfigFiles(t *testing.T) {
	t.Setenv("OPENCODE_DISABLE_PROJECT_CONFIG", "")
	home := t.TempDir()
	root := filepath.Join(home, "repo")
	cwd := filepath.Join(root, "sub")
	if err := os.MkdirAll(cwd, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".git"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, dir := range []string{root, cwd, filepath.Join(cwd, ".opencode"), filepath.Join(root, ".opencode")} {
		want = append(want, filepath.Join(dir, "opencode.json"), filepath.Join(dir, "opencode.jsonc"))
	}
	if got := OpenCodeProjectConfigFiles(home, cwd); !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	if OpenCodeProjectConfigFiles(home, "relative") != nil {
		t.Fatal("relative working directory accepted")
	}
	t.Setenv("OPENCODE_DISABLE_PROJECT_CONFIG", "true")
	if got := OpenCodeProjectConfigFiles(home, cwd); got == nil || len(got) != 0 {
		t.Fatalf("disabled: %v", got)
	}
}
