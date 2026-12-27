package sqlite

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestOpenCodeProjects(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	ctx := t.Context()
	if _, err := OpenCodeProjects(ctx, path); err == nil {
		t.Fatal("missing database succeeded")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("query created a database")
	}
	store, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for _, session := range []struct{ id, agent, cwd string }{
		{"a", "opencode", "/work"}, {"b", "opencode", "/work"}, {"c", "claude", "/elsewhere"}, {"d", "opencode", ""},
	} {
		if _, err := store.EnsureObservedSession(ctx, session.id, session.agent, session.cwd); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := OpenCodeProjects(ctx, path); err != nil || !slices.Equal(got, []string{"/work"}) {
		t.Fatalf("projects %v, %v", got, err)
	}
}
