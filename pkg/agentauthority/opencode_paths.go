package agentauthority

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/kontext-security/kontext/internal/privacyfolder"
)

// OpenCodeProjectConfigFiles lists potential project files in increasing
// precedence. A nil result means the workspace could not be inspected, so
// callers must not assume a user setting is effective there.
func OpenCodeProjectConfigFiles(home, cwd string) []string {
	disabled := os.Getenv("OPENCODE_DISABLE_PROJECT_CONFIG")
	if cwd == "" || disabled == "1" || strings.EqualFold(disabled, "true") {
		return []string{}
	}
	if !filepath.IsAbs(cwd) || privacyfolder.Guarded(home, cwd) {
		return nil
	}
	// The nearest .git directory or worktree file bounds both walks. Do
	// not search above the user's home or an unbounded chain of parents.
	var dirs []string
	for dir := filepath.Clean(cwd); ; dir = filepath.Dir(dir) {
		if len(dirs) >= 32 {
			return nil
		}
		dirs = append(dirs, dir)
		_, err := os.Lstat(filepath.Join(dir, ".git"))
		if err == nil || dir == home || filepath.Dir(dir) == dir {
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil
		}
	}
	// OpenCode loads ordinary files from the root down, then .opencode
	// directories in the opposite order.
	var files []string
	for i := len(dirs) - 1; i >= 0; i-- {
		files = append(files, OpenCodeConfigFiles(dirs[i])...)
	}
	for _, dir := range dirs {
		files = append(files, OpenCodeConfigFiles(filepath.Join(dir, ".opencode"))...)
	}
	return files
}
