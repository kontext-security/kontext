package hermetic

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// homeSetenv is a test setting HOME or the Windows variables os.UserHomeDir
// reads, by hand. hermetic.SetHome sets them together; setting only HOME
// leaves a Windows test on the real profile (#612).
var homeSetenv = regexp.MustCompile(`(?:os\.)?Setenv\(\s*"(HOME|USERPROFILE|HOMEDRIVE|HOMEPATH)"`)

func TestTestsSetHomeThroughHermetic(t *testing.T) {
	hits := homeSetenvViolations(moduleRoot(t))
	if len(hits) == 0 {
		return
	}
	t.Fatalf("set the test home with hermetic.SetHome or hermetic.Home, which also sets USERPROFILE (os.UserHomeDir reads that on Windows; t.Setenv(\"HOME\") does not, #612):\n%s", strings.Join(hits, "\n"))
}

func TestHomeSetenvCheckCatchesABareHome(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "example_test.go")
	body := "package example\n\nfunc TestX(t *testing.T) {\n\thome := t.TempDir()\n\tt.Setenv(\"HOME\", home)\n}\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	hits := homeSetenvViolations(dir)
	if len(hits) != 1 || !strings.Contains(hits[0], "example_test.go:5") {
		t.Fatalf("hits = %v, want the bare t.Setenv(\"HOME\")", hits)
	}
	if !strings.Contains(hits[0], "hermetic.SetHome") {
		t.Fatalf("violation does not name the fix: %s", hits[0])
	}
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("no caller")
	}
	dir := filepath.Dir(file)
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}

func homeSetenvViolations(root string) []string {
	var hits []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "vendor", "testdata":
				return filepath.SkipDir
			}
			if d.Name() == "hermetic" && filepath.Base(filepath.Dir(path)) == "internal" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			rel = path
		}
		for _, match := range homeSetenv.FindAllSubmatchIndex(src, -1) {
			line := 1 + bytesCountNewlines(src[:match[0]])
			hits = append(hits, rel+":"+strconv.Itoa(line)+": set the test home with hermetic.SetHome or hermetic.Home, not Setenv(\""+string(src[match[2]:match[3]])+"\"). os.UserHomeDir on Windows reads USERPROFILE (#612).")
		}
		return nil
	})
	if err != nil {
		return []string{err.Error()}
	}
	return hits
}

func bytesCountNewlines(b []byte) int {
	n := 0
	for _, c := range b {
		if c == '\n' {
			n++
		}
	}
	return n
}
