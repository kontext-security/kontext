package hookinstall

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kontext-security/kontext/internal/hermetic"
	"github.com/kontext-security/kontext/internal/opencodemanaged"
)

func TestOpenCodePluginOwnership(t *testing.T) {
	opts, _ := fixture(t, User)
	home := hermetic.Home(t)
	opts.Home = home
	opts.Skip = func(f File) bool { return f.Kind != "opencode" }
	base := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", base)
	path := filepath.Join(base, "opencode", "plugins", "kontext.js")
	other := filepath.Join(filepath.Dir(path), "other.js")
	write(t, other, "my plugin", 0o600)
	if err := Install(opts); err != nil {
		t.Fatal(err)
	}
	generated := read(t, path)
	if binary, err := opencodemanaged.ValidateInstalled([]byte(generated)); err != nil || binary != opts.Binary {
		t.Fatalf("installed plugin %q: %v", binary, err)
	}
	for _, foreign := range []string{"", "export default 0", generated + "// local change"} {
		write(t, path, foreign, 0o600)
		if err := Install(opts); err == nil || !strings.Contains(err.Error(), "refusing to overwrite") {
			t.Fatalf("unexpected install result: %v", err)
		}
		if err := Remove(opts); err != nil {
			t.Fatal(err)
		}
		if read(t, path) != foreign || read(t, other) != "my plugin" {
			t.Fatal("foreign plugin changed")
		}
	}
}

func TestOpenCodeRejectsRedirectedPlugin(t *testing.T) {
	hermetic.Symlinks(t)
	for _, link := range []string{"opencode", "opencode/plugins", "opencode/plugins/kontext.js"} {
		t.Run(link, func(t *testing.T) {
			opts, _ := fixture(t, User)
			opts.Home = t.TempDir()
			opts.Skip = func(f File) bool { return f.Kind != "opencode" }
			base := filepath.Join(opts.Home, ".config")
			target := t.TempDir()
			outside := filepath.Join(target, "opencode", "plugins", "kontext.js")
			original, err := opencodemanaged.Template("/previous/bin/kontext")
			if err != nil {
				t.Fatal(err)
			}
			write(t, outside, string(original), 0o600)
			path := filepath.Join(base, link)
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(target, link), path); err != nil {
				t.Fatal(err)
			}
			if err := Install(opts); err == nil {
				t.Fatal("accepted redirected install")
			}
			if err := Remove(opts); err == nil {
				t.Fatal("accepted redirected removal")
			}
			if read(t, outside) != string(original) {
				t.Fatal("changed the link target")
			}
		})
	}
}
