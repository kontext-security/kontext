package pluginsession

import (
	"os"
	"path/filepath"
	"testing"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLoadSettingsReadsTheKontextLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.env")
	writeFile(t, path, "# a comment\n\n"+
		"KONTEXT_INSTALL_TOKEN=tok-from-file\r\n"+
		"KONTEXT_CLOUD_URL=\"https://api.example.test\"\n"+
		"KONTEXT_MODE='enforce'\n"+
		"KONTEXT_PLUGIN_DEBUG=1\n"+
		"PATH=/evil\n"+
		"kontext_lower=ignored\n"+
		"KONTEXT_BAD KEY=ignored\n"+
		"no equals sign\n"+
		"KONTEXT_DEVICE_LABEL=build box = 1\n")
	settings := LoadSettings(path, func(string) string { return "" })
	for key, want := range map[string]string{
		"KONTEXT_INSTALL_TOKEN": "tok-from-file",
		"KONTEXT_CLOUD_URL":     "https://api.example.test",
		"KONTEXT_MODE":          "enforce",
		"KONTEXT_PLUGIN_DEBUG":  "1",
		"KONTEXT_DEVICE_LABEL":  "build box = 1",
		"PATH":                  "",
		"kontext_lower":         "",
	} {
		if got := settings.Get(key); got != want {
			t.Errorf("Get(%s) = %q, want %q", key, got, want)
		}
	}
}

// A cloud environment can supply a value itself, and then the file's does not count.
func TestLoadSettingsLetsTheEnvironmentWin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.env")
	writeFile(t, path, "KONTEXT_INSTALL_TOKEN=from-file\nKONTEXT_MODE=observe\n")
	env := map[string]string{"KONTEXT_INSTALL_TOKEN": "from-env", "KONTEXT_USER_EMAIL": "ada@example.com"}
	settings := LoadSettings(path, func(key string) string { return env[key] })
	if got := settings.Get("KONTEXT_INSTALL_TOKEN"); got != "from-env" {
		t.Errorf("token = %q, want the environment's", got)
	}
	if got := settings.Get("KONTEXT_MODE"); got != "observe" {
		t.Errorf("mode = %q, want the file's", got)
	}
	if got := settings.Get("KONTEXT_USER_EMAIL"); got != "ada@example.com" {
		t.Errorf("email = %q, want the environment's, which the file does not name", got)
	}
}

func TestLoadSettingsWithoutAFile(t *testing.T) {
	settings := LoadSettings(filepath.Join(t.TempDir(), "missing.env"), func(key string) string {
		if key == "KONTEXT_INSTALL_TOKEN" {
			return "from-env"
		}
		return ""
	})
	if got := settings.Get("KONTEXT_INSTALL_TOKEN"); got != "from-env" {
		t.Fatalf("token = %q, want the environment's with no file at all", got)
	}
}

func TestSettingsDefaults(t *testing.T) {
	settings := LoadSettings("", func(string) string { return "" })
	if got := settings.CloudURL(); got != "https://api.kontext.security" {
		t.Errorf("CloudURL() = %q, want production", got)
	}
	if got := settings.Mode(); got != "remote" {
		t.Errorf("Mode() = %q, want remote", got)
	}
	if !settings.BlockWhenRefused() {
		t.Error("BlockWhenRefused() = false, want on unless turned off")
	}
	off := LoadSettings("", func(key string) string {
		if key == "KONTEXT_BLOCK_WHEN_REFUSED" {
			return "0"
		}
		return ""
	})
	if off.BlockWhenRefused() {
		t.Error("BlockWhenRefused() = true with KONTEXT_BLOCK_WHEN_REFUSED=0")
	}
}
