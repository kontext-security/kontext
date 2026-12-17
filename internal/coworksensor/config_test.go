package coworksensor

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestLoadEnrollConfigValidation(t *testing.T) {
	dir := t.TempDir()

	writeFile := func(name, content string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}

	valid := writeFile("valid.json", `{"cloud_url":"https://api.staging.kontext.security/","enrolment_token":"kxe_abc123"}`, 0o600)
	cfg, err := LoadEnrollConfig(valid)
	if err != nil {
		t.Fatalf("expected valid config, got: %v", err)
	}
	if cfg.CloudURL != "https://api.staging.kontext.security" {
		t.Fatalf("cloud_url trailing slash not trimmed: %q", cfg.CloudURL)
	}

	// Reject world/group readable file (POSIX permission bits do not apply on Windows).
	if runtime.GOOS != "windows" {
		openMode := writeFile("open.json", `{"cloud_url":"https://api.staging.kontext.security","enrolment_token":"kxe_abc123"}`, 0o644)
		if _, err := LoadEnrollConfig(openMode); err == nil {
			t.Fatal("expected error for 0644 enroll config")
		}
	}

	// Reject symlink.
	linkPath := filepath.Join(dir, "link.json")
	if err := os.Symlink(valid, linkPath); err != nil {
		if runtime.GOOS != "windows" {
			t.Fatal(err)
		}
	} else if _, err := LoadEnrollConfig(linkPath); err == nil {
		t.Fatal("expected error for symlink enroll config")
	}

	// Reject HTTP non-loopback.
	httpCfg := writeFile("http.json", `{"cloud_url":"http://api.staging.kontext.security","enrolment_token":"kxe_abc123","allow_http_loopback":true}`, 0o600)
	if _, err := LoadEnrollConfig(httpCfg); err == nil {
		t.Fatal("expected error for non-loopback http cloud_url")
	}

	// Reject unknown fields.
	unknown := writeFile("unknown.json", `{"cloud_url":"https://api.staging.kontext.security","enrolment_token":"kxe_abc123","extra":true}`, 0o600)
	if _, err := LoadEnrollConfig(unknown); err == nil {
		t.Fatal("expected error for unknown JSON field")
	}
}

func TestLoadHostRefCharset(t *testing.T) {
	dir := t.TempDir()

	// Missing file is optional.
	ref, err := LoadHostRef(filepath.Join(dir, "missing"))
	if err != nil || ref != "" {
		t.Fatalf("missing host_ref: got (%q, %v), want (\"\", nil)", ref, err)
	}

	// Valid Anthropic §3.3(9) args string.
	validPath := filepath.Join(dir, "host-ref")
	if err := os.WriteFile(validPath, []byte("host=mac-01,env=prod:eu_1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ref, err = LoadHostRef(validPath)
	if err != nil || ref != "host=mac-01,env=prod:eu_1" {
		t.Fatalf("valid host_ref: got (%q, %v)", ref, err)
	}

	// '@' and non-alphanumeric leading chars are rejected by Anthropic Partner Guide §3.3(9a).
	for _, bad := range []string{"user@example.com\n", "-leading-dash\n", ".leading-dot\n"} {
		badPath := filepath.Join(dir, "bad-ref")
		if err := os.WriteFile(badPath, []byte(bad), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadHostRef(badPath); err == nil {
			t.Fatalf("expected error for invalid host_ref %q", bad)
		}
	}
}

func TestLoadOptionalHostRef(t *testing.T) {
	path := filepath.Join(t.TempDir(), "host-ref")
	var log strings.Builder
	if got := loadOptionalHostRef(path, &log); got != "" || log.Len() != 0 {
		t.Fatalf("missing host-ref: got %q, log %q", got, log.String())
	}
	if err := os.WriteFile(path, []byte("host=mac-01\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := loadOptionalHostRef(path, &log); got != "host=mac-01" || log.Len() != 0 {
		t.Fatalf("valid host-ref: got %q, log %q", got, log.String())
	}

	const invalid = "user@example.com"
	if err := os.WriteFile(path, []byte(invalid), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := loadOptionalHostRef(path, &log); got != "" {
		t.Fatalf("invalid host-ref returned %q", got)
	}
	if !strings.Contains(log.String(), "warning: ignoring optional host-ref") || strings.Contains(log.String(), invalid) {
		t.Fatalf("expected warning without host-ref contents, got %q", log.String())
	}
}

func TestCredentialsAndInstallIDPersistence(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")

	id1, err := LoadOrCreateInstallationID(stateDir)
	if err != nil {
		t.Fatalf("LoadOrCreateInstallationID failed: %v", err)
	}
	if !ValidateInstallationID(id1) {
		t.Fatalf("invalid generated installation id: %q", id1)
	}
	id2, err := LoadOrCreateInstallationID(stateDir)
	if err != nil || id2 != id1 {
		t.Fatalf("expected stable installation id %q, got (%q, %v)", id1, id2, err)
	}

	creds := Credentials{
		InstallationID:       id1,
		ClientSecret:         "kxi_secretvalue123",
		CloudURL:             "https://api.staging.kontext.security",
		EnrolmentTokenSHA256: "abc",
	}
	if err := SaveCredentials(stateDir, creds); err != nil {
		t.Fatalf("SaveCredentials failed: %v", err)
	}
	loaded, ok, err := LoadCredentials(stateDir, false)
	if err != nil || !ok {
		t.Fatalf("LoadCredentials failed: ok=%v err=%v", ok, err)
	}
	if loaded != creds {
		t.Fatalf("loaded credentials mismatch: got %+v, want %+v", loaded, creds)
	}
}
