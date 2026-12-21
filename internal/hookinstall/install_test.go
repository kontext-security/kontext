package hookinstall

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/kontext-security/kontext/internal/agenthooks"
	"github.com/kontext-security/kontext/internal/claudemanaged"
	"github.com/kontext-security/kontext/internal/codexmanaged"
	"github.com/kontext-security/kontext/internal/cursormanaged"
	"github.com/kontext-security/kontext/internal/hermetic"
	"github.com/kontext-security/kontext/internal/privacyfolder"
)

func fixture(t *testing.T, scope Scope) (Options, []Definition) {
	t.Helper()
	hermetic.NotOnWindows(t, "ENG-1001", "the fixture pins the macOS layout, with the Codex and Cursor files Windows doesn't install yet")
	t.Setenv("CODEX_HOME", "")
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	root := t.TempDir()
	// The golden files pin the macOS layout whichever OS runs them.
	goldenClaudeDropIn := filepath.Join("Library", "Application Support", "ClaudeCode", "managed-settings.d", "20-kontext.json")
	goldenCodexDir := filepath.Join("etc", "codex")
	claudeDropIn, cursorHooks, codexHooks := machineClaudeDropIn, machineCursorHooks, machineCodexHooks
	machineClaudeDropIn = filepath.Join(root, goldenClaudeDropIn)
	machineCursorHooks = filepath.Join(root, cursormanaged.SystemHooksPath)
	machineCodexHooks = filepath.Join(root, goldenCodexDir, "hooks.json")
	t.Cleanup(func() {
		machineClaudeDropIn, machineCursorHooks, machineCodexHooks = claudeDropIn, cursorHooks, codexHooks
	})
	opts := Options{Scope: scope, Home: "/Users/test", Binary: filepath.Join(root, "kontext")}
	write(t, opts.Binary, "#!/bin/sh\n", 0755)
	defs, err := Definitions(scope, opts.Home)
	if err != nil {
		t.Fatal(err)
	}
	for i := range defs {
		for j := range defs[i].Files {
			path := defs[i].Files[j].Path
			if path == claudemanaged.DefaultManagedSettingsDropInPath() {
				path = goldenClaudeDropIn
			}
			if filepath.Dir(path) == filepath.Dir(codexmanaged.SystemHooksPath) {
				path = filepath.Join(goldenCodexDir, filepath.Base(path))
			}
			defs[i].Files[j].Path = filepath.Join(root, path)
		}
	}
	return opts, defs
}

// A system install writes the drop-in where Claude Code reads it on this OS, and
// a user install reads the same file.
func TestClaudeDropInFollowsThisOS(t *testing.T) {
	t.Setenv("CODEX_HOME", "")
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	want := claudemanaged.DefaultManagedSettingsDropInPath()
	defs, err := Definitions(System, "/Users/test")
	if err != nil {
		t.Fatal(err)
	}
	if got := defs[0].Files[0].Path; got != want {
		t.Errorf("system install writes %q, want %q", got, want)
	}
	if machineClaudeDropIn != want {
		t.Errorf("user install reads %q, want %q", machineClaudeDropIn, want)
	}
}
func write(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}
func read(t *testing.T, path string) string {
	t.Helper()
	b, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	return string(b)
}

func TestSkipAgentWritesNothingForThatAgentAndNeverBlocksRemoval(t *testing.T) {
	hermetic.NotOnWindows(t, "ENG-1001", "skipping an agent is about the Codex and Cursor files, which Windows doesn't install yet")
	// Points the machine-wide files at an empty folder: this machine's own
	// organization hooks would otherwise cover Codex and leave its file unwritten.
	fixture(t, User)
	home := t.TempDir()
	binary := filepath.Join(t.TempDir(), "kontext")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	skip := func(agent string) bool { return agent == "cursor" }
	if err := Install(Options{Scope: User, Home: home, Binary: binary, NoBackup: true, SkipAgent: skip}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home, ".cursor")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("skipped agent got a folder: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, ".codex", "hooks.json")); err != nil {
		t.Fatalf("other agents must install: %v", err)
	}
	if err := Install(Options{Scope: User, Home: home, Binary: binary, NoBackup: true}); err != nil {
		t.Fatal(err)
	}
	if err := Remove(Options{Scope: User, Home: home, Binary: binary, NoBackup: true, SkipAgent: skip}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home, ".cursor", "hooks.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("removal must ignore SkipAgent: %v", err)
	}
}

func TestDefinitionsInstallRemove(t *testing.T) {
	for _, scope := range []Scope{User, System} {
		t.Run(string(scope), func(t *testing.T) {
			opts, defs := fixture(t, scope)
			var out bytes.Buffer
			opts.Out = &out
			opts.DryRun = true
			if err := runDefinitions(opts, defs, false); err != nil {
				t.Fatal(err)
			}
			got := strings.ReplaceAll(out.String(), filepath.Dir(opts.Binary), "<root>")
			golden, err := os.ReadFile("testdata/" + string(scope) + "-dry-run.txt")
			if err != nil {
				t.Fatal(err)
			}
			if got != string(golden) {
				t.Fatalf("dry run:\n%s", got)
			}
			for _, d := range defs {
				for _, f := range d.Files {
					if _, err := os.Stat(filepath.Dir(f.Path)); !os.IsNotExist(err) {
						t.Fatalf("dry run created %s", f.Path)
					}
				}
			}
			opts.DryRun = false
			out.Reset()
			if err := runDefinitions(opts, defs, false); err != nil {
				t.Fatal(err)
			}
			// The half of an organization install the user's daemon does.
			perUser := func(remove bool) {
				if scope == System {
					o := opts
					o.PerUser, o.Out = true, nil
					if err := runDefinitions(o, defs, remove); err != nil {
						t.Fatal(err)
					}
				}
			}
			perUser(false)
			for _, d := range defs {
				if _, err := d.Validate([]byte(read(t, d.Files[0].Path))); err != nil {
					t.Fatal(err)
				}
				for _, f := range d.Files {
					info, err := os.Stat(f.Path)
					if err != nil {
						t.Fatal(err)
					}
					want := os.FileMode(0600)
					if f.Scope == System {
						want = 0644
					}
					if info.Mode().Perm() != want {
						t.Fatalf("%s mode %v", f.Path, info.Mode())
					}
				}
			}
			out.Reset()
			if err := runDefinitions(opts, defs, false); err != nil {
				t.Fatal(err)
			}
			wantFiles := 0
			for _, d := range defs {
				wantFiles += len(d.Files)
			}
			if strings.Count(out.String(), "skip\t") != wantFiles {
				t.Fatalf("re-run wrote: %s", &out)
			}
			for _, d := range defs {
				for _, f := range d.Files {
					matches, _ := filepath.Glob(f.Path + ".*backup*")
					if len(matches) != 0 {
						t.Fatalf("re-run backed up %s", f.Path)
					}
				}
			}
			if err := runDefinitions(opts, defs, true); err != nil {
				t.Fatal(err)
			}
			perUser(true)
			for _, d := range defs {
				for _, f := range d.Files {
					if f.Kind == "claude-user" {
						if strings.TrimSpace(read(t, f.Path)) != "{}" {
							t.Fatalf("user hooks remain: %s", read(t, f.Path))
						}
						continue
					}
					if _, err := os.Stat(f.Path); !os.IsNotExist(err) {
						t.Fatalf("owned file remains: %s", f.Path)
					}
				}
			}
			if err := runDefinitions(opts, defs, true); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestForeignContentSurvives(t *testing.T) {
	for _, scope := range []Scope{User, System} {
		t.Run(string(scope), func(t *testing.T) {
			opts, defs := fixture(t, scope)
			hooks, config := defs[1].Files[0].Path, defs[1].Files[1].Path
			foreign := `{"meta": "keep", "hooks":{"Stop":[{"hooks":[{"type":"command","command":"echo foreign"}]}]}}`
			write(t, hooks, foreign, 0644)
			original := "model = 'test'\n[features]\nhooks = false # user preference\njs_repl = true\n"
			write(t, config, original, 0644)
			if err := runDefinitions(opts, defs, false); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(read(t, hooks), "echo foreign") {
				t.Fatal("foreign hook removed")
			}
			write(t, config, read(t, config)+"\n[extra]\nvalue = 'keep'\n", 0644)
			if err := runDefinitions(opts, defs, true); err != nil {
				t.Fatal(err)
			}
			if got := read(t, config); got != original+"\n[extra]\nvalue = 'keep'\n" {
				t.Fatalf("restored config = %q", got)
			}
			if got := read(t, hooks); !strings.Contains(got, "echo foreign") || strings.Contains(got, "kontext") {
				t.Fatalf("remaining hooks %s", got)
			}
			if scope == User {
				return
			}
			write(t, defs[0].Files[0].Path, `{"permissions":{}}`, 0644)
			if err := runDefinitions(opts, defs, true); err != nil {
				t.Fatal(err)
			}
			if got := read(t, defs[0].Files[0].Path); got != `{"permissions":{}}` {
				t.Fatal(got)
			}
			if err := runDefinitions(opts, defs, false); err == nil {
				t.Fatal("overwrote foreign Claude file")
			}
		})
	}
}

func TestFeatureOwnership(t *testing.T) {
	for _, original := range []string{"", "model = 'x'\n", "[features]\njs_repl = true\n", "[features]\nhooks = true\n", "[features]\r\nhooks = false # original\r\n", "features.hooks = true\n", "features = { hooks = true }\n", "[features]\ncodex_hooks = true\n"} {
		t.Run(original, func(t *testing.T) {
			next, err := codexmanaged.EnableHooksFeature(original)
			if err != nil {
				t.Fatal(err)
			}
			marked := []byte(next)
			if next != original {
				marked = markFeature([]byte(original), marked)
			}
			removed, err := removeFeature(marked)
			if err != nil {
				t.Fatal(err)
			}
			if strings.TrimSpace(string(removed)) != strings.TrimSpace(original) {
				t.Fatalf("%q -> %q -> %q", original, marked, removed)
			}
		})
	}
}

func TestInstallRefusesMalformedConfigBeforeWriting(t *testing.T) {
	opts, defs := fixture(t, System)
	write(t, defs[1].Files[1].Path, "[features\n", 0644)
	if err := runDefinitions(opts, defs, false); err == nil {
		t.Fatal("accepted malformed config")
	}
	if _, err := os.Stat(defs[0].Files[0].Path); !os.IsNotExist(err) {
		t.Fatal("partial install")
	}
}

func TestDoctorEveryAgentAndScope(t *testing.T) {
	for _, scope := range []Scope{User, System} {
		for _, agent := range []string{"claude_code", "codex"} {
			for _, state := range []string{"absent", "valid", "missing", "broken", "disabled", "missing binary"} {
				t.Run(string(scope)+"/"+agent+"/"+state, func(t *testing.T) {
					opts, defs := fixture(t, scope)
					if err := runDefinitions(opts, defs, false); err != nil {
						t.Fatal(err)
					}
					for _, def := range defs {
						if def.Agent == agent {
							switch state {
							case "absent", "broken":
								write(t, def.Files[0].Path, "{", 0644)
							case "missing":
								if err := os.Remove(def.Files[0].Path); err != nil {
									t.Fatal(err)
								}
							case "disabled":
								if agent == "codex" {
									write(t, def.Files[1].Path, "[features]\nhooks = false\n", 0644)
								} else {
									write(t, def.Files[0].Path, `{"disableAllHooks":true}`, 0644)
								}
							case "missing binary":
								if err := os.Remove(opts.Binary); err != nil {
									t.Fatal(err)
								}
							}
						}
					}
					var out bytes.Buffer
					healthy := diagnose(&out, opts.Scope, defs, func(id string) bool { return id == agent && state != "absent" }, filepath.Join(t.TempDir(), "config.toml"), "")
					want := state == "valid" || state == "absent"
					if healthy != want {
						t.Fatalf("healthy=%v want=%v: %s", healthy, want, &out)
					}
					if state == "absent" && !strings.Contains(out.String(), "hooks: not installed (agent not present)") {
						t.Fatal(&out)
					}
				})
			}
		}
	}
}

func TestDoctorUserOverrideDisablesSystemHooks(t *testing.T) {
	opts, defs := fixture(t, System)
	if err := runDefinitions(opts, defs, false); err != nil {
		t.Fatal(err)
	}
	user := filepath.Join(t.TempDir(), "config.toml")
	write(t, user, "[features]\nhooks = false\n", 0600)
	var out bytes.Buffer
	if diagnose(&out, opts.Scope, defs, func(string) bool { return true }, user, "") {
		t.Fatal("ignored user override")
	}
	if !strings.Contains(out.String(), "disabled by user override") {
		t.Fatal(&out)
	}
}

func TestDoctorNamesStaleClaudeEventsAndScopeRepair(t *testing.T) {
	for _, scope := range []Scope{User, System} {
		t.Run(string(scope), func(t *testing.T) {
			opts, defs := fixture(t, scope)
			path := defs[0].Files[0].Path
			old := strings.ReplaceAll(read(t, "testdata/claude-1.7.0.json"), "/usr/local/bin/kontext", opts.Binary)
			write(t, path, old, 0644)
			var out bytes.Buffer
			if diagnose(&out, scope, defs[:1], func(string) bool { return true }, "", "") {
				t.Fatal("stale hooks reported healthy")
			}
			prefix := ""
			if scope == System {
				prefix = "sudo "
			}
			want := "Claude Code hooks: out of date (missing UserPromptSubmit, Stop, SubagentStop). Run `" + prefix + agenthooks.ShellQuote(opts.Binary) + " hooks install --scope " + string(scope) + " --binary " + agenthooks.ShellQuote(opts.Binary) + "`.\n" +
				"Claude Code hooks: prompt hook missing: turns and type of work unavailable\n"
			if out.String() != want {
				t.Fatalf("doctor = %q, want %q", out.String(), want)
			}
			if read(t, path) != old {
				t.Fatal("doctor modified the hooks")
			}
			// Exercise the actual install path used by the recommended command.
			if err := runDefinitions(opts, defs, false); err != nil {
				t.Fatal(err)
			}
			out.Reset()
			if !diagnose(&out, scope, defs[:1], func(string) bool { return true }, "", "") {
				t.Fatalf("installed hooks remain unhealthy: %s", &out)
			}
		})
	}
}

func TestDoctorKeepsOtherClaudeValidationErrorsRaw(t *testing.T) {
	for _, problem := range []string{"malformed", "disabled", "foreign policy", "invalid async", "invalid timeout", "different binaries", "missing binary", "symlink"} {
		t.Run(problem, func(t *testing.T) {
			opts, defs := fixture(t, User)
			path := defs[0].Files[0].Path
			old := strings.ReplaceAll(read(t, "testdata/claude-1.7.0.json"), "/usr/local/bin/kontext", opts.Binary)
			var settings map[string]any
			if err := json.Unmarshal([]byte(old), &settings); err != nil {
				t.Fatal(err)
			}
			switch problem {
			case "disabled":
				settings["disableAllHooks"] = true
			case "foreign policy":
				settings["allowManagedHooksOnly"] = true
			case "invalid async":
				old = strings.Replace(old, `"async": true`, `"async": false`, 1)
			case "invalid timeout":
				old = strings.Replace(old, `"timeout": 20`, `"timeout": 5`, 1)
			case "different binaries":
				old = strings.Replace(old, opts.Binary, "/other/kontext", 1)
			case "malformed":
				old = "{"
			case "missing binary":
				if err := os.Remove(opts.Binary); err != nil {
					t.Fatal(err)
				}
			}
			if problem == "disabled" || problem == "foreign policy" {
				raw, err := json.Marshal(settings)
				if err != nil {
					t.Fatal(err)
				}
				old = string(raw)
			}
			write(t, path, old, 0644)
			if problem == "symlink" {
				if err := os.Rename(path, path+".target"); err != nil {
					t.Fatal(err)
				}
				hermetic.Symlinks(t)
				if err := os.Symlink(path+".target", path); err != nil {
					t.Fatal(err)
				}
			}
			var out bytes.Buffer
			if diagnose(&out, User, defs[:1], func(string) bool { return true }, "", "") {
				t.Fatal("invalid hooks reported healthy")
			}
			want := "Claude Code hooks: incomplete or disabled (" + path + ")\n"
			if out.String() != want {
				t.Fatalf("doctor = %q, want raw error %q", out.String(), want)
			}
		})
	}
}

func TestRefreshStaleHooksAndRemoveDryRun(t *testing.T) {
	for _, scope := range []Scope{User, System} {
		t.Run(string(scope), func(t *testing.T) {
			opts, defs := fixture(t, scope)
			stale := opts
			stale.Binary = filepath.Join(filepath.Dir(opts.Binary), "old", "kontext")
			write(t, stale.Binary, "#!/bin/sh\n", 0755)
			installBothHalves(t, stale, defs)
			installBothHalves(t, opts, defs)
			for _, d := range defs {
				binary, err := d.Validate([]byte(read(t, d.Files[0].Path)))
				if err != nil || binary != opts.Binary {
					t.Fatalf("stale hook survived: %s %v", binary, err)
				}
			}
			var out bytes.Buffer
			opts.Out = &out
			opts.DryRun = true
			if err := runDefinitions(opts, defs, true); err != nil {
				t.Fatal(err)
			}
			// The user's Claude settings file stays; only its hooks go.
			if want := map[Scope]int{User: 5, System: 4}[scope]; strings.Count(out.String(), "would-remove\t") != want {
				t.Fatal(&out)
			}
			for _, d := range defs {
				for _, f := range d.Files {
					if _, err := os.Stat(f.Path); err != nil {
						t.Fatal("dry removal changed files", err)
					}
				}
			}
		})
	}
}

func TestForeignOnlyFilesUnchangedOnRemoval(t *testing.T) {
	opts, defs := fixture(t, System)
	data := map[string]string{
		"claude":      `{"permissions":{}}`,
		"codex":       `{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"echo foreign"}]}]}}`,
		"feature":     "[features]\nhooks = true\n",
		"cursor":      `{"version":1,"hooks":{"stop":[{"command":"echo foreign"}]}}`,
		"antigravity": `{"other":{"Stop":[{"type":"command","command":"echo foreign"}]}}`,
		"opencode":    `export default async () => ({})`,
	}
	for _, d := range defs {
		for _, f := range d.Files {
			write(t, f.Path, data[f.Kind], 0644)
		}
	}
	if err := runDefinitions(opts, defs, true); err != nil {
		t.Fatal(err)
	}
	opts.PerUser = true
	if err := runDefinitions(opts, defs, true); err != nil {
		t.Fatal(err)
	}
	for _, d := range defs {
		for _, f := range d.Files {
			if got := read(t, f.Path); got != data[f.Kind] {
				t.Fatalf("foreign file changed %s", f.Path)
			}
		}
	}
}

func TestSystemInstallRefusesSymlink(t *testing.T) {
	opts, defs := fixture(t, System)
	target := filepath.Join(t.TempDir(), "foreign")
	write(t, target, "foreign", 0644)
	file := defs[0].Files[0].Path
	if err := os.MkdirAll(filepath.Dir(file), 0755); err != nil {
		t.Fatal(err)
	}
	hermetic.Symlinks(t)
	if err := os.Symlink(target, file); err != nil {
		t.Fatal(err)
	}
	if err := runDefinitions(opts, defs, false); err == nil {
		t.Fatal("accepted system symlink")
	}
	if got := read(t, target); got != "foreign" {
		t.Fatal(got)
	}
}

func TestFeatureRemovalPreservesNewTableMembers(t *testing.T) {
	next, err := codexmanaged.EnableHooksFeature("")
	if err != nil {
		t.Fatal(err)
	}
	marked := markFeature(nil, []byte(next))
	marked = append(marked, []byte("\njs_repl = true\n")...)
	removed, err := removeFeature(marked)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(removed), "[features]") || !strings.Contains(string(removed), "js_repl = true") {
		t.Fatalf("changed table meaning: %s", removed)
	}
	if strings.Contains(string(removed), "hooks = true") {
		t.Fatal("owned flag remains")
	}
}

func TestFeatureRemovalIgnoresForeignMarkerText(t *testing.T) {
	for _, raw := range []string{
		"description = '''\nhooks = true # kontext-hooks-original:\n'''\n[features]\nhooks = true\n",
		"[other]\nhooks = true # kontext-hooks-original:\n[features]\nhooks = true\n",
	} {
		got, err := removeFeature([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != raw {
			t.Fatalf("changed foreign content: %s", got)
		}
	}
}

func TestDoctorRejectsBrokenOtherCodexLayer(t *testing.T) {
	opts, defs := fixture(t, System)
	if err := runDefinitions(opts, defs, false); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "hooks.json")
	write(t, other, "{", 0600)
	var out bytes.Buffer
	if diagnose(&out, opts.Scope, defs, func(string) bool { return true }, "", other) {
		t.Fatal("ignored malformed user hooks")
	}
}

func TestUserCommandsHonorCodexHome(t *testing.T) {
	opts, _ := fixture(t, User)
	custom := filepath.Join(t.TempDir(), "custom-codex")
	t.Setenv("CODEX_HOME", custom)
	t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(t.TempDir(), "custom-claude"))
	opts.Home = t.TempDir()
	if err := Install(opts); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(os.Getenv("CLAUDE_CONFIG_DIR"), "settings.json")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"hooks.json", "config.toml"} {
		if _, err := os.Stat(filepath.Join(custom, name)); err != nil {
			t.Fatal(err)
		}
	}
	actual, err := Definitions(User, opts.Home)
	if err != nil {
		t.Fatal(err)
	}
	if got := actual[1].Files[0].Path; got != filepath.Join(custom, "hooks.json") {
		t.Fatal(got)
	}
	if err := Remove(opts); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"hooks.json", "config.toml"} {
		if _, err := os.Stat(filepath.Join(custom, name)); !os.IsNotExist(err) {
			t.Fatalf("not removed: %s", name)
		}
	}
	// Setup compatibility is deliberate; it retains its historical home paths.
	legacy, err := definitions(User, opts.Home, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := legacy[1].Files[0].Path; got != filepath.Join(opts.Home, ".codex", "hooks.json") {
		t.Fatal(got)
	}
}

func TestInstallRejectsUnusableBinary(t *testing.T) {
	for _, state := range []string{"missing", "directory", "not executable"} {
		t.Run(state, func(t *testing.T) {
			opts, defs := fixture(t, System)
			if err := os.Remove(opts.Binary); err != nil {
				t.Fatal(err)
			}
			switch state {
			case "directory":
				if err := os.Mkdir(opts.Binary, 0755); err != nil {
					t.Fatal(err)
				}
			case "not executable":
				write(t, opts.Binary, "content", 0644)
			}
			if err := runDefinitions(opts, defs, false); err == nil {
				t.Fatal("accepted unusable binary")
			}
			if _, err := os.Stat(defs[0].Files[0].Path); !os.IsNotExist(err) {
				t.Fatal("wrote hooks")
			}
			opts.DryRun = true
			if err := runDefinitions(opts, defs, false); err != nil {
				t.Fatal("dry-run requires installed binary", err)
			}
		})
	}
}

func TestDoctorCodexLayers(t *testing.T) {
	for _, scope := range []Scope{System, User} {
		for _, state := range []string{"only owned", "only other", "empty owned", "both empty", "incomplete owned", "same binary", "different binary", "foreign owned", "foreign other", "malformed owned", "malformed other", "missing other binary"} {
			t.Run(string(scope)+"/"+state, func(t *testing.T) {
				opts, defs := fixture(t, scope)
				if err := runDefinitions(opts, defs, false); err != nil {
					t.Fatal(err)
				}
				home := t.TempDir()
				hermetic.SetHome(t, home)
				other := filepath.Join(home, ".codex", "hooks.json")
				otherBinary := opts.Binary
				if state == "different binary" || state == "missing other binary" {
					otherBinary = filepath.Join(home, "runtime", "bin", "kontext")
					if state == "different binary" {
						write(t, otherBinary, "#!/bin/sh\n", 0755)
					}
				}
				if state != "only owned" {
					raw, err := codexmanaged.TemplateJSON(otherBinary)
					if err != nil {
						t.Fatal(err)
					}
					write(t, other, string(raw), 0600)
				}
				owned := defs[1].Files[0].Path
				switch state {
				case "only other":
					if err := os.Remove(owned); err != nil {
						t.Fatal(err)
					}
				case "empty owned":
					write(t, owned, `{"hooks":{}}`, 0600)
				case "both empty":
					write(t, owned, `{"hooks":{}}`, 0600)
					write(t, other, `{"hooks":{}}`, 0600)
				case "incomplete owned":
					write(t, owned, `{"hooks":{"Stop":[]}}`, 0600)
				case "foreign owned", "foreign other":
					raw, err := codexmanaged.TemplateJSON("/enterprise/other-agent")
					if err != nil {
						t.Fatal(err)
					}
					path := owned
					if state == "foreign other" {
						path = other
					}
					write(t, path, string(raw), 0600)
				case "malformed owned":
					write(t, owned, "{", 0600)
				case "malformed other":
					write(t, other, "{", 0600)
				}
				var out bytes.Buffer
				healthy := diagnose(&out, opts.Scope, defs, func(id string) bool { return id == "codex" }, filepath.Join(home, ".codex", "config.toml"), other)
				// A layer without Kontext hooks is inert; two runnable complete
				// layers run every hook twice, whatever binaries they name.
				wantHealthy := state == "only owned" || state == "only other" || state == "empty owned" || state == "incomplete owned" || state == "foreign owned" || state == "foreign other"
				if healthy != wantHealthy {
					t.Fatalf("healthy=%v, want %v: %s", healthy, wantHealthy, &out)
				}
				twice := state == "same binary" || state == "different binary"
				wantWarnings := 0
				if twice && scope == System {
					wantWarnings = 1
					warning := "Codex hooks: another Kontext install also hooks Codex (~/.codex/hooks.json → " + otherBinary + "); run kontext setup --uninstall on an organization-managed Mac\n"
					if !strings.Contains(out.String(), warning) {
						t.Fatal(&out)
					}
				}
				if twice && scope == User {
					warning := "Codex hooks: SessionStart, PreToolUse, PostToolUse, UserPromptSubmit, Stop run twice, from " + other + " and " + owned + ". Run `kontext hooks install --scope user` to drop the user copies.\n"
					if !strings.Contains(out.String(), warning) {
						t.Fatal(&out)
					}
				}
				if twice && (strings.Contains(out.String(), "incomplete") || strings.Contains(out.String(), "different binary paths")) {
					t.Fatal(&out)
				}
				if got := strings.Count(out.String(), "another Kontext install"); got != wantWarnings {
					t.Fatalf("warnings=%d, want %d: %s", got, wantWarnings, &out)
				}
				installedLayer := owned
				switch state {
				case "only other", "empty owned", "incomplete owned", "foreign owned", "malformed owned":
					installedLayer = other
				case "both empty":
					installedLayer = ""
				}
				if installed := "Codex hooks: installed (" + installedLayer + "; binary " + opts.Binary + ")\n"; installedLayer != "" && !strings.Contains(out.String(), installed) {
					t.Fatal(&out)
				}
			})
		}
	}
}

// An installed Codex set without UserPromptSubmit mints no turns; doctor says
// what that costs next to the hook-health line.
func TestDoctorNamesMissingCodexPromptHook(t *testing.T) {
	opts, defs := fixture(t, User)
	if err := runDefinitions(opts, defs, false); err != nil {
		t.Fatal(err)
	}
	owned := defs[1].Files[0].Path
	var settings map[string]any
	if err := json.Unmarshal([]byte(read(t, owned)), &settings); err != nil {
		t.Fatal(err)
	}
	delete(settings["hooks"].(map[string]any), "UserPromptSubmit")
	raw, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	write(t, owned, string(raw), 0600)
	var out bytes.Buffer
	if diagnose(&out, opts.Scope, defs[1:], func(id string) bool { return id == "codex" }, defs[1].Files[1].Path, "") {
		t.Fatalf("a set without the prompt hook reported healthy: %s", &out)
	}
	want := "Codex hooks: prompt hook missing: turns and type of work unavailable (" + owned + ")\n"
	if !strings.Contains(out.String(), want) {
		t.Fatalf("doctor = %q, want line %q", out.String(), want)
	}
	if err := runDefinitions(opts, defs, false); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	diagnose(&out, opts.Scope, defs[1:], func(id string) bool { return id == "codex" }, defs[1].Files[1].Path, "")
	if strings.Contains(out.String(), "prompt hook missing") {
		t.Fatalf("complete set still reported the prompt hook missing: %s", &out)
	}
}

// A machine-wide file an administrator changes while sudo waits for a password
// must not be overwritten with the plan made before the change.
func TestSystemWriterRechecksAfterAuthorization(t *testing.T) {
	opts, defs := fixture(t, System)
	cursor := defs[2].Files[0].Path
	write(t, cursor, `{"version":1,"hooks":{}}`, 0644)
	const admin = `{"version":1,"hooks":{"stop":[{"command":"/opt/audit/hook"}]}}`
	opts.WriteSystem = func(path string, data []byte, unchanged func() error) error {
		if path == cursor {
			write(t, cursor, admin, 0644) // the administrator's edit lands during the prompt
		}
		if err := unchanged(); err != nil {
			return err
		}
		return os.WriteFile(path, data, 0644)
	}
	if err := runDefinitions(opts, defs[2:], false); err == nil || !strings.Contains(err.Error(), "changed during hook installation") {
		t.Fatalf("runDefinitions() = %v, want a changed-file error", err)
	}
	if got := read(t, cursor); got != admin {
		t.Fatalf("Cursor hooks = %s, want the administrator's edit kept", got)
	}
}

// Cursor runs every hooks file without deduplicating, so each event must carry
// exactly one runnable Kontext hook across the machine-wide and user files.
func TestUserCursorCoversWhatTheMachineFileDoesNot(t *testing.T) {
	for _, tc := range []struct {
		name          string
		drop          string // event removed from the earlier machine-wide set
		deadBinary    bool
		wantUserHooks int
	}{
		{name: "complete machine-wide set", wantUserHooks: 0},
		{name: "machine-wide set without stop", drop: "stop", wantUserHooks: 1},
		{name: "machine-wide binary deleted", deadBinary: true, wantUserHooks: len(cursormanaged.Events)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts, defs := fixture(t, User)
			legacy := filepath.Join(t.TempDir(), "old", "kontext")
			write(t, legacy, "#!/bin/sh\n", 0755)
			machine := map[string]any{}
			if err := cursormanaged.MergeManagedHooks(machine, legacy); err != nil {
				t.Fatal(err)
			}
			delete(machine["hooks"].(map[string]any), tc.drop)
			raw, _ := json.Marshal(machine)
			write(t, machineCursorHooks, string(raw), 0644)
			if tc.deadBinary {
				if err := os.Remove(legacy); err != nil {
					t.Fatal(err)
				}
			}
			if err := runDefinitions(opts, defs, false); err != nil {
				t.Fatal(err)
			}
			user := defs[2].Files[0].Path
			data, _ := os.ReadFile(user)
			if got := len(cursormanaged.Coverage(data)); got != tc.wantUserHooks {
				t.Fatalf("user file covers %d events, want %d: %s", got, tc.wantUserHooks, data)
			}
			var out bytes.Buffer
			if !diagnoseCursorLayers(&out, user, machineCursorHooks) {
				t.Fatalf("doctor: %s", &out)
			}
			if err := runDefinitions(opts, defs, false); err != nil {
				t.Fatal(err)
			}
			if again, _ := os.ReadFile(user); !bytes.Equal(again, data) {
				t.Fatal("a second run rewrote the user file")
			}
		})
	}
}

// A machine-wide file the check refuses covers nothing, so the user file keeps
// every event instead of leaving them to a file that doesn't count.
func TestUserCodexKeepsItsHooksWhenTheMachineFileIsRefused(t *testing.T) {
	opts, defs := fixture(t, User)
	codex := defs[1:2]
	binary := filepath.Join(t.TempDir(), "old", "kontext")
	write(t, binary, "#!/bin/sh\n", 0755)
	raw, err := json.Marshal(codexmanaged.Template(binary))
	if err != nil {
		t.Fatal(err)
	}
	write(t, machineCodexHooks, string(raw), 0644)
	previous := readCodexLayer
	readCodexLayer = func(string) ([]byte, error) { return nil, errors.New("refused") }
	t.Cleanup(func() { readCodexLayer = previous })
	if err := runDefinitions(opts, codex, false); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(codex[0].Files[0].Path)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(codexmanaged.Coverage(data)); got != 5 {
		t.Fatalf("user file covers %d events, want 5: %s", got, data)
	}
}

// Codex runs its System layer's hooks.json and the user's without
// deduplicating, so the user file leaves out, and drops its copies of, what a
// runnable machine-wide Kontext hook covers. Both channels, then a rerun.
func TestUserCodexCoversWhatTheMachineFileDoesNot(t *testing.T) {
	for _, tc := range []struct {
		name               string
		machine, user      bool   // Kontext's hooks in each file before the run
		foreign            bool   // the user's own Stop hook next to Kontext's
		drop               string // event left out of the machine-wide set
		deadBinary         bool
		unloadable         bool // a top-level key Codex rejects the file for
		wantUserHooks      int
		wantAction, reason string
	}{
		{name: "machine-wide hooks only", machine: true, wantAction: "skip", reason: "covered"},
		{name: "user hooks only", wantUserHooks: 5, wantAction: "write", reason: "missing"},
		{name: "both", machine: true, user: true, wantAction: "remove", reason: "covered"},
		{name: "both, with the user's own hook", machine: true, user: true, foreign: true, wantAction: "write", reason: "covered"},
		{name: "machine-wide binary missing", machine: true, user: true, deadBinary: true, wantUserHooks: 5, wantAction: "skip", reason: "unchanged"},
		{name: "machine-wide set without the prompt hook", machine: true, user: true, drop: "UserPromptSubmit", wantUserHooks: 1, wantAction: "write", reason: "stale"},
		{name: "machine-wide file Codex does not load", machine: true, unloadable: true, wantUserHooks: 5, wantAction: "write", reason: "missing"},
	} {
		for _, setup := range []bool{false, true} {
			t.Run(tc.name+map[bool]string{false: "/hooks install", true: "/setup"}[setup], func(t *testing.T) {
				opts, defs := fixture(t, User)
				opts.Setup = setup
				codex := defs[1:2]
				user := codex[0].Files[0].Path
				if tc.user {
					if err := runDefinitions(opts, codex, false); err != nil {
						t.Fatal(err)
					}
				}
				if tc.foreign {
					settings, err := codexmanaged.ReadHooks(user)
					if err != nil {
						t.Fatal(err)
					}
					hooks := settings["hooks"].(map[string]any)
					hooks["Stop"] = append(hooks["Stop"].([]any), map[string]any{"hooks": []any{map[string]any{"type": "command", "command": "/usr/local/bin/audit-stop"}}})
					if err := codexmanaged.WriteHooks(user, settings); err != nil {
						t.Fatal(err)
					}
				}
				if tc.machine {
					legacy := filepath.Join(t.TempDir(), "old", "kontext")
					write(t, legacy, "#!/bin/sh\n", 0755)
					machine := codexmanaged.Template(legacy)
					delete(machine.Hooks, tc.drop)
					raw, _ := json.Marshal(machine)
					if tc.unloadable {
						raw = append([]byte(`{"version":1,`), raw[1:]...)
					}
					write(t, machineCodexHooks, string(raw), 0644)
					if tc.deadBinary {
						if err := os.Remove(legacy); err != nil {
							t.Fatal(err)
						}
					}
				}
				var got Result
				opts.Report = func(r Result) {
					if r.File.Kind == "codex" {
						got = r
					}
				}
				if err := runDefinitions(opts, codex, false); err != nil {
					t.Fatal(err)
				}
				if got.Action != tc.wantAction || got.Reason != tc.reason {
					t.Fatalf("result %s/%s, want %s/%s", got.Action, got.Reason, tc.wantAction, tc.reason)
				}
				data, err := os.ReadFile(user)
				if got := len(codexmanaged.Coverage(data)); got != tc.wantUserHooks {
					t.Fatalf("user file covers %d events, want %d: %s", got, tc.wantUserHooks, data)
				}
				if tc.wantUserHooks == 0 && !tc.foreign && !os.IsNotExist(err) {
					t.Fatalf("user file left behind without Kontext's hooks: %v %s", err, data)
				}
				if tc.foreign && !strings.Contains(string(data), "/usr/local/bin/audit-stop") {
					t.Fatalf("the user's own hook was dropped: %s", data)
				}
				// Every event runs once; doctor fails only on the dead or
				// unloadable machine-wide file, never on the user file.
				var out bytes.Buffer
				if healthy := diagnoseCodexHooks(&out, User, user, machineCodexHooks); healthy != (!tc.deadBinary && !tc.unloadable) || strings.Contains(out.String(), "run twice") || strings.Contains(out.String(), promptHookMissing) {
					t.Fatalf("doctor: %s", &out)
				}
				if err := runDefinitions(opts, codex, false); err != nil {
					t.Fatal(err)
				}
				if again, _ := os.ReadFile(user); !bytes.Equal(again, data) || got.Action != "skip" {
					t.Fatalf("a second run changed the user file (%s): %s", got.Action, again)
				}
			})
		}
	}
}

// Before the fix the user file repeated every machine-wide Codex hook, and
// doctor called both copies healthy.
func TestDoctorNamesCodexHooksThatRunTwice(t *testing.T) {
	opts, defs := fixture(t, User)
	user := defs[1].Files[0].Path
	for _, path := range []string{user, machineCodexHooks} {
		raw, err := codexmanaged.TemplateJSON(opts.Binary)
		if err != nil {
			t.Fatal(err)
		}
		write(t, path, string(raw), 0644)
	}
	var out bytes.Buffer
	if diagnoseCodexHooks(&out, User, user, machineCodexHooks) {
		t.Fatalf("doctor called duplicate hooks healthy: %s", &out)
	}
	want := "Codex hooks: SessionStart, PreToolUse, PostToolUse, UserPromptSubmit, Stop run twice, from " + machineCodexHooks + " and " + user + ". Run `kontext hooks install --scope user` to drop the user copies.\n"
	if !strings.Contains(out.String(), want) {
		t.Fatalf("doctor = %q, want line %q", &out, want)
	}
	if err := runDefinitions(opts, defs[1:2], false); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if !diagnoseCodexHooks(&out, User, user, machineCodexHooks) {
		t.Fatalf("doctor after the fix: %s", &out)
	}
}

// A broken Kontext hook in the machine-wide file, here a Stop hook that runs
// session-start, leaves the file's other hooks running, though they name two
// binaries. The user install adds only Stop, and doctor counts the same: every
// event once, with the broken hook named instead of events called missing.
func TestCodexInstallAndDoctorAgreeOnABrokenMachineHook(t *testing.T) {
	opts, defs := fixture(t, User)
	codex := defs[1:2]
	user := codex[0].Files[0].Path
	first, second := filepath.Join(t.TempDir(), "kontext"), filepath.Join(t.TempDir(), "kontext")
	for _, binary := range []string{first, second} {
		write(t, binary, "#!/bin/sh\n", 0755)
	}
	machine := codexmanaged.Template(first)
	machine.Hooks["Stop"] = machine.Hooks["SessionStart"]
	machine.Hooks["PreToolUse"] = codexmanaged.Template(second).Hooks["PreToolUse"]
	raw, _ := json.Marshal(machine)
	write(t, machineCodexHooks, string(raw), 0644)

	if err := runDefinitions(opts, codex, false); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(user)
	if covered := codexmanaged.Coverage(data); err != nil || len(covered) != 1 || len(covered["Stop"]) != 1 {
		t.Fatalf("user file = %s, %v; want Stop alone", data, err)
	}
	installation, err := codexmanaged.InspectInstallation(codexmanaged.InstallationPaths{SystemHooks: machineCodexHooks, UserHooks: user})
	if !installation.Complete() || len(installation.Layers) != 2 || err == nil {
		t.Fatalf("installation = %+v, %v; want both layers, complete, with the broken hook named", installation, err)
	}
	var out bytes.Buffer
	diagnoseCodexHooks(&out, User, user, machineCodexHooks)
	if !strings.Contains(out.String(), `Stop hook uses "session-start", want "stop"`) || strings.Contains(out.String(), "missing") || strings.Contains(out.String(), "run twice") {
		t.Fatalf("doctor = %s", &out)
	}
}

// A machine-wide Stop hook naming a removed binary runs nothing, though the
// file's other hooks name one that runs. The user install keeps Stop, and
// doctor counts it once instead of saying it runs from both files.
func TestCodexInstallAndDoctorAgreeOnAMachineHookWithARemovedBinary(t *testing.T) {
	opts, defs := fixture(t, User)
	codex := defs[1:2]
	user := codex[0].Files[0].Path
	live := filepath.Join(t.TempDir(), "kontext")
	write(t, live, "#!/bin/sh\n", 0755)
	machine := codexmanaged.Template(live)
	machine.Hooks["Stop"] = codexmanaged.Template(filepath.Join(t.TempDir(), "removed", "kontext")).Hooks["Stop"]
	raw, _ := json.Marshal(machine)
	write(t, machineCodexHooks, string(raw), 0644)

	if err := runDefinitions(opts, codex, false); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(user)
	if covered := codexmanaged.Coverage(data); err != nil || len(covered) != 1 || len(covered["Stop"]) != 1 {
		t.Fatalf("user file = %s, %v; want Stop alone", data, err)
	}
	var out bytes.Buffer
	diagnoseCodexHooks(&out, User, user, machineCodexHooks)
	if !strings.Contains(out.String(), "different binary paths") || strings.Contains(out.String(), "missing") || strings.Contains(out.String(), "run twice") {
		t.Fatalf("doctor = %s", &out)
	}
}

// The reverse: the machine-wide file's first hooks name a removed binary and
// its Stop hook one that runs. Doctor still counts that Stop, so a stale user
// copy of it shows as running twice, and the suggested reinstall clears it.
func TestCodexDoctorCountsAMachineHookBesideARemovedBinary(t *testing.T) {
	opts, defs := fixture(t, User)
	codex := defs[1:2]
	user := codex[0].Files[0].Path
	live := filepath.Join(t.TempDir(), "kontext")
	write(t, live, "#!/bin/sh\n", 0755)
	machine := codexmanaged.Template(filepath.Join(t.TempDir(), "removed", "kontext"))
	machine.Hooks["Stop"] = codexmanaged.Template(live).Hooks["Stop"]
	raw, _ := json.Marshal(machine)
	write(t, machineCodexHooks, string(raw), 0644)
	stale, err := codexmanaged.TemplateJSON(opts.Binary)
	if err != nil {
		t.Fatal(err)
	}
	write(t, user, string(stale), 0644)

	var out bytes.Buffer
	diagnoseCodexHooks(&out, User, user, machineCodexHooks)
	want := "Codex hooks: Stop run twice, from " + machineCodexHooks + " and " + user + "."
	if !strings.Contains(out.String(), want) || !strings.Contains(out.String(), "installed ("+machineCodexHooks+"; binary "+live+")") {
		t.Fatalf("doctor = %s, want %q", &out, want)
	}
	if err := runDefinitions(opts, codex, false); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	diagnoseCodexHooks(&out, User, user, machineCodexHooks)
	if strings.Contains(out.String(), "run twice") || strings.Contains(out.String(), "missing") {
		t.Fatalf("doctor after the reinstall = %s", &out)
	}
}

// writeMixedMachineSources leaves Stop and SubagentStop out of the drop-in and
// puts them in managed-settings.json with another binary, as an organization's
// settings next to an earlier self-serve drop-in would.
func writeMixedMachineSources(t *testing.T, dropin, dropinBinary, otherBinary string) {
	t.Helper()
	full := claudemanaged.Template(dropinBinary)
	other := claudemanaged.Template(otherBinary)
	moved := claudemanaged.Settings{Hooks: map[string][]claudemanaged.MatcherGroup{}}
	for _, event := range []string{"Stop", "SubagentStop"} {
		delete(full.Hooks, event)
		moved.Hooks[event] = other.Hooks[event]
	}
	for path, settings := range map[string]claudemanaged.Settings{dropin: full, filepath.Join(filepath.Dir(filepath.Dir(dropin)), "managed-settings.json"): moved} {
		data, err := json.Marshal(settings)
		if err != nil {
			t.Fatal(err)
		}
		write(t, path, string(data), 0644)
	}
}

func TestUserClaudeCopyMirrorsMixedMachineSources(t *testing.T) {
	opts, defs := fixture(t, User)
	alias := filepath.Join(t.TempDir(), "other", "kontext")
	write(t, alias, "#!/bin/sh\n", 0755)
	writeMixedMachineSources(t, machineClaudeDropIn, opts.Binary, alias)
	if err := runDefinitions(opts, defs[:1], false); err != nil {
		t.Fatal(err)
	}
	user := read(t, defs[0].Files[0].Path)
	if !strings.Contains(user, "'"+alias+"' hook 'stop'") || !strings.Contains(user, "'"+opts.Binary+"' hook 'pre-tool-use'") {
		t.Fatalf("user copy does not repeat each machine-wide handler:\n%s", user)
	}
	var out bytes.Buffer
	if !diagnose(&out, User, defs[:1], func(string) bool { return true }, "", "") {
		t.Fatalf("doctor rejected the mirrored copy: %s", &out)
	}
	if err := runDefinitions(opts, defs[:1], false); err != nil {
		t.Fatal(err)
	}
	if read(t, defs[0].Files[0].Path) != user {
		t.Fatal("a second install rewrote the mirrored copy")
	}
}

// Claude merges every drop-in in managed-settings.d, and a handler written as a
// command with args runs like the one-string form, so the user copy repeats it.
// The exec-form path holds a space, and one handler carries an `if` condition
// Kontext never writes itself; the copy keeps both.
func TestUserClaudeCopyMirrorsEveryMachineDropIn(t *testing.T) {
	opts, defs := fixture(t, User)
	binary := filepath.Join(t.TempDir(), "Kontext CLI", "kontext")
	write(t, binary, "#!/bin/sh\n", 0755)
	org := claudemanaged.Template(binary)
	for name, groups := range org.Hooks {
		for i := range groups {
			for j := range groups[i].Hooks {
				h := &groups[i].Hooks[j]
				fields, _ := agenthooks.SplitCommand(h.Command)
				h.Command, h.Args, h.Timeout = fields[0], fields[1:], 30
				if name == "PreToolUse" {
					h.Extra = map[string]any{"if": "Bash(*)"}
				}
			}
		}
		org.Hooks[name] = groups
	}
	data, _ := json.Marshal(org)
	write(t, filepath.Join(filepath.Dir(machineClaudeDropIn), "10-org.json"), string(data), 0644)
	if err := runDefinitions(opts, defs[:1], false); err != nil {
		t.Fatal(err)
	}
	user := read(t, defs[0].Files[0].Path)
	var got claudemanaged.Settings
	if err := json.Unmarshal([]byte(user), &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Hooks, org.Hooks) {
		t.Fatalf("user copy does not repeat the other drop-in's handlers:\n%s", user)
	}
	var out bytes.Buffer
	if !diagnose(&out, User, defs[:1], func(string) bool { return true }, "", "") {
		t.Fatalf("doctor rejected the mirrored copy: %s", &out)
	}
	if err := runDefinitions(opts, defs[:1], false); err != nil {
		t.Fatal(err)
	}
	if read(t, defs[0].Files[0].Path) != user {
		t.Fatal("a second install rewrote the mirrored copy")
	}
}

// A dotfiles link whose file held only Kontext's Cursor hooks stays a link
// when a complete machine-wide set makes the user copy redundant.
func TestUserCursorLinkSurvivesWhenTheMachineFileCoversEverything(t *testing.T) {
	opts, defs := fixture(t, User)
	machine := map[string]any{}
	if err := cursormanaged.MergeManagedHooks(machine, opts.Binary); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(machine)
	write(t, machineCursorHooks, string(raw), 0644)
	target := filepath.Join(t.TempDir(), "dotfiles", "hooks.json")
	write(t, target, string(raw), 0644)
	user := defs[2].Files[0].Path
	if err := os.MkdirAll(filepath.Dir(user), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, user); err != nil {
		t.Fatal(err)
	}
	if err := runDefinitions(opts, defs, false); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(user); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("user hooks link replaced or removed: %v", err)
	}
	if got := cursormanaged.Coverage([]byte(read(t, target))); len(got) != 0 {
		t.Fatalf("link target still runs %d Kontext hooks next to the machine-wide set", len(got))
	}
}

// The daemon's background repair never follows a machine-wide file into a
// privacy-guarded folder.
func TestUserInstallSkipsGuardedMachineFiles(t *testing.T) {
	enabled := privacyfolder.Enabled
	privacyfolder.Enabled = true
	t.Cleanup(func() { privacyfolder.Enabled = enabled })
	opts, defs := fixture(t, User)
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, link := range []string{machineClaudeDropIn, machineCursorHooks} {
		target := filepath.Join(home, "Documents", filepath.Base(link))
		write(t, target, "{not json", 0644)
		if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	if got := machineClaudeSources(opts); len(got) != 0 {
		t.Fatalf("read %d machine-wide Claude files through a guarded link", len(got))
	}
	if got := machineCursorCoverage(opts); got != nil {
		t.Fatalf("read the machine-wide Cursor file through a guarded link: %v", got)
	}
	if err := runDefinitions(opts, defs, false); err != nil {
		t.Fatal(err)
	}
}

// The daemon repairs the files setup wrote, which ignores CODEX_HOME.
func TestSetupPathsIgnoreCodexHome(t *testing.T) {
	opts, _ := fixture(t, User)
	opts.Home, opts.SetupPaths = t.TempDir(), true
	other := t.TempDir()
	t.Setenv("CODEX_HOME", other)
	if err := Install(opts); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(opts.Home, ".codex", "hooks.json")); err != nil {
		t.Fatalf("~/.codex/hooks.json not written: %v", err)
	}
	if _, err := os.Stat(filepath.Join(other, "hooks.json")); !os.IsNotExist(err) {
		t.Fatalf("wrote into CODEX_HOME: %v", err)
	}
}

// A machine-wide event with a runnable Kontext hook stays covered when another
// Kontext hook for it names a removed binary; otherwise the user file adds the
// event again and Codex runs it twice.
func TestMachineCodexCoverageCountsAnyRunnableHook(t *testing.T) {
	opts, _ := fixture(t, User)
	live := filepath.Join(t.TempDir(), "kontext")
	write(t, live, "#!/bin/sh\n", 0755)
	machine := codexmanaged.Template(live)
	dead := codexmanaged.Template(filepath.Join(t.TempDir(), "removed", "kontext"))
	for name, groups := range machine.Hooks {
		machine.Hooks[name] = append(groups, dead.Hooks[name]...)
	}
	raw, _ := json.Marshal(machine)
	write(t, machineCodexHooks, string(raw), 0644)
	if got := machineCodexCoverage(opts); len(got) != len(codexmanaged.SupportedEvents) {
		t.Fatalf("covered %v, want every event", got)
	}
}

// The daemon repairs one agent per pass with a Skip filter, so asking about
// every agent on every pass would scan each one four times a minute.
func TestSkipAgentAsksOnlyAboutAgentsThePassReaches(t *testing.T) {
	hermetic.NotOnWindows(t, "ENG-1001", "skipping an agent is about the Codex and Cursor files, which Windows doesn't install yet")
	home := t.TempDir()
	t.Setenv("CODEX_HOME", "")
	binary := filepath.Join(t.TempDir(), "kontext")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	skipCalls := map[string]int{}
	var asked []string
	err := Install(Options{
		Scope: User, Home: home, Binary: binary, NoBackup: true,
		Skip: func(file File) bool {
			skipCalls[file.Path]++
			return file.Kind != "codex" && file.Kind != "feature"
		},
		SkipAgent: func(agent string) bool { asked = append(asked, agent); return true },
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(asked, []string{"codex"}) {
		t.Fatalf("asked about %v", asked)
	}
	for path, calls := range skipCalls {
		if calls != 1 {
			t.Fatalf("Skip called %d times for %s", calls, path)
		}
	}
	if _, err := os.Stat(filepath.Join(home, ".codex")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("absent agent got a folder: %v", err)
	}
}

// Without a home folder (an MDM runs scripts as root with an empty
// environment) a machine-wide diagnosis has no user files to read. Their
// names must not be read relative to the working directory instead.
func TestSystemDiagnosisWithoutHomeIgnoresTheWorkingDirectory(t *testing.T) {
	t.Setenv("CODEX_HOME", "")
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	agents := map[string][2]string{"claude_code": {"claude", "Claude.app"}, "codex": {"codex", "Codex.app"}, "cursor": {"cursor-agent", "Cursor.app"}, "antigravity": {"agy", "Antigravity.app"}, "opencode": {"opencode", "OpenCode.app"}}
	decoy := t.TempDir()
	for _, dir := range []string{".local/bin", ".codex"} {
		if err := os.MkdirAll(filepath.Join(decoy, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, names := range agents {
		if err := os.WriteFile(filepath.Join(decoy, ".local", "bin", names[0]), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(decoy, "Applications", names[1]), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(decoy, ".codex", "config.toml"), []byte("[features]\nhooks = false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	present := map[string]bool{}
	for agent := range agents {
		present[agent] = AgentPresent(agent, "")
	}
	t.Chdir(decoy)
	for agent := range agents {
		if AgentPresent(agent, "") != present[agent] {
			t.Errorf("%s: found in the working directory", agent)
		}
	}
	var out bytes.Buffer
	Diagnose(&out, System, "", nil)
	for _, relative := range []string{"must be absolute", "(.codex", "(.claude"} {
		if strings.Contains(out.String(), relative) {
			t.Errorf("system diagnosis read a path relative to the working directory (%q):\n%s", relative, &out)
		}
	}
	out.Reset()
	if Diagnose(&out, User, "", nil) || !strings.Contains(out.String(), "home directory") {
		t.Errorf("user diagnosis without a home folder:\n%s", &out)
	}
}
