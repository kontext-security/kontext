package agentauthority

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"strings"

	"github.com/kontext-security/kontext/pkg/agentauthority/readers"
)

// OpenCodeConfigFiles lists configuration files in increasing precedence.
func OpenCodeConfigFiles(dir string) []string {
	return []string{filepath.Join(dir, "opencode.json"), filepath.Join(dir, "opencode.jsonc")}
}

func (g *guard) openCode(a *Agent, base string, absent bool, projects func(context.Context) ([]string, error)) {
	// Only fixed filenames under home, or an explicitly named configuration
	// file, can extend the scanner's allowlist. Never follow config contents.
	roots := g.roots
	defer func() { g.roots = roots }()
	xdg := os.Getenv("XDG_CONFIG_HOME")
	if !filepath.IsAbs(xdg) {
		xdg = filepath.Join(g.home, ".config")
	}
	global := filepath.Join(xdg, "opencode")
	override := strings.TrimSpace(os.Getenv("OPENCODE_CONFIG_DIR"))
	if override != "" {
		base = global
	}
	files := OpenCodeConfigFiles(base)
	if path := os.Getenv("OPENCODE_CONFIG"); filepath.IsAbs(path) && within(g.home, path) && (filepath.Ext(path) == ".json" || filepath.Ext(path) == ".jsonc") {
		files = append(files, path)
		g.roots = append(g.roots, path)
	}
	dirs := []string{filepath.Join(g.home, ".opencode")}
	if dir := configPath(g.home, override); override != "" && dir != g.home && within(g.home, dir) {
		dirs = append(dirs, dir)
	} else if override != "" {
		g.skip()
		g.fail(ReasonPermissionDenied)
	}
	for _, dir := range dirs {
		files = append(files, OpenCodeConfigFiles(dir)...)
	}
	if base == global || base == filepath.Join(g.home, ".config", "opencode") {
		dirs = append(dirs, base)
	}
	for _, dir := range dirs {
		if within(g.home, dir) {
			g.roots = append(g.roots, OpenCodeConfigFiles(dir)...)
		}
	}

	plugins := map[string]bool{}
	read := func(data []byte) (readers.PermissionConfig, error) {
		return readers.OpenCodeConfigWithGrants(data, safeGrant)
	}
	rules := map[string]string{}
	for _, c := range g.permissionLayers(a, files, nil, read) {
		maps.Copy(plugins, c.PluginStates)
		if c.ReplaceBashRules {
			clear(rules)
		}
		maps.Copy(rules, c.BashRules)
	}
	for _, pattern := range keys(rules) {
		switch rules[pattern] {
		case "allow":
			if risk := grantRisk(pattern); risk != "" {
				a.Permissions.Allow = append(a.Permissions.Allow, Grant{pattern, risk})
			}
		case "deny":
			a.Permissions.DenyCount++
		}
	}
	if !absent && projects != nil {
		locations, err := projects(g.ctx)
		if err != nil {
			g.fail(ReasonFor(err))
		}
		if len(locations) > 32 {
			g.report.Coverage.Limits = append(g.report.Coverage.Limits, "opencode: projects limited to 32")
			g.fail(ReasonWalkLimit)
			locations = locations[:32]
		}
		for _, cwd := range locations {
			if g.ctx.Err() != nil || !filepath.IsAbs(cwd) || !within(g.home, cwd) || cwd == g.home {
				continue
			}
			paths := OpenCodeProjectConfigFiles(g.home, cwd)
			if paths == nil {
				g.fail(ReasonPermissionDenied)
				continue
			}
			project := safe(filepath.Base(cwd), 128)
			g.roots = append(g.roots, paths...)
			for _, c := range g.permissionLayers(a, paths, &project, read) {
				maps.Copy(plugins, c.PluginStates)
			}
			for _, path := range paths {
				dir := filepath.Dir(path)
				if filepath.Base(dir) == ".opencode" {
					dirs = append(dirs, dir)
				}
			}
		}
	}

	// List module names, never open JavaScript, resolve imports or load code.
	g.use(a.ID, "plugins")
	seen := map[string]bool{}
	for _, dir := range dirs {
		if seen[dir] || !within(g.home, dir) {
			continue
		}
		seen[dir] = true
		for _, folder := range []string{"plugin", "plugins"} {
			path := filepath.Join(dir, folder)
			g.roots = append(g.roots, path)
			for _, entry := range g.entries(path) {
				ext := filepath.Ext(entry.Name())
				if !entry.Type().IsRegular() || (ext != ".js" && ext != ".ts") || (absent && entry.Name() == "kontext.js") {
					continue
				}
				if name := safe(entry.Name(), 128); validText(name) {
					plugins[name] = true
				}
			}
		}
	}
	for _, name := range keys(plugins) {
		if clean := safe(name, 128); validText(clean) {
			a.Plugins = append(a.Plugins, Plugin{Name: clean, Enabled: plugins[name]})
		}
	}
}
