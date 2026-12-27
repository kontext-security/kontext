package mcpconfig

import (
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/kontext-security/kontext/internal/privacyfolder"
	"github.com/kontext-security/kontext/pkg/agentauthority"
	"github.com/kontext-security/kontext/pkg/agentauthority/readers"
)

// OpenCode merges by the original config key, then flattens names for
// tool calls. Resolve only one unambiguous active prefix after merging.
func (r *Resolver) openCodeURL(home, cwd, toolName string) string {
	server, tool, ok := strings.Cut(toolName, "__")
	if !ok || tool == "" || os.Getenv("OPENCODE_CONFIG_CONTENT") != "" {
		return ""
	}
	project := agentauthority.OpenCodeProjectConfigFiles(home, cwd)
	if project == nil {
		return ""
	}
	base := os.Getenv("XDG_CONFIG_HOME")
	if !filepath.IsAbs(base) {
		base = filepath.Join(home, ".config")
	}
	files := agentauthority.OpenCodeConfigFiles(filepath.Join(base, "opencode"))
	if path := os.Getenv("OPENCODE_CONFIG"); path != "" {
		files = append(files, path)
	}
	files = append(files, project...)
	files = append(files, agentauthority.OpenCodeConfigFiles(filepath.Join(home, ".opencode"))...)
	if dir := os.Getenv("OPENCODE_CONFIG_DIR"); dir != "" {
		files = append(files, agentauthority.OpenCodeConfigFiles(dir)...)
	}
	flat := server + "_" + tool
	matches := map[string]string{}
	for _, path := range files {
		// An unreadable project file may replace a user-scope server.
		if !filepath.IsAbs(path) || privacyfolder.Guarded(home, path) {
			return ""
		}
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		// Avoid parsing special files or unbounded project-controlled data.
		const maxBytes = 1 << 20
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxBytes {
			return ""
		}
		entries, ok := loadHead(r, path, maxBytes, openCodeServers)
		if !ok {
			return ""
		}
		for name, entry := range entries {
			if !strings.HasPrefix(flat, normalize(name)+"_") {
				continue
			}
			if !entry.active {
				delete(matches, name)
			} else {
				matches[name] = entry.url
			}
		}
	}
	if len(matches) == 1 {
		for name, url := range matches {
			if normalize(name) == server {
				return url
			}
		}
	}
	return ""
}

// Only retain information the catalog needs. Local servers still count
// towards prefix collisions, and a disabled server shadows its old entry.
type openCodeServer struct {
	active bool
	url    string
}

func openCodeServers(data []byte) (map[string]openCodeServer, error) {
	config, err := readers.OpenCodeConfig(data)
	if err != nil {
		return nil, err
	}
	entries := make(map[string]openCodeServer, len(config.MCPServers))
	for name, server := range config.MCPServers {
		entry := openCodeServer{active: server.Command != "" || server.URL != ""}
		raw := strings.TrimSpace(server.URL)
		u, err := url.Parse(raw)
		if err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" &&
			u.User == nil && !strings.ContainsAny(raw, "\\{}") {
			u.RawQuery, u.Fragment, u.ForceQuery = "", "", false
			entry.url = u.String()
		}
		entries[name] = entry
	}
	return entries, nil
}
