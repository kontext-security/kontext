// Package mcpconfig finds the URL an agent's configuration gives an MCP
// server, so the tool catalog can identify the server by where it points
// instead of by the name the operator gave it. It reuses the agent config
// parsers in pkg/agentauthority/readers.
//
// Sources, highest precedence first:
//
//   - Claude Code: the managed managed-mcp.json (it takes exclusive control
//     when deployed), then the session project's local entry in
//     ~/.claude.json (projects[dir].mcpServers) and its .mcp.json, then the
//     user mcpServers in ~/.claude.json, then installed plugins' MCP
//     servers. The project is the deepest directory at or above the hook's
//     cwd that ~/.claude.json records.
//   - Claude Cowork: Claude Desktop's claude_desktop_config.json.
//   - claude.ai connectors in Claude Desktop sessions, whose tools are named
//     mcp__<connector-uuid>__<tool>: the connector's URL and name in the
//     Desktop session record (claude-code-sessions/ for Code tab sessions,
//     local-agent-mode-sessions/ for Cowork) whose cliSessionId is the
//     hook's session id. Cowork records may carry only the name. When no
//     record of the session lists the connector, its name in the
//     endpoint's last authority scan.
//   - claude.ai connectors in the Claude Code CLI, whose tools are named
//     mcp__claude_ai_<Name>__<tool>: the connector's URL in the newest
//     Desktop session record of the claude.ai organization the CLI is
//     signed in to (oauthAccount in ~/.claude.json) that lists the name.
//   - Codex: config.toml [mcp_servers].
//   - OpenCode: config directory, user and project .opencode folders,
//     project files, custom config and global settings.
//
// The first source that defines a server wins whole, so a stdio entry
// shadows a URL in a lower scope. A server that no source lists, a stdio
// server, a URL that does not parse and a lookup that stalls all return "",
// and the catalog falls back to the server name.
//
// On macOS a config inside a folder the system guards with a privacy prompt
// is never read (see package privacyfolder), and a session working in one
// resolves only connectors.
package mcpconfig

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/kontext-security/kontext/internal/platform"
	"github.com/kontext-security/kontext/internal/privacyfolder"
	"github.com/kontext-security/kontext/pkg/agentauthority"
	"github.com/kontext-security/kontext/pkg/agentauthority/readers"
)

// ManagedMCPPath is where Claude Code reads the managed MCP config.
var ManagedMCPPath = filepath.Join(platform.ClaudeManagedDir(), "managed-mcp.json")

// maxConfigBytes bounds one config read. ~/.claude.json grows with history.
const maxConfigBytes = 64 << 20

// recordHeadBytes bounds the read of a Desktop session record for its
// cliSessionId, which Desktop writes second, ahead of the connector list.
const recordHeadBytes = 4 << 10

// lookupTimeout bounds one lookup, so a config on a stalled mount (a
// network drive, an evicted cloud file) costs a hook this long at most.
// maxLookups bounds the lookups still blocked on such a file.
const (
	lookupTimeout = 250 * time.Millisecond
	maxLookups    = 4
)

// Resolver caches parsed config files by modification time and size, so a
// hook pays one stat per file unless the file changed. It is safe for
// concurrent use. The zero value reads the current user's home directory
// and the system managed config.
type Resolver struct {
	Home    string
	Managed string
	// Timeout bounds one lookup; zero means lookupTimeout. Tests that check
	// what a lookup finds set it high, so a slow machine can't turn them into
	// timing tests.
	Timeout time.Duration

	mu      sync.Mutex
	cache   map[string]cachedFile
	scan    func() (agentauthority.Report, bool)
	once    sync.Once
	lookups chan struct{}
	// account is the last account read, and the config it was read from.
	account struct{ config, id string }
}

type cachedFile struct {
	modTime time.Time
	size    int64
	value   any
	ok      bool
}

// SetScan gives the resolver the endpoint's last authority scan, for
// connectors no session record names (see scannedConnector).
func (r *Resolver) SetScan(scan func() (agentauthority.Report, bool)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.scan = scan
}

// Server returns the configured URL of the MCP server behind toolName
// (mcp__<server>__<tool>) for the agent that reported it, or "". name is
// the server's display name when the tool name does not carry it (a Claude
// Desktop connector), else "". cached means that this identity may differ
// from the one active in the session. This includes Claude Desktop's cached
// connector list, the last authority scan and OpenCode configuration read
// separately from its running plugin. A lookup that does not finish
// within the timeout returns nothing.
func (r *Resolver) Server(agent, sessionID, cwd, toolName string) (url, name string, cached bool) {
	if !strings.HasPrefix(toolName, "mcp__") {
		return "", "", false
	}
	type found struct {
		url, name string
		cached    bool
	}
	f, _ := bounded(r, func() found {
		url, name, cached := r.lookup(agent, sessionID, cwd, toolName)
		return found{url, name, cached}
	})
	return f.url, f.name, f.cached
}

// bounded runs read on a worker and waits for it up to the resolver's
// timeout. done is false when the read did not finish in time or no worker
// was free. Such a read may stay blocked on a stalled file, and at most
// maxLookups of them exist at once.
func bounded[T any](r *Resolver, read func() T) (value T, done bool) {
	r.once.Do(func() { r.lookups = make(chan struct{}, maxLookups) })
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = lookupTimeout
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case r.lookups <- struct{}{}:
	case <-timer.C:
		return value, false
	}
	result := make(chan T, 1)
	go func() {
		defer func() { <-r.lookups }()
		result <- read()
	}()
	select {
	case value = <-result:
		return value, true
	case <-timer.C:
		return value, false
	}
}

func (r *Resolver) lookup(agent, sessionID, cwd, toolName string) (url, name string, cached bool) {
	rest, _ := strings.CutPrefix(toolName, "mcp__")
	server, _, ok := strings.Cut(rest, "__")
	if !ok || server == "" {
		return "", "", false
	}
	home := r.Home
	if home == "" {
		var err error
		if home, err = os.UserHomeDir(); err != nil {
			return "", "", false
		}
	}
	switch agent {
	case "claude", "claude-code", "claude_code", "cowork", "claude-cowork", "claude_cowork":
		// Claude Desktop names a claude.ai connector's tools by its UUID. A
		// UUID no session record lists may still be a configured server, and
		// only one no config defines falls back to the last authority scan.
		if uuidPattern.MatchString(server) {
			if url, name, found := r.desktopConnector(home, sessionID, server); found {
				return url, name, false
			}
		}
	}
	switch agent {
	case "claude", "claude-code", "claude_code":
		// The Claude Code CLI names a claude.ai connector's server
		// "claude.ai <Name>", so its tools carry claude_ai_<Name>. A server
		// configured under that name wins, as it would in Claude Code.
		//
		// A session in a guarded folder has project scopes the daemon may
		// not read, so a lower scope that names the server differently could
		// win by mistake; only the connector lookup, which reads no project
		// file, is trusted there.
		url, found := "", false
		if !privacyfolder.Guarded(home, cwd) {
			url, found = r.claude(home, cwd, server)
		}
		if !found && strings.HasPrefix(server, "claude_ai_") {
			url, _ = r.claudeAIConnector(home, server)
			return url, "", url != ""
		}
		if !found {
			name := r.scannedConnector(server)
			return "", name, name != ""
		}
		return url, "", false
	case "cowork", "claude-cowork", "claude_cowork":
		url, found := find(r.servers(filepath.Join(home, "Library/Application Support/Claude/claude_desktop_config.json")), server)
		if !found {
			name := r.scannedConnector(server)
			return "", name, name != ""
		}
		return url, "", false
	}
	if agent == "antigravity" {
		return r.antigravityURL(home, cwd, rest), "", false
	}
	if agent == "opencode" {
		url := r.openCodeURL(home, cwd, rest)
		return url, "", url != ""
	}
	return r.configURL(home, agent, cwd, server), "", false
}

// antigravityURL finds the server a tool name was built from. The adapter spells
// the server's configured name into it as is, so a name can contain "__" and the
// tool name cannot be split at its first separator. As for Cursor, the workspace's
// file wins over the global one, and a workspace in a guarded folder cannot be read.
func (r *Resolver) antigravityURL(home, cwd, toolName string) string {
	if cwd != "" {
		project := filepath.Join(cwd, ".agents", "mcp_config.json")
		if privacyfolder.Guarded(home, project) {
			return ""
		}
		if url, found := findByToolName(r.servers(project), toolName); found {
			return url
		}
	}
	url, _ := findByToolName(r.servers(filepath.Join(home, ".gemini", "config", "mcp_config.json")), toolName)
	return url
}

// findByToolName returns the URL of the configured server whose name begins
// toolName. Two names that both fit leave the URL unknown, as two that normalize
// alike do: judging a call by the wrong server is worse than not knowing it.
func findByToolName(servers map[string]readers.MCP, toolName string) (string, bool) {
	url, found := "", false
	for name, config := range servers {
		if !strings.HasPrefix(toolName, normalize(name)+"__") {
			continue
		}
		if found && strings.TrimSpace(config.URL) != url {
			return "", true
		}
		url, found = strings.TrimSpace(config.URL), true
	}
	return url, found
}

func (r *Resolver) configURL(home, agent, cwd, server string) string {
	switch agent {
	case "claude", "claude-code", "claude_code":
		url, _ := r.claude(home, cwd, server)
		return url
	case "codex":
		dir := os.Getenv("CODEX_HOME")
		if dir == "" {
			dir = filepath.Join(home, ".codex")
		}
		config, _ := load(r, filepath.Join(dir, "config.toml"), readers.Codex)
		url, _ := find(config.MCPServers, server)
		return url
	case "cursor":
		// A project's .cursor/mcp.json wins over the global one. A project in
		// a guarded folder cannot be read and may define the server, so the
		// global file may not stand in for it.
		global := filepath.Join(home, ".cursor", "mcp.json")
		if cwd != "" {
			project := filepath.Join(cwd, ".cursor", "mcp.json")
			if privacyfolder.Guarded(home, project) {
				return ""
			}
			if url, found := find(r.servers(project), server); found {
				return url
			}
		}
		url, _ := find(r.servers(global), server)
		return url
	}
	return ""
}

// claude returns the URL Claude Code's config gives server, and whether any
// source defines it (a stdio server, or definitions that disagree, have no
// URL).
func (r *Resolver) claude(home, cwd, server string) (string, bool) {
	managed := r.Managed
	if managed == "" {
		managed = ManagedMCPPath
	}
	// The first source that defines the server wins whole, as in Claude
	// Code: a stdio entry shadows a URL in a lower scope. A scope that links
	// into a guarded folder cannot be read and may define the server, so no
	// lower scope may stand in for it.
	if privacyfolder.Guarded(r.Home, managed) {
		return "", true
	}
	if url, found := find(r.servers(managed), server); found {
		return url, true
	}
	configDir, userConfig := claudeConfigPaths(home)
	if privacyfolder.Guarded(r.Home, userConfig) {
		return "", true
	}
	root, _ := load(r, userConfig, readers.Claude)
	project := projectRoot(root, cwd)
	url, found := r.claudeScopes(root, configDir, project, server)
	if !filepath.IsAbs(cwd) {
		return url, found
	}
	// Local and project scope belong to the session's project, taken as the
	// deepest directory Claude Code has recorded in ~/.claude.json. Another
	// ancestor that defines the server differently may be the real project
	// (a launch in a subdirectory), so the URL is then unknown.
	for dir := filepath.Clean(cwd); ; dir = filepath.Dir(dir) {
		// An ancestor config that links into a guarded folder cannot be read
		// and may define the server differently.
		if dir != project && privacyfolder.Guarded(r.Home, filepath.Join(dir, ".mcp.json")) {
			return "", true
		}
		for _, scope := range r.projectScopes(root, dir) {
			if dir == project {
				break
			}
			if otherURL, defines := find(scope, server); defines && (!found || otherURL != url) {
				return "", true
			}
		}
		if dir == filepath.Dir(dir) {
			break
		}
	}
	return url, found
}

// claudeScopes resolves server through the session project's local and
// project scope, then user scope, then plugins.
func (r *Resolver) claudeScopes(root readers.ClaudeRoot, configDir, project, server string) (string, bool) {
	lower := func() (string, bool) {
		if url, found := find(root.MCPServers, server); found {
			return url, true
		}
		return r.plugin(configDir, server)
	}
	if project == "" {
		return lower()
	}
	config := root.Projects[projectKey(project)]
	if url, found := find(config.MCPServers, server); found {
		return url, true
	}
	// A .mcp.json server runs only once the user approves it. One they
	// rejected is skipped; one whose approval the record does not show
	// (approved in settings, or pending) wins only where it agrees with the
	// lower scopes, and otherwise leaves the URL unknown. One that links
	// into a guarded folder cannot be read, so the URL is unknown too rather
	// than a lower scope's.
	projectConfig := filepath.Join(project, ".mcp.json")
	if !listed(config.DisabledMcpjsonServers, server) && privacyfolder.Guarded(r.Home, projectConfig) {
		return "", true
	}
	url, found := find(r.servers(projectConfig), server)
	switch {
	case !found || listed(config.DisabledMcpjsonServers, server):
		return lower()
	case listed(config.EnabledMcpjsonServers, server):
		return url, true
	}
	if lowerURL, lowerFound := lower(); lowerFound && lowerURL != url {
		return "", true
	}
	return url, true
}

func listed(names []string, server string) bool {
	for _, name := range names {
		if normalize(name) == server {
			return true
		}
	}
	return false
}

func (r *Resolver) projectScopes(root readers.ClaudeRoot, dir string) []map[string]readers.MCP {
	return []map[string]readers.MCP{root.Projects[projectKey(dir)].MCPServers, r.servers(filepath.Join(dir, ".mcp.json"))}
}

// projectKey is dir as Claude Code writes a project's key in ~/.claude.json:
// with forward slashes, which on Windows is not the cleaned path (seen there
// with Claude Code 2.1.292).
func projectKey(dir string) string {
	return filepath.ToSlash(dir)
}

func projectRoot(root readers.ClaudeRoot, cwd string) string {
	if !filepath.IsAbs(cwd) {
		return ""
	}
	for dir := filepath.Clean(cwd); ; dir = filepath.Dir(dir) {
		if _, ok := root.Projects[projectKey(dir)]; ok {
			return dir
		}
		if dir == filepath.Dir(dir) {
			return ""
		}
	}
}

func claudeConfigPaths(home string) (configDir, userConfig string) {
	if dir := os.Getenv("CLAUDE_CONFIG_DIR"); dir != "" {
		return dir, filepath.Join(dir, ".claude.json")
	}
	return filepath.Join(home, ".claude"), filepath.Join(home, ".claude.json")
}

// ClaudeAccountID is the claude.ai account the Claude Code CLI under home is
// signed in to, lowercased, or "" when its config names none. Claude files a
// session it hosts under the same id, so it ties this endpoint to the
// sessions its user runs elsewhere.
//
// The upload loop calls this before every batch, so the read is bounded like
// a lookup: a config on a stalled mount can't hold a batch back. A read that
// does not finish in time answers with the last account read from the same
// config, because a config that can't be read says nothing about who is
// signed in, and an endpoint that stopped reporting its account would unname
// its user's hosted sessions.
func (r *Resolver) ClaudeAccountID(home string) string {
	_, userConfig := claudeConfigPaths(home)
	bounded(r, func() struct{} {
		root, _ := load(r, userConfig, readers.Claude)
		id := ""
		if uuidPattern.MatchString(root.OAuthAccount.AccountUUID) {
			id = strings.ToLower(root.OAuthAccount.AccountUUID)
		}
		// Stored by the read itself, so one that finishes late still counts.
		r.mu.Lock()
		r.account.config, r.account.id = userConfig, id
		r.mu.Unlock()
		return struct{}{}
	})
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.account.config != userConfig {
		return ""
	}
	return r.account.id
}

// claudeAIConnector resolves a claude.ai connector the Claude Code CLI
// reports as claude_ai_<Name>. The CLI keeps no connector URLs on disk, but
// Claude Desktop records the organization's connectors in every session
// record, filed under <account>/<organization>. The newest record of the
// organization the CLI is signed in to that lists the name decides. Two
// connectors whose names normalize alike with different URLs leave the URL
// unknown; a name no record lists is not found.
func (r *Resolver) claudeAIConnector(home, server string) (url string, found bool) {
	_, userConfig := claudeConfigPaths(home)
	root, _ := load(r, userConfig, readers.Claude)
	account, org := root.OAuthAccount.AccountUUID, root.OAuthAccount.OrganizationUUID
	if !uuidPattern.MatchString(account) || !uuidPattern.MatchString(org) {
		return "", false
	}
	for _, path := range newestFirst(desktopRecords(home, filepath.Join(account, org))) {
		session, ok := load(r, path, parseJSON[desktopSession])
		if !ok {
			continue
		}
		urls := map[string]bool{}
		for _, connector := range session.Connectors {
			if normalize("claude.ai "+connector.Name) == server && strings.TrimSpace(connector.URL) != "" {
				urls[strings.TrimSpace(connector.URL)] = true
			}
		}
		switch len(urls) {
		case 0:
			// Cowork records may list a connector without its URL.
			continue
		case 1:
			for url := range urls {
				return url, true
			}
		}
		return "", true
	}
	return "", false
}

// Warm parses the Claude Desktop session records into the cache, so the
// first connector lookup after the daemon starts, for a session without a
// record, costs one stat per record instead of a full scan that times out.
// Once ctx is done it reads no further file.
func (r *Resolver) Warm(ctx context.Context) {
	home := r.Home
	if home == "" {
		var err error
		if home, err = os.UserHomeDir(); err != nil {
			return
		}
	}
	for _, path := range desktopRecords(home, "*/*") {
		if ctx.Err() != nil {
			return
		}
		loadHead(r, path, recordHeadBytes, parseSessionID)
		if ctx.Err() != nil {
			return
		}
		load(r, path, parseJSON[desktopSession])
	}
}

// desktopRecordDirs hold Claude Desktop's session records: Code tab
// sessions and Cowork sessions.
var desktopRecordDirs = []string{"claude-code-sessions", "local-agent-mode-sessions"}

func newestFirst(paths []string) []string {
	modTimes := make(map[string]time.Time, len(paths))
	for _, path := range paths {
		if info, err := os.Stat(path); err == nil {
			modTimes[path] = info.ModTime()
		}
	}
	sort.Slice(paths, func(i, j int) bool { return modTimes[paths[i]].After(modTimes[paths[j]]) })
	return paths
}

// desktopRecords lists the session records of the <account>/<org> folders
// that orgs matches, and of their agent/ folders, where Claude Desktop 3.x
// keeps Cowork agent sessions. An agent folder is checked before it is listed.
func desktopRecords(home, orgs string) []string {
	var paths []string
	for _, dir := range desktopRecordDirs {
		paths = append(paths, desktopGlob(home, dir, filepath.Join(orgs, "local_*.json"))...)
		for _, agent := range desktopGlob(home, dir, filepath.Join(orgs, "agent")) {
			found, _ := filepath.Glob(filepath.Join(agent, "local_*.json"))
			paths = append(paths, slices.DeleteFunc(found, func(path string) bool { return privacyfolder.Guarded(home, path) })...)
		}
	}
	return paths
}

// desktopGlob globs Claude Desktop session records under dir, skipping a
// records folder or record that links into a guarded folder. Desktop writes
// these itself, so such a link is unusual, but the daemon must not follow it.
func desktopGlob(home, dir, pattern string) []string {
	base := filepath.Join(home, "Library/Application Support/Claude", dir)
	if privacyfolder.Guarded(home, base) {
		return nil
	}
	found, _ := filepath.Glob(filepath.Join(base, pattern))
	return slices.DeleteFunc(found, func(path string) bool { return privacyfolder.Guarded(home, path) })
}

var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// desktopSession is the part of a Claude Desktop session record the lookup
// reads; the record holds much else, which is never kept.
type desktopSession struct {
	CLISessionID string `json:"cliSessionId"`
	Connectors   []struct {
		UUID string `json:"uuid"`
		Name string `json:"name"`
		URL  string `json:"url"`
	} `json:"remoteMcpServersConfig"`
}

// recordSession is a session record's cliSessionId.
type recordSession string

// parseSessionID reads a record's cliSessionId and stops. Every active
// Desktop session rewrites its record, and its connector list is most of a
// record's few hundred KB, so reading every changed record whole missed
// the lookup's deadline under load. A record cut off before the key is an
// error, never a record without one. A repeated key keeps its first value,
// where json.Unmarshal keeps the last; Desktop writes records with
// JSON.stringify, which never repeats one.
func parseSessionID(data []byte) (recordSession, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return "", fmt.Errorf("session record is not an object")
	}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return "", err
		}
		// Keys match case-insensitively, as in json.Unmarshal.
		if key, _ := token.(string); strings.EqualFold(key, "cliSessionId") {
			var id string
			err := decoder.Decode(&id)
			return recordSession(id), err
		}
		var skip json.RawMessage
		if err := decoder.Decode(&skip); err != nil {
			return "", err
		}
	}
	_, err := decoder.Token()
	return "", err
}

// desktopConnector resolves a connector UUID through the Claude Desktop
// session record whose cliSessionId is the hook's session id. Records are
// tried newest first, since the calling session is active.
func (r *Resolver) desktopConnector(home, sessionID, server string) (url, name string, found bool) {
	if sessionID == "" {
		return "", "", false
	}
	for _, path := range newestFirst(desktopRecords(home, "*/*")) {
		// A record whose head does not hold its cliSessionId is decoded whole.
		if id, ok := loadHead(r, path, recordHeadBytes, parseSessionID); ok && string(id) != sessionID {
			continue
		}
		session, ok := load(r, path, parseJSON[desktopSession])
		if !ok || session.CLISessionID != sessionID {
			continue
		}
		for _, connector := range session.Connectors {
			if strings.EqualFold(connector.UUID, server) {
				return strings.TrimSpace(connector.URL), connector.Name, true
			}
		}
	}
	return "", "", false
}

// scannedConnector names a connector UUID through the endpoint's last
// authority scan, which lists the connectors of recent session records, for
// a session whose own record does not list it (Desktop has not written the
// record yet, or the lookup cannot read it) and that no config defines. The scan keeps only the URL's
// host, and the Databricks and GitHub catalogs claim a server by host and
// path, so the connector is identified by its name. The newest sighting
// wins where the scan's lists disagree.
func (r *Resolver) scannedConnector(server string) string {
	if !uuidPattern.MatchString(server) {
		return ""
	}
	r.mu.Lock()
	scan := r.scan
	r.mu.Unlock()
	if scan == nil {
		return ""
	}
	report, ok := scan()
	if !ok {
		return ""
	}
	name, seen := "", ""
	for _, agent := range report.Agents {
		for _, connector := range agent.Connectors {
			lastSeen := ""
			if connector.LastSeen != nil {
				lastSeen = *connector.LastSeen
			}
			if strings.EqualFold(connector.UUID, server) && (name == "" || lastSeen > seen) {
				name, seen = connector.Name, lastSeen
			}
		}
	}
	return name
}

// plugin resolves a plugin's MCP server, which Claude Code names
// plugin_<plugin>_<server>. Installed records do not say which installation
// of a plugin name is active, so when installations disagree about the
// server the URL is unknown.
func (r *Resolver) plugin(configDir, server string) (string, bool) {
	if !strings.HasPrefix(server, "plugin_") {
		return "", false
	}
	type installed struct {
		Plugins map[string][]struct {
			InstallPath string `json:"installPath"`
		} `json:"plugins"`
	}
	type manifest struct {
		Name string `json:"name"`
	}
	index, _ := load(r, filepath.Join(configDir, "plugins/installed_plugins.json"), parseJSON[installed])
	cacheDir := filepath.Join(configDir, "plugins/cache") + string(filepath.Separator)
	urls := map[string]bool{}
	for _, entries := range index.Plugins {
		for _, entry := range entries {
			// Read only inside the plugin cache, never a path a file names.
			path := filepath.Clean(entry.InstallPath)
			if !strings.HasPrefix(path, cacheDir) {
				continue
			}
			meta, ok := load(r, filepath.Join(path, ".claude-plugin/plugin.json"), parseJSON[manifest])
			if !ok || meta.Name == "" {
				continue
			}
			prefix := "plugin_" + normalize(meta.Name) + "_"
			name, ok := strings.CutPrefix(server, prefix)
			if !ok {
				continue
			}
			// A plugin declares servers inline in plugin.json, which wins, or
			// in .mcp.json.
			for _, file := range []string{".claude-plugin/plugin.json", ".mcp.json"} {
				if url, found := find(r.servers(filepath.Join(path, file)), name); found {
					urls[url] = true
					break
				}
			}
		}
	}
	if len(urls) != 1 {
		return "", len(urls) > 1
	}
	for url := range urls {
		return url, true
	}
	return "", false
}

func (r *Resolver) servers(path string) map[string]readers.MCP {
	servers, _ := load(r, path, func(data []byte) (map[string]readers.MCP, error) {
		return readers.GenericMCP(data, "mcpServers")
	})
	return servers
}

// find returns the URL of the configured server whose name the agent turns
// into server ("" for a stdio server), and whether one is configured.
// Claude Code and Codex replace every character outside [A-Za-z0-9_-] with
// "_" in tool names; two names that normalize alike leave the URL unknown.
func find(servers map[string]readers.MCP, server string) (string, bool) {
	url, found := "", false
	for name, config := range servers {
		if normalize(name) != server {
			continue
		}
		if found && strings.TrimSpace(config.URL) != url {
			return "", true
		}
		url, found = strings.TrimSpace(config.URL), true
	}
	return url, found
}

func normalize(name string) string {
	return strings.Map(func(r rune) rune {
		if r == '_' || r == '-' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			return r
		}
		return '_'
	}, name)
}

// statConfig is os.Stat. A test replaces it to stall the read of one config.
var statConfig = os.Stat

// load reads and parses path through the cache. Missing, unreadable,
// oversized and malformed files yield the zero value: a config the daemon
// cannot read leaves the server unidentified, never fails the hook.
func load[T any](r *Resolver, path string, parse func([]byte) (T, error)) (T, bool) {
	return loadHead(r, path, maxConfigBytes, parse)
}

// loadHead is load that parses only the first limit bytes of path.
func loadHead[T any](r *Resolver, path string, limit int64, parse func([]byte) (T, error)) (T, bool) {
	var zero T
	if privacyfolder.Guarded(r.Home, path) {
		return zero, false
	}
	key := cacheKey[T](path, limit)
	info, err := statConfig(path)
	r.mu.Lock()
	if r.cache == nil {
		r.cache = map[string]cachedFile{}
	}
	cached, hit := r.cache[key]
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxConfigBytes {
		delete(r.cache, key)
		r.mu.Unlock()
		return zero, false
	}
	r.mu.Unlock()
	if hit && cached.modTime.Equal(info.ModTime()) && cached.size == info.Size() {
		value, _ := cached.value.(T)
		return value, cached.ok
	}
	value, err := readFile(path, limit)
	var parsed T
	ok := err == nil
	if ok {
		parsed, err = parse(value)
		ok = err == nil
	}
	if !ok {
		parsed = zero
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cache[key] = cachedFile{modTime: info.ModTime(), size: info.Size(), value: parsed, ok: ok}
	return parsed, ok
}

// cacheKey has the path, the shape and the read limit: one file can be read
// as two shapes (plugin.json), or whole and by its head.
func cacheKey[T any](path string, limit int64) string {
	var zero T
	return fmt.Sprintf("%s\x00%T\x00%d", path, zero, limit)
}

// readFile opens without blocking, so a FIFO planted as .mcp.json in a
// project cannot stall the hook, and reads only regular files, up to limit
// bytes.
func readFile(path string, limit int64) ([]byte, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, os.ErrInvalid
	}
	// Sized up front: growing the buffer costs more than parsing a session
	// record.
	data := bytes.NewBuffer(make([]byte, 0, min(info.Size(), limit)+bytes.MinRead))
	_, err = data.ReadFrom(io.LimitReader(file, limit))
	return data.Bytes(), err
}

func parseJSON[T any](data []byte) (T, error) {
	var value T
	err := json.Unmarshal(data, &value)
	return value, err
}
