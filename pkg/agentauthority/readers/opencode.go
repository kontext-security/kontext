package readers

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/kontext-security/kontext/internal/payloadcapture"
)

// OpenCode retains the shared format understood by compatible clients.
func OpenCode(data []byte) (PermissionConfig, error) {
	return readOpenCode(data, false, nil)
}

// OpenCodeConfig applies OpenCode's default shell and server enablement settings.
func OpenCodeConfig(data []byte) (PermissionConfig, error) {
	return readOpenCode(data, true, nil)
}

// OpenCodeConfigWithGrants checks each explicit Bash selector before the
// caller caches the result. Without a sanitizer no selectors are retained.
func OpenCodeConfigWithGrants(data []byte, safeGrant func(string) string) (PermissionConfig, error) {
	return readOpenCode(data, true, safeGrant)
}

func readOpenCode(data []byte, native bool, safeGrant func(string) string) (PermissionConfig, error) {
	data, err := jsonc(data)
	if err != nil {
		return PermissionConfig{}, err
	}
	var config struct {
		Permission json.RawMessage `json:"permission"`
		MCP        json.RawMessage `json:"mcp"`
		Plugin     json.RawMessage `json:"plugin"`
	}
	if err = json.Unmarshal(data, &config); err != nil {
		return PermissionConfig{}, err
	}
	var result PermissionConfig
	if native {
		result.PluginStates = openCodePlugins(config.Plugin)
	}
	raw := config.Permission
	var fallback json.RawMessage
	if len(raw) > 0 && raw[0] == '{' {
		var permissions map[string]json.RawMessage
		if err = json.Unmarshal(raw, &permissions); err != nil {
			return PermissionConfig{}, err
		}
		raw = permissions["bash"]
		if native {
			fallback = permissions["*"]
			result.ReplaceBashRules = len(raw) > 0 && raw[0] == '"'
		}
	}
	if len(raw) > 0 && raw[0] == '{' {
		var rules map[string]json.RawMessage
		if err = json.Unmarshal(raw, &rules); err != nil {
			return PermissionConfig{}, err
		}
		if safeGrant != nil {
			result.BashRules = openCodeBashRules(rules, safeGrant)
		}
		raw = rules["*"]
	}
	if len(raw) == 0 {
		raw = fallback
	}
	if len(raw) > 0 {
		var permission *string
		if err = json.Unmarshal(raw, &permission); err != nil {
			return PermissionConfig{}, err
		}
		if permission != nil {
			result.DefaultMode = approvalMode(true, *permission == "allow")
		}
	}
	result.MCPServers, err = openCodeServers(config.MCP, native)
	return result, err
}

func openCodeServers(raw json.RawMessage, native bool) (map[string]MCP, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var entries map[string]struct {
		Command []string        `json:"command"`
		URL     string          `json:"url"`
		Enabled json.RawMessage `json:"enabled"`
		Type    json.RawMessage `json:"type"`
	}
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, err
	}
	result := make(map[string]MCP, len(entries))
	for name, entry := range entries {
		// Keep the name to shadow a lower layer, without reporting the
		// disabled server as reachable or caching its URL and arguments.
		if native && string(entry.Enabled) == "false" {
			result[name] = MCP{}
			continue
		}
		m := MCP{URL: entry.URL}
		if len(entry.Command) > 0 {
			m.Command = entry.Command[0]
			m.Args = entry.Command[1:]
		}
		if native && (len(entry.Command) > 0 || string(entry.Type) == `"local"`) {
			m.URL = ""
		}
		result[name] = m
	}
	return result, nil
}

// A package spec may be a string or the first element in a [spec, options]
// tuple. Accept only registry names, never URLs, local scripts or options.
var openCodePackage = regexp.MustCompile(`^(?:npm:)?((?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*)(?:@[~^]?[a-z0-9*][a-z0-9.+*-]*)?$`)
var openCodeScript = regexp.MustCompile(`\.[cm]?[jt]sx?$`)

func openCodePlugins(raw json.RawMessage) map[string]bool {
	var plugins []json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &plugins) != nil {
		return nil
	}
	states := make(map[string]bool)
	for _, item := range plugins {
		if len(item) > 0 && item[0] == '[' {
			var tuple []json.RawMessage
			if json.Unmarshal(item, &tuple) != nil || len(tuple) != 2 {
				continue
			}
			item = tuple[0]
		}
		var spec string
		if json.Unmarshal(item, &spec) != nil {
			continue
		}
		match := openCodePackage.FindStringSubmatch(spec)
		if match == nil {
			continue
		}
		name := match[1]
		if len(name) <= 128 && !openCodeScript.MatchString(name) && !payloadcapture.HasSecretToken(name) {
			states[strings.Clone(name)] = true
		}
	}
	return states
}

// Preserve the exact selector or drop it. Redacting or truncating arguments
// could turn an allow for a specific command into a broader grant.
var openCodeSelector = regexp.MustCompile(`^[a-z][a-z0-9._-]*(?: (?:[a-z][a-z0-9_-]*|--?[A-Za-z][A-Za-z0-9-]*))*(?: \*)?$`)

func openCodeBashRules(rules map[string]json.RawMessage, safeGrant func(string) string) map[string]string {
	out := make(map[string]string)
	for command, raw := range rules {
		if len(command) > 122 || !openCodeSelector.MatchString(command) || payloadcapture.HasSecretToken(command) {
			continue
		}
		var action string
		if json.Unmarshal(raw, &action) != nil || (action != "allow" && action != "ask" && action != "deny") {
			continue
		}
		pattern := "Bash(" + command + ")"
		if safeGrant(pattern) == pattern {
			out[pattern] = action
		}
	}
	return out
}
