package readers

// PermissionConfig retains only reportable facts, never settings blobs.
type PermissionConfig struct {
	DefaultMode    string
	MCPServers     map[string]MCP
	PluginStates   map[string]bool
	PluginsDefault bool
	// BashRules contains only inventory-safe, explicit command selectors.
	// Keep ask and deny so later layers can override earlier declarations.
	BashRules map[string]string
	// A scalar Bash permission replaces the entire earlier selector map.
	ReplaceBashRules bool
}

func approvalMode(present, enabled bool) string {
	if !present {
		return ""
	}
	if enabled {
		return "auto"
	}
	return "default"
}
