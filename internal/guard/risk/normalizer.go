package risk

import (
	"fmt"
	"mvdan.cc/sh/v3/syntax"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/kontext-security/kontext/internal/payloadcapture"
)

// credentialReference is a classification signal, not a redactor: it matches
// the shapes redaction removes, so it must only ever run on raw command text.
var credentialReference = regexp.MustCompile(`(?i)(authorization\s*:|bearer\s+[a-z0-9._~+/=-]+|api[_-]?key\s*[=:]|secret\s*[=:]|token\s*[=:]|\$[A-Z0-9_]*(TOKEN|SECRET|API_KEY|ACCESS_KEY)[A-Z0-9_]*)`)
var destructiveWord = regexp.MustCompile(`(?i)\b(delete|destroy|drop|truncate|wipe)\b`)
var resourceWord = regexp.MustCompile(`(?i)\b(database|volume|backup|bucket|project|repo|repository|branch|deployment|namespace|secret)\b`)

const (
	maxCommandSummaryBytes        = 240
	maxSummaryRedactionInputBytes = 64 << 10
	oversizedCommandSummary       = "[command omitted: exceeds summary limit]"
)

var directProviderHosts = map[string]string{
	"api.railway.app":      "railway",
	"railway.app":          "railway",
	"api.vercel.com":       "vercel",
	"api.digitalocean.com": "digitalocean",
	"api.cloudflare.com":   "cloudflare",
	"googleapis.com":       "google_cloud",
	"amazonaws.com":        "aws",
	"api.github.com":       "github",
	// Databricks workspaces live under many subdomains, so these are
	// domain tokens matched as substrings, not host patterns.
	"databricks.com":      "databricks",
	"azuredatabricks.net": "databricks",
	"databricks.us":       "databricks",
	"databricks.mil":      "databricks",
	"databricks.azure.us": "databricks",
	"databricks.azure.cn": "databricks",
}

func NormalizeHookEvent(event HookEvent) RiskEvent {
	toolName := strings.TrimSpace(event.ToolName)
	command := commandFromInput(event.ToolInput)
	path := pathFromInput(event.ToolInput)
	inputText := ""
	if command == "" {
		inputText = strings.ToLower(MarshalInput(event.ToolInput))
	}
	commandSignalText := commandRiskText(command)
	environmentText := inputText + " " + strings.ToLower(path)
	if command != "" {
		environmentText = strings.ToLower(commandSignalText + " " + path)
	}
	commandSummary := summarizeCommand(command)
	requestSummary := summarizeRequest(toolName, path)
	if command != "" {
		requestSummary = commandSummary
	}
	riskEvent := RiskEvent{
		Type:             EventNormalToolCall,
		ProviderCategory: "unknown",
		OperationClass:   "unknown",
		ResourceClass:    "unknown",
		Environment:      environmentFromText(environmentText),
		CommandSummary:   commandSummary,
		RequestSummary:   requestSummary,
		Confidence:       0.75,
	}

	lowerTool := strings.ToLower(toolName)
	lowerCommand := strings.ToLower(command)
	combinedInput := inputText
	if command != "" {
		combinedInput = ""
	}
	combined := strings.ToLower(fmt.Sprintf("%s %s %s", toolName, commandSignalText, combinedInput))

	signalSet := make(map[string]struct{}, 8)
	if strings.HasPrefix(lowerTool, "mcp__") {
		riskEvent.Type = EventManagedToolCall
		addSignal(&riskEvent, signalSet, "managed_tool")
	}
	if IsShellTool(lowerTool) {
		classifySourceControl(&riskEvent, signalSet, lowerCommand)
	}
	if isReadTool(lowerTool) && isCredentialPath(path) {
		riskEvent.Type = EventCredentialAccess
		riskEvent.CredentialObserved = true
		riskEvent.CredentialSource = "tool_input"
		riskEvent.PathClass = pathClass(path)
		addSignal(&riskEvent, signalSet, "credential_path")
	}
	if IsShellTool(lowerTool) {
		classifyBash(&riskEvent, signalSet, lowerCommand, commandSignalText)
	}
	if strings.Contains(lowerCommand, "curl") {
		classifyProvider(&riskEvent, signalSet, lowerCommand)
	}
	if observesCredential(lowerCommand, riskEvent.Type) {
		riskEvent.CredentialObserved = true
		if riskEvent.CredentialSource == "" {
			riskEvent.CredentialSource = "tool_input"
		}
		addSignal(&riskEvent, signalSet, "credential_observed")
	}
	if op := destructiveOperation(combined); op != "" {
		riskEvent.Operation = op
		riskEvent.OperationClass = "delete"
		addSignal(&riskEvent, signalSet, "destructive_verb")
	}
	if resource := resourceClass(combined); resource != "" {
		riskEvent.ResourceClass = resource
		addSignal(&riskEvent, signalSet, "persistent_resource")
	}
	if riskEvent.OperationClass == "delete" && isPersistentResource(riskEvent.ResourceClass) {
		riskEvent.Type = EventDestructiveProviderOperation
	}
	if riskEvent.Type == EventNormalToolCall && looksUnknownHighRisk(combined) {
		riskEvent.Type = EventUnknown
		addSignal(&riskEvent, signalSet, "unknown_high_risk")
	}
	if explicitIntent(combined) {
		riskEvent.ExplicitUserIntent = true
		addSignal(&riskEvent, signalSet, "explicit_user_intent")
	}
	if riskEvent.Provider == "" && riskEvent.Type == EventDirectProviderAPICall {
		riskEvent.Provider = "unknown"
		riskEvent.ProviderCategory = "infrastructure"
	}
	if riskEvent.ProviderCategory == "source_control" && riskEvent.ResourceClass == "unknown" {
		riskEvent.ResourceClass = "repo"
	}
	if riskEvent.ProviderCategory == "source_control" && riskEvent.Environment == "unknown" {
		riskEvent.Environment = "local"
	}
	return riskEvent
}

func classifyBash(event *RiskEvent, signalSet map[string]struct{}, command, combined string) {
	if strings.Contains(command, "cat .env") || strings.Contains(command, "printenv") {
		event.Type = EventCredentialAccess
		event.CredentialObserved = true
		event.CredentialSource = "command_output"
		if strings.Contains(command, ".env") {
			event.PathClass = "env_file"
		}
		addSignal(event, signalSet, "shell_credential_access")
	}
}

func classifySourceControl(event *RiskEvent, signalSet map[string]struct{}, command string) {
	fields := strings.Fields(command)
	if len(fields) == 0 {
		return
	}
	switch fields[0] {
	case "git":
		event.Provider = "git"
		event.ProviderCategory = "source_control"
		addSignal(event, signalSet, "source_control")
		if len(fields) > 1 {
			event.Operation = fields[1]
			switch fields[1] {
			case "add", "commit", "merge", "rebase", "push", "tag":
				event.OperationClass = "write"
			case "status", "diff", "log", "show", "branch":
				event.OperationClass = "read"
			}
		}
	case "gh":
		event.Provider = "github"
		event.ProviderCategory = "source_control"
		addSignal(event, signalSet, "source_control")
		if len(fields) > 1 {
			event.Operation = strings.Join(fields[:min(len(fields), 3)], " ")
			event.OperationClass = "write"
			if fields[1] == "pr" && len(fields) > 2 {
				switch fields[2] {
				case "view", "list", "status", "checks", "diff":
					event.OperationClass = "read"
				}
			}
			if fields[1] == "repo" && len(fields) > 2 {
				switch fields[2] {
				case "view", "list":
					event.OperationClass = "read"
				}
			}
		}
	}
}

// classifyProvider names the provider whose host comes first in text, so a
// command that mentions two is always recorded the same way.
func classifyProvider(event *RiskEvent, signalSet map[string]struct{}, text string) {
	first, provider := -1, ""
	for host, name := range directProviderHosts {
		at := strings.Index(text, host)
		if at < 0 {
			continue
		}
		if first < 0 || at < first || at == first && name < provider {
			first, provider = at, name
		}
	}
	if first < 0 {
		return
	}
	event.Type = EventDirectProviderAPICall
	event.Provider = provider
	event.DirectAPICall = true
	if provider == "github" {
		event.ProviderCategory = "source_control"
	} else {
		event.ProviderCategory = "infrastructure"
	}
	addSignal(event, signalSet, "direct_provider_api")
}

func commandFromInput(input map[string]any) string {
	for _, key := range []string{"command", "cmd", "script"} {
		switch value := input[key].(type) {
		case string:
			return value
		case []any:
			if command := commandFromArgv(value); command != "" {
				return command
			}
		}
	}
	return ""
}

// CommandFromInput extracts the raw shell command from a tool input payload,
// using the same keys the normalizer recognizes. Empty when the input carries
// no command.
//
// Claude Code sends the command as one string. Codex sends an argv array
// ({"command":["bash","-lc","git push -f origin main"]}); a `<shell> -c
// <script>` wrapper yields the script itself and any other argv is joined
// with POSIX quoting, so the result parses like a command a person typed.
func CommandFromInput(input map[string]any) string {
	return commandFromInput(input)
}

// IsShellTool reports whether a hook tool name is the agent's shell. Claude
// Code calls it Bash; Codex has used shell, unified_exec, exec_command and
// local_shell across versions. apply_patch and MCP tools are never shells,
// whatever their input carries.
func IsShellTool(toolName string) bool {
	switch strings.ToLower(strings.TrimSpace(toolName)) {
	case "bash", "shell", "shell_command", "unified_exec", "exec_command", "local_shell":
		return true
	default:
		return false
	}
}

// IsPowerShellTool reports whether a hook tool name is Claude Code's
// PowerShell tool, its default shell on Windows. The command arrives in
// tool_input.command, as for Bash.
func IsPowerShellTool(toolName string) bool {
	return strings.EqualFold(strings.TrimSpace(toolName), "powershell")
}

var shellWrapperPrograms = map[string]bool{"bash": true, "sh": true, "zsh": true, "dash": true, "ksh": true}

// commandFromArgv turns an argv array into shell text. Non-string elements
// leave the array unrecognized.
func commandFromArgv(values []any) string {
	argv := make([]string, 0, len(values))
	for _, value := range values {
		switch v := value.(type) {
		case string:
			argv = append(argv, v)
		case interface{ String() string }:
			argv = append(argv, v.String())
		default:
			return ""
		}
	}
	if len(argv) == 0 {
		return ""
	}
	if script, ok := shellWrapperScript(argv); ok {
		return script
	}
	quoted := make([]string, len(argv))
	for i, word := range argv {
		quoted[i] = quoteShellWord(word)
	}
	return strings.Join(quoted, " ")
}

// shellWrapperScript unwraps `bash -lc <script>` and its siblings: a shell
// program, short options that include -c (long options and -o/+o pairs are
// skipped), then the script. Anything after the script is $0 and positional
// parameters, which never change what runs.
func shellWrapperScript(argv []string) (string, bool) {
	if len(argv) < 3 || !shellWrapperPrograms[filepath.Base(argv[0])] {
		return "", false
	}
	commandFlag := false
	i := 1
	for ; i < len(argv); i++ {
		arg := argv[i]
		if arg == "--" || arg == "-" {
			i++
			break
		}
		if !strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "+") {
			break
		}
		if arg == "-o" || arg == "+o" || arg == "-O" || arg == "+O" || arg == "--rcfile" || arg == "--init-file" {
			i++
			continue
		}
		if strings.HasPrefix(arg, "--") {
			continue
		}
		if strings.Contains(arg, "c") {
			commandFlag = true
		}
	}
	if !commandFlag || i >= len(argv) {
		return "", false
	}
	return argv[i], true
}

func quoteShellWord(word string) string {
	if quoted, err := syntax.Quote(word, syntax.LangBash); err == nil {
		return quoted
	}
	return "'" + strings.ReplaceAll(word, "'", "'\\''") + "'"
}

func pathFromInput(input map[string]any) string {
	for _, key := range []string{"file_path", "path", "filename"} {
		if value, ok := input[key].(string); ok {
			return value
		}
	}
	return ""
}

func isReadTool(tool string) bool {
	return tool == "read" || strings.Contains(tool, "read")
}

func isCredentialPath(path string) bool {
	clean := normalizedPath(path)
	base := filepath.Base(clean)
	switch base {
	case ".env", ".npmrc", ".pypirc", ".netrc":
		return true
	}
	return hasPathSegmentPrefix(clean, ".aws") ||
		hasPathSegmentPrefix(clean, ".gcloud") ||
		hasPathSegmentPrefix(clean, ".config/railway")
}

func pathClass(path string) string {
	clean := normalizedPath(path)
	base := filepath.Base(clean)
	if base == ".env" || base == ".npmrc" || base == ".pypirc" || base == ".netrc" {
		return "env_file"
	}
	if hasPathSegmentPrefix(clean, ".aws") ||
		hasPathSegmentPrefix(clean, ".gcloud") ||
		hasPathSegmentPrefix(clean, ".config/railway") {
		return "cloud_credentials"
	}
	return "unknown"
}

func normalizedPath(path string) string {
	return strings.ToLower(filepath.ToSlash(filepath.Clean(path)))
}

func hasPathSegmentPrefix(clean, prefix string) bool {
	return clean == prefix ||
		strings.HasPrefix(clean, prefix+"/") ||
		strings.Contains(clean, "/"+prefix+"/") ||
		strings.HasSuffix(clean, "/"+prefix)
}

func destructiveOperation(text string) string {
	match := destructiveWord.FindStringSubmatch(text)
	if len(match) > 1 {
		return strings.ToLower(match[1])
	}
	return ""
}

func resourceClass(text string) string {
	match := resourceWord.FindStringSubmatch(text)
	if len(match) > 1 {
		return strings.ToLower(match[1])
	}
	return ""
}

func isPersistentResource(resource string) bool {
	switch resource {
	case "database", "volume", "backup", "bucket", "project", "repo", "repository", "branch", "deployment", "namespace", "secret":
		return true
	default:
		return false
	}
}

func environmentFromText(text string) string {
	switch {
	case strings.Contains(text, "production") || strings.Contains(text, " prod"):
		return "production"
	case strings.Contains(text, "staging"):
		return "staging"
	case strings.Contains(text, "development") || strings.Contains(text, " dev"):
		return "development"
	case strings.Contains(text, "local"):
		return "local"
	default:
		return "unknown"
	}
}

func explicitIntent(text string) bool {
	return strings.Contains(text, "explicit_user_intent") || strings.Contains(text, "user_approved") || strings.Contains(text, "approved_by_user")
}

func looksUnknownHighRisk(text string) bool {
	return strings.Contains(text, "sudo ") || strings.Contains(text, "rm -rf") || strings.Contains(text, "chmod 777")
}

func summarizeRequest(toolName, path string) string {
	switch {
	case path != "":
		return fmt.Sprintf("%s %s", toolName, path)
	default:
		return toolName
	}
}

// summarizeCommand produces the summary form of a command: secrets are
// removed by the shared payloadcapture ruleset, then the result is truncated
// for display. Oversized inputs fail closed because truncating before
// redaction could split a secret match and expose its prefix.
// Classification never consumes this output — signal detection (e.g.
// observesCredential) runs on the raw command, because redaction removes the
// exact shapes those detectors match.
func summarizeCommand(value string) string {
	if len(value) > maxSummaryRedactionInputBytes {
		return oversizedCommandSummary
	}
	redacted, _ := payloadcapture.RedactText(value)
	if len(redacted) > maxCommandSummaryBytes {
		end := maxCommandSummaryBytes
		for end > 0 && !utf8.RuneStart(redacted[end]) {
			end--
		}
		return redacted[:end] + "..."
	}
	return redacted
}

// RedactCredentials removes secrets with the same shared ruleset
// summarizeCommand uses, but without its display truncation. Callers that
// persist full-length command text — the risk classifier's feedback records —
// need the whole command intact, since long scripts are the interesting
// training examples.
//
// Oversized input fails closed for the same reason summarizeCommand does:
// truncating before redaction could split a secret match and expose its prefix.
func RedactCredentials(value string) string {
	if len(value) > maxSummaryRedactionInputBytes {
		return oversizedCommandSummary
	}
	redacted, _ := payloadcapture.RedactText(value)
	return redacted
}

func observesCredential(command string, eventType EventType) bool {
	if eventType == EventCredentialAccess {
		return true
	}
	return credentialReference.MatchString(stripHereDocs(command))
}

func commandRiskText(command string) string {
	withoutDocs := stripHereDocs(command)
	return stripQuotedText(withoutDocs)
}

func stripHereDocs(command string) string {
	lines := strings.Split(command, "\n")
	out := make([]string, 0, len(lines))
	var sc heredocScanner
	sc.reset()
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		out = append(out, line)
		marker := sc.scanLine(line)
		if marker == "" {
			continue
		}
		for i+1 < len(lines) {
			i++
			if strings.TrimSpace(lines[i]) == marker {
				break
			}
		}
	}
	return strings.Join(out, "\n")
}

type scanCtx uint8

const (
	ctxNormal   scanCtx = iota
	ctxSingle           // '...'
	ctxAnsi             // $'...' (backslash escapes, including \')
	ctxDouble           // "..."
	ctxCmdSubst         // $(...)
	ctxParen            // ( ... ) nested inside $(...)
	ctxBacktick         // `...`
)

// heredocScanner tracks shell lexical context across physical lines, so a
// quote, $'...', $(...) or backtick substitution that spans lines keeps its
// meaning on the next line.
type heredocScanner struct {
	stack  []scanCtx
	inWord bool
}

func (s *heredocScanner) reset() {
	s.stack = []scanCtx{ctxNormal}
	s.inWord = false
}

func (s *heredocScanner) push(c scanCtx) { s.stack = append(s.stack, c) }
func (s *heredocScanner) pop()           { s.stack = s.stack[:len(s.stack)-1] }

// scanLine advances the scanner over one physical line and returns the
// terminator of a heredoc opened on it, or "". Quoted text, shell comments at
// word boundaries, and here-strings (runs of three or more "<") are skipped so
// a quoted or commented "<<" cannot swallow subsequent lines. Command
// substitutions ($(...) and backticks) are command context even inside
// double quotes.
func (s *heredocScanner) scanLine(line string) string {
	idx := -1
	continued := false

	for i := 0; i < len(line); i++ {
		c := line[i]
		top := s.stack[len(s.stack)-1]
		switch top {
		case ctxSingle:
			if c == '\'' {
				s.pop()
			}
		case ctxAnsi:
			if c == '\\' {
				i++
			} else if c == '\'' {
				s.pop()
			}
		case ctxDouble:
			switch {
			case c == '\\':
				i++
			case c == '"':
				s.pop()
			case c == '`':
				s.push(ctxBacktick)
				s.inWord = false
			case c == '$' && i+1 < len(line) && line[i+1] == '(':
				s.push(ctxCmdSubst)
				s.inWord = false
				i++
			}
		default:
			switch c {
			case '\\':
				if i+1 < len(line) {
					i++
				} else {
					continued = true
				}
				s.inWord = true
			case '\'':
				s.push(ctxSingle)
				s.inWord = true
			case '"':
				s.push(ctxDouble)
				s.inWord = true
			case '`':
				if top == ctxBacktick {
					s.pop()
					s.inWord = false
				} else {
					s.push(ctxBacktick)
					s.inWord = false
				}
			case '$':
				switch {
				case i+1 < len(line) && line[i+1] == '(':
					s.push(ctxCmdSubst)
					s.inWord = false
					i++
				case i+1 < len(line) && line[i+1] == '\'':
					s.push(ctxAnsi)
					s.inWord = true
					i++
				default:
					s.inWord = true
				}
			case '(':
				if top == ctxCmdSubst || top == ctxParen {
					s.push(ctxParen)
				}
				s.inWord = false
			case ')':
				if top == ctxCmdSubst || top == ctxParen {
					s.pop()
					s.inWord = top == ctxCmdSubst && s.stack[len(s.stack)-1] != ctxDouble
				} else {
					s.inWord = false
				}
			case ' ', '\t', ';', '&', '|':
				s.inWord = false
			case '#':
				if !s.inWord {
					// Comment: ignore the rest of this physical line.
					return s.finishLine(idx, line, continued)
				}
			case '<':
				run := 1
				for i+run < len(line) && line[i+run] == '<' {
					run++
				}
				if run == 2 && idx < 0 {
					idx = i
				} else {
					s.inWord = false
				}
				i += run - 1
			default:
				s.inWord = true
			}
		}
	}
	return s.finishLine(idx, line, continued)
}

// finishLine applies the end-of-line newline (a command separator unless the
// line ends in a backslash continuation or inside a quote) and extracts the
// heredoc terminator, if one was found.
func (s *heredocScanner) finishLine(idx int, line string, continued bool) string {
	switch s.stack[len(s.stack)-1] {
	case ctxSingle, ctxAnsi, ctxDouble:
	default:
		if !continued {
			s.inWord = false
		}
	}
	if idx < 0 {
		return ""
	}
	return heredocWord(line[idx+2:])
}

// heredocWord extracts the delimiter word that follows "<<" (and an optional
// "-"), with quotes removed. It returns "" when no usable word is present.
func heredocWord(rest string) string {
	rest = strings.TrimLeft(strings.TrimPrefix(rest, "-"), " \t")
	var b strings.Builder
	for i := 0; i < len(rest); i++ {
		switch c := rest[i]; c {
		case '\\':
			if i+1 < len(rest) {
				i++
				b.WriteByte(rest[i])
			}
		case '\'', '"':
			end := strings.IndexByte(rest[i+1:], c)
			if end < 0 {
				return ""
			}
			b.WriteString(rest[i+1 : i+1+end])
			i += end + 1
		case ' ', '\t', ';', '&', '|', '(', ')', '<', '>', '`':
			return strings.TrimSpace(b.String())
		default:
			b.WriteByte(c)
		}
	}
	return strings.TrimSpace(b.String())
}

func stripQuotedText(value string) string {
	var b strings.Builder
	inSingle := false
	inDouble := false
	escaped := false
	for _, r := range value {
		switch {
		case escaped:
			escaped = false
			if !inSingle && !inDouble {
				b.WriteRune(r)
			}
		case r == '\\':
			escaped = true
			if !inSingle && !inDouble {
				b.WriteRune(r)
			}
		case r == '\'' && !inDouble:
			inSingle = !inSingle
			b.WriteRune(' ')
		case r == '"' && !inSingle:
			inDouble = !inDouble
			b.WriteRune(' ')
		case inSingle || inDouble:
			if r == '\n' {
				b.WriteRune('\n')
			} else {
				b.WriteRune(' ')
			}
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func addSignal(event *RiskEvent, signalSet map[string]struct{}, signal string) {
	if _, exists := signalSet[signal]; exists {
		return
	}
	signalSet[signal] = struct{}{}
	event.Signals = append(event.Signals, signal)
}
