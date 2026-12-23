package risk

import (
	"fmt"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/kontext-security/kontext/internal/payloadcapture"
	"mvdan.cc/sh/v3/syntax"
)

// credentialReference is a classification signal, not a redactor: it matches
// the shapes redaction removes, so it must only ever run on raw command text.
var credentialReference = regexp.MustCompile(`(?i)(authorization\s*:|bearer\s+[a-z0-9._~+/=-]+|api[_-]?key\s*[=:]|secret\s*[=:]|token\s*[=:]|\$[A-Z0-9_]*(TOKEN|SECRET|API_KEY|ACCESS_KEY)[A-Z0-9_]*)`)
var destructiveWord = regexp.MustCompile(`(?i)\b(delete|destroy|drop|truncate|wipe)\b`)
var resourceWord = regexp.MustCompile(`(?i)\b(database|volume|backup|bucket|project|repo|repository|branch|deployment|namespace|secret)\b`)
var explicitIntentMarker = regexp.MustCompile(`(?i)explicit_user_intent|user_approved|approved_by_user`)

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
	return credentialReference.MatchString(stripHereDocsFor(command, true))
}

func commandRiskText(command string) string {
	withoutDocs := stripHereDocsFor(command, false)
	return stripQuotedText(withoutDocs)
}

func stripHereDocs(command string) string {
	return stripHereDocsFor(command, false)
}

func stripHereDocsFor(command string, preserveHereStringCredentials bool) string {
	if !strings.Contains(command, "<<") {
		return command
	}
	if strings.Contains(command, "<<<") {
		return stripHereDocsWithParser(command, preserveHereStringCredentials)
	}
	return stripHereDocsSimple(command)
}

func stripHereDocsSimple(command string) string {
	lines := strings.Split(command, "\n")
	out := make([]string, 0, len(lines))
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		out = append(out, line)
		marker := heredocMarker(line)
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

// heredocMarker returns the terminator of a trailing heredoc opened on line,
// or "". Used directly when the command contains no here-strings.
func heredocMarker(line string) string {
	idx := strings.Index(line, "<<")
	if idx < 0 {
		return ""
	}
	marker := strings.TrimSpace(line[idx+2:])
	marker = strings.TrimPrefix(marker, "-")
	marker = strings.Trim(marker, `"'`)
	if marker == "" || strings.ContainsAny(marker, " \t") {
		return ""
	}
	return marker
}

// stripHereDocsWithParser parses commands that contain here-strings ("<<<")
// with the Bash syntax parser so comments, quotes, nested substitutions, and
// here-string operands are never mistaken for heredoc openers.
func stripHereDocsWithParser(command string, preserveHereStringCredentials bool) string {
	lines := strings.Split(command, "\n")
	skip := make([]bool, len(lines))
	appendedAfter := make(map[int][]string)
	parsedThroughLine := 0
	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	var parseErr error
	// Drain StmtsSeq without leaving early: the pinned mvdan parser can yield
	// multiple errors for malformed heredocs, which makes Parser.Stmts panic.
	for stmt, err := range parser.StmtsSeq(strings.NewReader(command)) {
		if err != nil {
			if parseErr == nil {
				parseErr = err
			}
			continue
		}
		if stmt == nil {
			continue
		}
		type parsedHdoc struct {
			redir         *syntax.Redirect
			hasHereString bool
			openEndLine   int
		}
		var hdocs []parsedHdoc
		syntax.Walk(stmt, func(n syntax.Node) bool {
			if r, ok := n.(*syntax.Redirect); ok && r != nil && (r.Op == syntax.Hdoc || r.Op == syntax.DashHdoc) {
				return false
			}
			s, ok := n.(*syntax.Stmt)
			if !ok || s == nil {
				return true
			}
			cmdHasHereString := false
			openEndLine := 0
			if s.Cmd != nil {
				openEndLine = int(s.Cmd.End().Line())
			}
			for _, r := range s.Redirs {
				if r == nil {
					continue
				}
				if r.Op == syntax.WordHdoc {
					cmdHasHereString = true
				}
				if r.Word != nil {
					if line := int(r.Word.End().Line()); line > openEndLine {
						openEndLine = line
					}
				}
			}
			for _, r := range s.Redirs {
				if r == nil || (r.Op != syntax.Hdoc && r.Op != syntax.DashHdoc) {
					continue
				}
				hdocs = append(hdocs, parsedHdoc{
					redir:         r,
					hasHereString: cmdHasHereString,
					openEndLine:   openEndLine,
				})
			}
			return true
		})
		stmtEndLine := int(stmt.End().Line())
		cursor := 0
		for _, h := range hdocs {
			r := h.redir
			if r.Word == nil {
				continue
			}
			if r.Hdoc != nil {
				start := int(r.Hdoc.Pos().Line()) - 1
				end := int(r.Hdoc.End().Line()) - 1
				if start < 0 {
					start = 0
				}
				if end >= len(lines) {
					end = len(lines) - 1
				}
				if end+1 > cursor {
					cursor = end + 1
				}
				if end+1 > stmtEndLine {
					stmtEndLine = end + 1
				}
				if preserveHereStringCredentials && h.hasHereString {
					continue
				}
				for i := start; i <= end; i++ {
					skip[i] = true
				}
				var execText string
				if preserveHereStringCredentials {
					execText = heredocCredentialText(r.Hdoc)
				} else {
					execText = heredocExecutableText(r.Hdoc)
				}
				// Attach after the heredoc terminator line so a multiline quote on
				// the opening command line cannot swallow extracted substitutions.
				if execText != "" && end >= 0 && end < len(lines) {
					appendedAfter[end] = append(appendedAfter[end], execText)
				}
				continue
			}
			// Empty heredoc: strip its terminator line so quotes in the delimiter
			// cannot leak into stripQuotedText.
			start := int(r.Word.End().Line())
			if h.openEndLine > start {
				start = h.openEndLine
			}
			if cursor > start {
				start = cursor
			}
			for start > 0 && start < len(lines) && strings.HasSuffix(strings.TrimSuffix(lines[start-1], "\r"), "\\") {
				start++
			}
			delim := unquoteHeredocDelim(r.Word)
			for i := start; i < len(lines); i++ {
				cand := strings.TrimSuffix(lines[i], "\r")
				if r.Op == syntax.DashHdoc {
					cand = strings.TrimLeft(cand, "\t")
				}
				if cand == delim {
					cursor = i + 1
					if i+1 > stmtEndLine {
						stmtEndLine = i + 1
					}
					if !(preserveHereStringCredentials && h.hasHereString) {
						skip[i] = true
					}
					break
				}
			}
		}
		if stmtEndLine > parsedThroughLine {
			parsedThroughLine = stmtEndLine
		}
	}
	if parseErr != nil && parsedThroughLine < len(lines) {
		// Strip only closed heredocs on non-here-string lines in an unparsed
		// tail so a bad expansion inside a later heredoc cannot leak unbalanced
		// quotes while unclosed heredocs and here-strings fail closed.
		for i := parsedThroughLine; i < len(lines); i++ {
			if strings.Contains(lines[i], "<<<") {
				continue
			}
			marker := heredocMarker(lines[i])
			if marker == "" {
				continue
			}
			for j := i + 1; j < len(lines); j++ {
				if strings.TrimSpace(lines[j]) == marker {
					for k := i + 1; k <= j; k++ {
						skip[k] = true
					}
					i = j
					break
				}
			}
		}
	}
	out := make([]string, 0, len(lines)+len(appendedAfter))
	for i, line := range lines {
		if !skip[i] {
			out = append(out, line)
		}
		if extra := appendedAfter[i]; len(extra) > 0 {
			out = append(out, extra...)
		}
	}
	return strings.Join(out, "\n")
}

// heredocCredentialText extracts raw printed syntax for executable expansions
// inside an unquoted heredoc so credential detection sees commands and secret
// variables that the shell evaluates while keeping literal heredoc lines stripped.
func heredocCredentialText(hdoc *syntax.Word) string {
	if hdoc == nil {
		return ""
	}
	var parts []string
	printer := syntax.NewPrinter()
	syntax.Walk(hdoc, func(n syntax.Node) bool {
		switch node := n.(type) {
		case *syntax.CmdSubst, *syntax.ProcSubst, *syntax.ParamExp:
			if isNilSyntaxNode(node) {
				return false
			}
			var b strings.Builder
			if err := printer.Print(&b, node); err == nil {
				if s := strings.TrimSpace(b.String()); s != "" {
					parts = append(parts, s)
				}
			}
			return false
		}
		return true
	})
	return strings.Join(parts, "\n")
}

// heredocExecutableText extracts only unquoted executable command tokens from
// command/process substitutions inside an unquoted heredoc body. Literal
// heredoc text, parameter/arithmetic data, quotes, and approval keywords are
// excluded so stdin data cannot forge explicit user approval or unbalance
// downstream quote stripping.
func heredocExecutableText(hdoc *syntax.Word) string {
	if hdoc == nil {
		return ""
	}
	var words []string
	collectHeredocSubstitutions(hdoc, &words)
	return strings.Join(words, " ")
}

func isNilSyntaxNode(node syntax.Node) bool {
	if node == nil {
		return true
	}
	v := reflect.ValueOf(node)
	return v.Kind() == reflect.Ptr && v.IsNil()
}

func collectHeredocSubstitutions(root syntax.Node, out *[]string) {
	if isNilSyntaxNode(root) {
		return
	}
	syntax.Walk(root, func(n syntax.Node) bool {
		switch node := n.(type) {
		case *syntax.CmdSubst:
			if node != nil {
				collectCmdSubstStmts(node.Stmts, out)
			}
			return false
		case *syntax.ProcSubst:
			if node != nil {
				collectCmdSubstStmts(node.Stmts, out)
			}
			return false
		}
		return true
	})
}

func collectCmdSubstStmts(stmts []*syntax.Stmt, out *[]string) {
	for _, stmt := range stmts {
		if stmt == nil {
			continue
		}
		for _, r := range stmt.Redirs {
			if r == nil {
				continue
			}
			if r.Word != nil {
				collectHeredocSubstitutions(r.Word, out)
			}
			if r.Hdoc != nil {
				collectHeredocSubstitutions(r.Hdoc, out)
			}
		}
		collectCmdSubstCommand(stmt.Cmd, out)
	}
}

func collectCmdSubstCommand(cmd syntax.Command, out *[]string) {
	if isNilSyntaxNode(cmd) {
		return
	}
	switch c := cmd.(type) {
	case *syntax.CallExpr:
		for _, a := range c.Assigns {
			if a == nil {
				continue
			}
			if a.Value != nil {
				collectHeredocSubstitutions(a.Value, out)
			}
			if a.Array != nil {
				collectHeredocSubstitutions(a.Array, out)
			}
			if a.Index != nil {
				collectHeredocSubstitutions(a.Index, out)
			}
		}
		for _, arg := range c.Args {
			collectExecutableWord(arg, out)
		}
	case *syntax.BinaryCmd:
		collectCmdSubstStmts([]*syntax.Stmt{c.X, c.Y}, out)
	case *syntax.Subshell:
		collectCmdSubstStmts(c.Stmts, out)
	case *syntax.Block:
		collectCmdSubstStmts(c.Stmts, out)
	case *syntax.IfClause:
		collectCmdSubstStmts(c.Cond, out)
		collectCmdSubstStmts(c.Then, out)
		if c.Else != nil {
			collectCmdSubstCommand(c.Else, out)
		}
	case *syntax.WhileClause:
		collectCmdSubstStmts(c.Cond, out)
		collectCmdSubstStmts(c.Do, out)
	case *syntax.ForClause:
		if c.Loop != nil {
			collectHeredocSubstitutions(c.Loop, out)
		}
		collectCmdSubstStmts(c.Do, out)
	case *syntax.CaseClause:
		if c.Word != nil {
			collectHeredocSubstitutions(c.Word, out)
		}
		for _, item := range c.Items {
			if item == nil {
				continue
			}
			for _, pat := range item.Patterns {
				if pat != nil {
					collectHeredocSubstitutions(pat, out)
				}
			}
			collectCmdSubstStmts(item.Stmts, out)
		}
	case *syntax.FuncDecl:
		collectCmdSubstStmts([]*syntax.Stmt{c.Body}, out)
	case *syntax.TimeClause:
		collectCmdSubstStmts([]*syntax.Stmt{c.Stmt}, out)
	case *syntax.CoprocClause:
		if c.Name != nil {
			collectHeredocSubstitutions(c.Name, out)
		}
		collectCmdSubstStmts([]*syntax.Stmt{c.Stmt}, out)
	default:
		collectHeredocSubstitutions(cmd, out)
	}
}

func appendSanitizedWordText(buf *strings.Builder, value string) {
	for _, r := range value {
		switch r {
		case '\'', '"', '\\', '`':
			continue
		default:
			buf.WriteRune(r)
		}
	}
}

func collectParamExpWord(w *syntax.Word, litBuf *strings.Builder, nested *[]string) {
	if w == nil {
		return
	}
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			appendSanitizedWordText(litBuf, p.Value)
		case *syntax.SglQuoted:
			appendSanitizedWordText(litBuf, p.Value)
		case *syntax.DblQuoted:
			for _, dp := range p.Parts {
				switch d := dp.(type) {
				case *syntax.Lit:
					appendSanitizedWordText(litBuf, d.Value)
				case *syntax.ParamExp:
					collectParamExpText(d, litBuf, nested)
				default:
					collectHeredocSubstitutions(d, nested)
				}
			}
		case *syntax.ParamExp:
			collectParamExpText(p, litBuf, nested)
		default:
			collectHeredocSubstitutions(p, nested)
		}
	}
}

func collectParamExpText(p *syntax.ParamExp, litBuf *strings.Builder, nested *[]string) {
	if p == nil {
		return
	}
	if p.Index != nil {
		collectHeredocSubstitutions(p.Index, nested)
	}
	if p.Slice != nil {
		if p.Slice.Offset != nil {
			collectHeredocSubstitutions(p.Slice.Offset, nested)
		}
		if p.Slice.Length != nil {
			collectHeredocSubstitutions(p.Slice.Length, nested)
		}
	}
	if p.Repl != nil {
		if p.Repl.Orig != nil {
			collectHeredocSubstitutions(p.Repl.Orig, nested)
		}
		if p.Repl.With != nil {
			collectParamExpWord(p.Repl.With, litBuf, nested)
		}
	}
	if p.Exp != nil && p.Exp.Word != nil {
		collectParamExpWord(p.Exp.Word, litBuf, nested)
	}
}

func collectExecutableWord(w *syntax.Word, out *[]string) {
	if w == nil {
		return
	}
	var litBuf strings.Builder
	var nested []string
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			appendSanitizedWordText(&litBuf, p.Value)
		case *syntax.SglQuoted:
			// Ignore literal quoted bytes.
		case *syntax.DblQuoted:
			for _, dp := range p.Parts {
				switch d := dp.(type) {
				case *syntax.Lit:
					// Ignore literal quoted bytes.
				case *syntax.ParamExp:
					collectParamExpText(d, &litBuf, &nested)
				default:
					collectHeredocSubstitutions(d, &nested)
				}
			}
		case *syntax.ParamExp:
			collectParamExpText(p, &litBuf, &nested)
		default:
			collectHeredocSubstitutions(p, &nested)
		}
	}
	if tok := strings.TrimSpace(explicitIntentMarker.ReplaceAllString(litBuf.String(), " ")); tok != "" {
		*out = append(*out, tok)
	}
	*out = append(*out, nested...)
}

func unquoteHeredocDelim(w *syntax.Word) string {
	var b strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			s := p.Value
			for i := 0; i < len(s); i++ {
				if s[i] == '\\' && i+1 < len(s) {
					i++
				}
				b.WriteByte(s[i])
			}
		case *syntax.SglQuoted:
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			for _, dp := range p.Parts {
				if lit, ok := dp.(*syntax.Lit); ok {
					b.WriteString(lit.Value)
				} else {
					_ = syntax.NewPrinter().Print(&b, dp)
				}
			}
		default:
			_ = syntax.NewPrinter().Print(&b, p)
		}
	}
	return b.String()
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
