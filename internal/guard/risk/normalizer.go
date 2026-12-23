package risk

import (
	"fmt"
	"mvdan.cc/sh/v3/syntax"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/kontext-security/kontext/internal/payloadcapture"
)

// credentialReference is a classification signal, not a redactor: it matches
// the shapes redaction removes, so it must only ever run on raw command text.
var credentialReference = regexp.MustCompile(`(?i)(authorization\s*:|bearer\s+[a-z0-9._~+/=-]+|api[_-]?key\s*[=:]|secret\s*[=:]|token\s*[=:]|\$\{?[A-Z0-9_]*(TOKEN|SECRET|API_KEY|ACCESS_KEY)[A-Z0-9_]*)`)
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
	commandSignalText, commandIntentText := commandRiskTexts(toolName, command)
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
	intentText := strings.ToLower(fmt.Sprintf("%s %s %s", toolName, commandIntentText, combinedInput))
	if explicitIntent(intentText) {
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
	return credentialReference.MatchString(stripHereDocs(command, true))
}

// commandRiskTexts returns two command views: riskText fails closed by keeping
// unparsed tail and opaque fallback bytes so destructive commands cannot hide;
// intentText includes only statements the parser completed (with heredocs,
// comments and quoted literals stripped), so fallback-only data cannot satisfy
// explicit-intent overrides.
var powerShellTypographicQuotes = strings.NewReplacer(
	"‘", "'", "’", "'", "‚", "'", "‛", "'",
	"“", `"`, "”", `"`, "„", `"`,
)

const maxPowerShellDepth = 32

func commandRiskTexts(toolName, command string) (riskText, intentText string) {
	if IsPowerShellTool(toolName) {
		return powerShellRiskTexts(command)
	}
	parsed, tail, opaque := splitHereDocs(command, false, true)
	return parsed + stripQuotedText(tail) + opaque, parsed
}

// stripHereDocs removes heredoc bodies and their terminator lines, keeping the
// opening line and everything after the terminator. It asks the Bash parser for
// the exact heredoc spans so arithmetic "<<", here-strings, quoted or
// substituted text and comments are never mistaken for heredoc openers. Spans
// are collected from every statement the parser completes, so a later syntax
// error cannot discard heredocs that were already parsed safely; the unparsed
// tail adds no span and therefore stays visible to the risk scan. Unquoted
// heredoc bodies keep their expansions: every one when keepParamExp is set (so
// credential references stay visible), otherwise only command substitutions,
// because a parameter default such as ${x:-text} or an arithmetic operand is
// data, not a command. Kept substitutions lose their comments and the
// backslashes Bash removes before it parses a backquoted command.
func stripHereDocs(command string, keepParamExp bool) string {
	parsed, tail, opaque := splitHereDocs(command, keepParamExp, false)
	return parsed + tail + opaque
}

// splitHereDocs strips heredocs and returns the command in three parts: the
// statements the parser completed, whose quotes and comments are all known;
// the tail it did not complete; and the opaque rest, where it is unclear which
// bytes are heredoc text, so quotes and comments there must not hide anything.
// When stripData is set, parsed also blanks comments and quoted literal data
// using the parsed AST while keeping executable command substitutions intact.
func splitHereDocs(command string, keepParamExp, stripData bool) (parsed, tail, opaque string) {
	type span struct {
		start, end int
		space      bool
	}
	var redirects, pending []*syntax.Redirect // pending ones have no body yet
	var noise []span                          // comments and backquote escapes, dropped from kept parts
	var dataSpans []span                      // parsed comments and quoted literals, blanked when stripData is set
	escapes := make(map[int]bool)
	words := make(map[int]int) // start to end of nodes that can hold a line break
	parsedEnd, opaqueStart := 0, len(command)
	addDataSpans := func(start, end int, kept []syntax.Node) {
		if start < 0 || start >= end || end > len(command) {
			return
		}
		pos := start
		for _, k := range kept {
			ks, ke := int(k.Pos().Offset()), int(k.End().Offset())
			if ks < pos || ks >= ke || ke > end {
				continue
			}
			if ks > pos {
				dataSpans = append(dataSpans, span{start: pos, end: ks, space: true})
			}
			pos = ke
		}
		if end > pos {
			dataSpans = append(dataSpans, span{start: pos, end: end, space: true})
		}
	}
	var parents []syntax.Node
	visit := func(node syntax.Node) bool {
		if node == nil {
			parents = parents[:len(parents)-1]
			return true
		}
		switch n := node.(type) {
		case *syntax.Redirect:
			if (n.Op == syntax.Hdoc || n.Op == syntax.DashHdoc) && n.Word != nil {
				redirects = append(redirects, n)
				if n.Hdoc == nil {
					pending = append(pending, n)
				}
			}
		case *syntax.CmdSubst:
			if n.Backquotes {
				_, inDouble := parents[len(parents)-1].(*syntax.DblQuoted)
				markBackquoteEscapes(command, n, inDouble, escapes)
			}
		case *syntax.Comment:
			end, continued := commentEnd(command, n, parents)
			if continued {
				// The parser reads the continued line as commands.
				opaqueStart = min(opaqueStart, end)
			}
			cs := span{start: int(n.Hash.Offset()), end: end}
			parsedEnd = max(parsedEnd, end)
			noise = append(noise, cs)
			if stripData {
				dataSpans = append(dataSpans, span{start: cs.start, end: cs.end, space: true})
			}
		case *syntax.SglQuoted:
			if stripData {
				dataSpans = append(dataSpans, span{start: int(n.Pos().Offset()), end: int(n.End().Offset()), space: true})
			}
		case *syntax.DblQuoted:
			if stripData {
				addDataSpans(int(n.Pos().Offset()), int(n.End().Offset()), hereDocKeptParts(n.Parts, false))
			}
		case *syntax.ArithmExp, *syntax.ArithmCmd:
			if stripData {
				addDataSpans(int(n.Pos().Offset()), int(n.End().Offset()), keptCmdSubsts(n))
			}
		}
		switch node.(type) {
		case *syntax.SglQuoted, *syntax.DblQuoted, *syntax.ParamExp, *syntax.CmdSubst, *syntax.ProcSubst,
			*syntax.ArithmExp, *syntax.ArithmCmd, *syntax.ExtGlob, *syntax.Comment:
			words[int(node.Pos().Offset())] = int(node.End().Offset())
		}
		parents = append(parents, node)
		return true
	}
	// readPending visits the bodies read since their statement was completed.
	readPending := func() {
		unread := pending
		pending = nil
		for _, r := range unread {
			if r.Hdoc == nil {
				pending = append(pending, r)
				continue
			}
			parents = []syntax.Node{r}
			syntax.Walk(r.Hdoc, visit)
			parents = nil
			parsedEnd = max(parsedEnd, int(r.Hdoc.End().Offset()))
		}
	}
	failed := false
	parser := syntax.NewParser(syntax.Variant(syntax.LangBash), syntax.KeepComments(true))
	// Do not leave this loop early: StmtsSeq can yield a second error after the
	// first, which panics once the loop has ended (Parser.Stmts does that).
	for stmt, err := range parser.StmtsSeq(strings.NewReader(command)) {
		if err != nil {
			failed = true
			continue
		}
		// Bodies found from here on were read without a syntax error.
		readPending()
		if n := len(pending); n > 0 && stmt.Pos().Line() > pending[n-1].Pos().Line() {
			start := heredocBodyStart(command, int(pending[n-1].Word.End().Offset()), words)
			if start >= 0 && int(stmt.Pos().Offset()) >= start {
				pending = nil // read and empty
			}
		}
		syntax.Walk(stmt, visit)
		parsedEnd = max(parsedEnd, int(stmt.End().Offset()))
	}
	unread := make(map[*syntax.Redirect]bool)
	if !failed {
		readPending()
	} else {
		for _, r := range pending {
			unread[r] = true
			opaqueStart = min(opaqueStart, parsedEnd)
		}
	}
	for i := range escapes {
		noise = append(noise, span{start: i, end: i + 1})
	}
	sort.Slice(noise, func(i, j int) bool { return noise[i].start < noise[j].start })
	// Bodies follow the opening line in the source order of their "<<" words.
	sort.Slice(redirects, func(i, j int) bool { return redirects[i].Word.Pos().Offset() < redirects[j].Word.Pos().Offset() })

	var spans []span
	lineNext := make(map[int]int)
	for _, r := range redirects {
		if unread[r] {
			continue
		}
		wordEnd := int(r.Word.End().Offset())
		lineBodyStart := heredocBodyStart(command, wordEnd, words)
		var s span
		if r.Hdoc != nil {
			// The span covers the body and the terminator line.
			s = span{start: int(r.Hdoc.Pos().Offset()), end: int(r.Hdoc.End().Offset())}
			if s.start < 0 || s.start >= s.end || s.end > len(command) {
				continue
			}
			if strings.HasPrefix(command[s.end:], "\n") {
				s.end++
			}
			if lineBodyStart >= 0 {
				cur := max(lineBodyStart, lineNext[lineBodyStart])
				if s.start == cur {
					lineNext[lineBodyStart] = s.end
				}
			}
			// An unquoted heredoc body is expanded by the shell, so command
			// substitutions inside it run. Keep those parts visible and strip
			// only the literal text around them and the terminator line.
			pos := s.start
			kept := false
			// skipTo removes [pos, to) but keeps the first line break after a
			// kept part so adjacent substitutions stay on separate lines.
			skipTo := func(to int) {
				from := pos
				if kept {
					if i := strings.IndexByte(command[pos:to], '\n'); i >= 0 {
						to2 := pos + i
						if to2 > from {
							spans = append(spans, span{start: from, end: to2})
						}
						pos = to2 + 1
						from = pos
					}
				}
				if to > from {
					spans = append(spans, span{start: from, end: to})
				}
				pos = to
			}
			for _, part := range hereDocKeptParts(r.Hdoc.Parts, keepParamExp) {
				ps, pe := int(part.Pos().Offset()), int(part.End().Offset())
				if ps < pos || ps >= pe || pe > s.end {
					continue
				}
				skipTo(ps)
				// Quote characters in a comment and backslashes Bash removes
				// must not reach stripQuotedText.
				first := sort.Search(len(noise), func(i int) bool { return noise[i].start >= ps })
				for _, n := range noise[first:] {
					if n.start >= pe {
						break
					}
					spans = append(spans, span{start: n.start, end: min(n.end, pe)})
				}
				pos, kept = pe, true
			}
			if kept {
				skipTo(s.end)
				continue
			}
		} else {
			if lineBodyStart < 0 {
				continue
			}
			start := max(lineBodyStart, lineNext[lineBodyStart])
			es, ee, ok := emptyHereDocSpan(command, r, start)
			if !ok {
				opaqueStart = min(opaqueStart, start)
				continue
			}
			s = span{start: es, end: ee}
			lineNext[lineBodyStart] = s.end
		}
		spans = append(spans, s)
	}
	if stripData {
		spans = append(spans, dataSpans...)
	}
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		return spans[i].end > spans[j].end
	})
	parsedEnd = min(parsedEnd, opaqueStart)
	part := func(pos, end int) string {
		var b strings.Builder
		for _, s := range spans {
			// Spans of a nested heredoc or quote can overlap those of an outer one.
			if s.end <= pos {
				continue
			}
			if s.start >= end {
				break
			}
			if s.start > pos {
				b.WriteString(command[pos:s.start])
			}
			if s.space {
				b.WriteByte(' ')
			}
			if pos = s.end; pos >= end {
				return b.String()
			}
		}
		b.WriteString(command[pos:end])
		return b.String()
	}
	return part(0, parsedEnd), part(parsedEnd, opaqueStart), command[opaqueStart:]
}

// hereDocKeptParts returns the outermost expansions of an unquoted heredoc body
// that must stay visible. With keepParamExp every non-literal part is kept.
// Otherwise it descends through parameter and arithmetic expansions and keeps
// only command substitutions, so ${x:-$(cmd)} and $((n + $(cmd))) keep $(cmd)
// but not literal text or operand names.
func hereDocKeptParts(parts []syntax.WordPart, keepParamExp bool) []syntax.Node {
	var kept []syntax.Node
	for _, part := range parts {
		if _, lit := part.(*syntax.Lit); lit {
			continue
		}
		if keepParamExp {
			kept = append(kept, part)
			continue
		}
		syntax.Walk(part, func(node syntax.Node) bool {
			if _, ok := node.(*syntax.CmdSubst); ok {
				kept = append(kept, node)
				return false
			}
			return true
		})
	}
	return kept
}

// keptCmdSubsts returns the outermost command substitutions inside node in
// source order, so arithmetic data spans can blank operand names while keeping
// executable substitutions intact.
func keptCmdSubsts(node syntax.Node) []syntax.Node {
	var kept []syntax.Node
	syntax.Walk(node, func(child syntax.Node) bool {
		if _, ok := child.(*syntax.CmdSubst); ok {
			kept = append(kept, child)
			return false
		}
		return true
	})
	sort.Slice(kept, func(i, j int) bool {
		return kept[i].Pos().Offset() < kept[j].Pos().Offset()
	})
	return kept
}

// powerShellRiskTexts scans a PowerShell command according to PowerShell
// quoting, escape, here-string and comment rules (backticks escape characters
// rather than starting command substitutions; $(...) inside double quotes and
// expandable here-strings remains executable). Unclosed constructs fail closed:
// riskText keeps the unclosed tail verbatim while intentText stops before it.
func powerShellRiskTexts(command string) (riskText, intentText string) {
	src := powerShellTypographicQuotes.Replace(strings.ReplaceAll(command, "\r\n", "\n"))
	var out strings.Builder
	out.Grow(len(src))
	_, failIn, failOut, ok := scanPowerShell(src, 0, false, 0, &out)
	if !ok {
		prefix := out.String()[:failOut]
		return prefix + src[failIn:], prefix
	}
	cleaned := out.String()
	return cleaned, cleaned
}

func isPowerShellWordSep(c byte) bool {
	switch c {
	case ' ', '\t', '\n', '\r', ';', '&', '|', '(', ')', '{', '}':
		return true
	default:
		return false
	}
}

func scanPowerShell(src string, start int, inSubexpr bool, depth int, out *strings.Builder) (next, failIn, failOut int, ok bool) {
	if depth > maxPowerShellDepth {
		return 0, start, out.Len(), false
	}
	atWordStart := true
	parenDepth := 0
	for i := start; i < len(src); {
		c := src[i]
		switch {
		case c == '`':
			if i+1 < len(src) {
				if src[i+1] == '\n' {
					out.WriteString(" \n")
					atWordStart = true
				} else {
					out.WriteByte(c)
					out.WriteByte(src[i+1])
					atWordStart = false
				}
				i += 2
				continue
			}
			out.WriteByte(c)
			atWordStart = false
			i++
		case c == '#' && atWordStart:
			out.WriteByte(' ')
			if nl := strings.IndexByte(src[i:], '\n'); nl >= 0 {
				i += nl
			} else {
				i = len(src)
			}
			atWordStart = false
		case c == '<' && atWordStart && i+1 < len(src) && src[i+1] == '#':
			startIn, startOut := i, out.Len()
			end := strings.Index(src[i+2:], "#>")
			if end < 0 {
				return 0, startIn, startOut, false
			}
			out.WriteByte(' ')
			for _, ch := range src[i+2 : i+2+end] {
				if ch == '\n' {
					out.WriteByte('\n')
				}
			}
			out.WriteByte(' ')
			i += end + 4
			atWordStart = true
		case c == '@' && (atWordStart || (i > 0 && (src[i-1] == '=' || src[i-1] == ',' || src[i-1] == '+'))) && i+1 < len(src) && (src[i+1] == '"' || src[i+1] == '\''):
			startIn, startOut := i, out.Len()
			end, matched, closed := scanPowerShellHereString(src, i, src[i+1], depth, out)
			if matched {
				if !closed {
					return 0, startIn, startOut, false
				}
				i = end
				atWordStart = false
				continue
			}
			out.WriteByte(c)
			atWordStart = false
			i++
		case c == '\'':
			startIn, startOut := i, out.Len()
			end, closed := scanPowerShellSingleQuoted(src, i, out)
			if !closed {
				return 0, startIn, startOut, false
			}
			i = end
			atWordStart = false
		case c == '"':
			startIn, startOut := i, out.Len()
			end, closed := scanPowerShellDoubleQuoted(src, i, depth, out)
			if !closed {
				return 0, startIn, startOut, false
			}
			i = end
			atWordStart = false
		case inSubexpr && c == '(':
			parenDepth++
			out.WriteByte(c)
			atWordStart = true
			i++
		case inSubexpr && c == ')':
			if parenDepth == 0 {
				out.WriteByte(c)
				return i + 1, 0, 0, true
			}
			parenDepth--
			out.WriteByte(c)
			atWordStart = false
			i++
		default:
			out.WriteByte(c)
			atWordStart = isPowerShellWordSep(c)
			i++
		}
	}
	if inSubexpr {
		return 0, start, out.Len(), false
	}
	return len(src), 0, 0, true
}

func scanPowerShellSingleQuoted(src string, i int, out *strings.Builder) (int, bool) {
	out.WriteByte(' ')
	for j := i + 1; j < len(src); j++ {
		switch src[j] {
		case '\'':
			if j+1 < len(src) && src[j+1] == '\'' {
				j++
				continue
			}
			out.WriteByte(' ')
			return j + 1, true
		case '\n':
			out.WriteByte('\n')
		}
	}
	return 0, false
}

func scanPowerShellDoubleQuoted(src string, i, depth int, out *strings.Builder) (int, bool) {
	out.WriteByte(' ')
	for j := i + 1; j < len(src); j++ {
		switch {
		case src[j] == '`':
			if j+1 >= len(src) {
				return 0, false
			}
			if src[j+1] == '\n' {
				out.WriteByte('\n')
			}
			j++
		case src[j] == '"':
			if j+1 < len(src) && src[j+1] == '"' {
				j++
				continue
			}
			out.WriteByte(' ')
			return j + 1, true
		case src[j] == '$' && j+1 < len(src) && src[j+1] == '(':
			out.WriteString(" $(")
			next, _, _, ok := scanPowerShell(src, j+2, true, depth+1, out)
			if !ok {
				return 0, false
			}
			out.WriteByte(' ')
			j = next - 1
		case src[j] == '\n':
			out.WriteByte('\n')
		}
	}
	return 0, false
}

func scanPowerShellHereString(src string, i int, quote byte, depth int, out *strings.Builder) (end int, matched, closed bool) {
	j := i + 2
	for j < len(src) && (src[j] == ' ' || src[j] == '\t') {
		j++
	}
	if j >= len(src) || src[j] != '\n' {
		return 0, false, false
	}
	out.WriteString(" \n")
	j++
	atLineStart := true
	for j < len(src) {
		if atLineStart && src[j] == quote && j+1 < len(src) && src[j+1] == '@' {
			out.WriteByte(' ')
			return j + 2, true, true
		}
		if quote == '\'' {
			if src[j] == '\n' {
				out.WriteByte('\n')
				atLineStart = true
			} else {
				atLineStart = false
			}
			j++
			continue
		}
		switch {
		case src[j] == '`':
			if j+1 >= len(src) {
				return 0, true, false
			}
			if src[j+1] == '\n' {
				out.WriteByte('\n')
				atLineStart = true
			} else {
				atLineStart = false
			}
			j += 2
		case src[j] == '$' && j+1 < len(src) && src[j+1] == '(':
			out.WriteString(" $(")
			next, _, _, ok := scanPowerShell(src, j+2, true, depth+1, out)
			if !ok {
				return 0, true, false
			}
			out.WriteByte(' ')
			atLineStart = false
			j = next
		case src[j] == '\n':
			out.WriteByte('\n')
			atLineStart = true
			j++
		default:
			atLineStart = false
			j++
		}
	}
	return 0, true, false
}

// heredocBodyStart returns the offset where the heredoc bodies of the logical
// line that holds offset from begin, or -1 when no line break follows. A
// backslash-newline or a line break inside one of words continues the opening
// line, so redirections on its physical lines share one body queue.
func heredocBodyStart(command string, from int, words map[int]int) int {
	if from < 0 || from > len(command) {
		return -1
	}
	for i := from; i < len(command); i++ {
		for end := words[i]; end > i; end = words[i] {
			i, from = end, end
		}
		if i < len(command) && command[i] == '\n' && !continuesLine(command, from, i) {
			return i + 1
		}
	}
	return -1
}

// continuesLine reports whether an odd run of backslashes after from precedes
// the line break at i, so that the shell removes both.
func continuesLine(command string, from, i int) bool {
	slashes := 0
	for j := i - 1; j >= from && command[j] == '\\'; j-- {
		slashes++
	}
	return slashes%2 == 1
}

// markBackquoteEscapes adds to escapes the offsets of the backslashes Bash
// removes from a backquoted substitution before parsing it: those before "$",
// "`" or "\", and before a double quote when the substitution itself sits in
// double quotes. Each nesting level removes its own layer, so callers must mark
// an outer substitution before the ones inside it.
func markBackquoteEscapes(command string, cs *syntax.CmdSubst, inDouble bool, escapes map[int]bool) {
	end := min(int(cs.Right.Offset()), len(command))
	next := func(i int) int {
		for i++; i < end && escapes[i]; i++ {
		}
		return i
	}
	for i := next(int(cs.Left.Offset())); i < end; i = next(i) {
		if command[i] != '\\' {
			continue
		}
		n := next(i)
		if n >= end {
			return
		}
		if c := command[n]; c == '$' || c == '`' || c == '\\' || (inDouble && c == '"') {
			escapes[i] = true
			i = n
		}
	}
}

// commentEnd returns the offset where a comment ends in the source: the line
// break, or the closing backquote of the substitution around it. The parsed
// comment text cannot give this, as it omits removed backquote escapes. Bash
// removes a backslash-newline in backquotes and unquoted heredoc bodies before
// it looks for comments, so there the comment goes on; continued reports that.
func commentEnd(command string, c *syntax.Comment, parents []syntax.Node) (end int, continued bool) {
	start, limit := int(c.Hash.Offset()), len(command)
	joins := false
	for _, p := range parents {
		switch p := p.(type) {
		case *syntax.CmdSubst:
			if p.Backquotes {
				joins = true
				limit = min(limit, int(p.Right.Offset()))
			}
		case *syntax.Redirect:
			joins = joins || p.Op == syntax.Hdoc || p.Op == syntax.DashHdoc
		}
	}
	for end = start; end < limit; end++ {
		if command[end] == '\n' {
			if !joins || !continuesLine(command, start, end) {
				break
			}
			continued = true
		}
	}
	return end, continued
}

// emptyHereDocSpan locates the terminator line of a heredoc whose body is
// empty. It reports false when the delimiter is not statically known or the
// terminator line is absent, so the text stays visible.
func emptyHereDocSpan(command string, r *syntax.Redirect, start int) (int, int, bool) {
	if start < 0 || start >= len(command) {
		return 0, 0, false
	}
	delim, ok := hereDocDelimiter(r.Word)
	if !ok {
		return 0, 0, false
	}
	end := len(command)
	if i := strings.IndexByte(command[start:], '\n'); i >= 0 {
		end = start + i + 1
	}
	line := strings.TrimSuffix(strings.TrimSuffix(command[start:end], "\n"), "\r")
	if r.Op == syntax.DashHdoc {
		line = strings.TrimLeft(line, "\t")
	}
	if line != delim {
		return 0, 0, false
	}
	return start, end, true
}

// hereDocDelimiter returns the delimiter text the shell compares terminator
// lines against: quotes removed and backslash escapes resolved.
func hereDocDelimiter(word *syntax.Word) (string, bool) {
	if word == nil {
		return "", false
	}
	var b strings.Builder
	var add func(parts []syntax.WordPart, inDouble bool) bool
	add = func(parts []syntax.WordPart, inDouble bool) bool {
		for _, part := range parts {
			switch p := part.(type) {
			case *syntax.Lit:
				for i := 0; i < len(p.Value); i++ {
					if p.Value[i] == '\\' && i+1 < len(p.Value) {
						next := p.Value[i+1]
						if !inDouble || next == '$' || next == '`' || next == '"' || next == '\\' || next == '\n' {
							i++
						}
					}
					b.WriteByte(p.Value[i])
				}
			case *syntax.SglQuoted:
				if p.Dollar {
					return false
				}
				b.WriteString(p.Value)
			case *syntax.DblQuoted:
				if !add(p.Parts, true) {
					return false
				}
			default:
				return false
			}
		}
		return true
	}
	if !add(word.Parts, false) {
		return "", false
	}
	return b.String(), true
}

func isShellWordSep(r rune) bool {
	switch r {
	case ' ', '\t', '\n', '\r', ';', '&', '|', '(', ')', '<', '>':
		return true
	default:
		return false
	}
}

// stripQuotedText blanks quoted text and comments in unparsed shell tails,
// stopping at a heredoc whose body it cannot distinguish from commands. It
// tracks nested $(...) and ${...} quote contexts inside double quotes so inner
// quotes cannot toggle the outer quote state. A quote or nested context that
// never closes stays visible (fail-closed).
func stripQuotedText(value string) string {
	type substFrame struct {
		close rune
		depth int
	}
	var b strings.Builder
	var nesting []rune     // open "${" and "(", innermost last
	var subst []substFrame // open "$(...)" / "${...}" contexts inside double quotes
	angles := 0            // length of the current run of "<"
	quoteIn, quoteOut := 0, 0
	inSingle := false
	inDouble := false
	inComment := false
	escaped := false
	atWordStart := true
	// inANSI marks a $'...' string, where a backslash does escape the quote;
	// in a plain '...' string a backslash is literal.
	inANSI := false
	prev := rune(0)
	// beforeEscape is prev as it stood when the last backslash was read, so a
	// line continuation can leave the preceding rune in place: a "$" and a
	// quote split by backslash-newline still form an ANSI-C string opener.
	beforeEscape := rune(0)
	beforeEscapeWordStart := true
	for i, r := range value {
		cur := r
		if !inComment && !inSingle {
			if r == '<' && !escaped {
				angles++
			} else if angles == 2 {
				return b.String() + value[i:]
			} else if r != '\\' && !escaped {
				angles = 0
			}
		}
		if !inSingle && !inDouble && len(subst) == 0 {
			quoteIn, quoteOut = i, b.Len()
		}
		switch {
		case inComment:
			if r == '\n' {
				inComment = false
				atWordStart = true
				b.WriteRune('\n')
			} else {
				b.WriteRune(' ')
			}
		case escaped:
			escaped = false
			cur = 0
			atWordStart = false
			if r == '\n' && !inSingle {
				cur = beforeEscape
				atWordStart = beforeEscapeWordStart
			}
			if !inSingle && !inDouble {
				b.WriteRune(r)
			}
		case r == '\\' && (!inSingle || inANSI):
			escaped = true
			beforeEscape = prev
			beforeEscapeWordStart = atWordStart
			atWordStart = false
			if !inSingle && !inDouble {
				b.WriteRune(r)
			}
		case r == '#' && !inSingle && !inDouble && atWordStart &&
			(len(nesting) == 0 || nesting[len(nesting)-1] != '{') &&
			(len(subst) == 0 || subst[len(subst)-1].close != '}'):
			inComment = true
			atWordStart = false
			b.WriteRune(' ')
		case r == '\'' && !inDouble:
			inANSI = !inSingle && prev == '$'
			inSingle = !inSingle
			atWordStart = false
			b.WriteRune(' ')
		case r == '"' && !inSingle:
			inDouble = !inDouble
			atWordStart = false
			b.WriteRune(' ')
		case inDouble && prev == '$' && (r == '(' || r == '{'):
			closeRune := ')'
			if r == '{' {
				closeRune = '}'
			}
			subst = append(subst, substFrame{close: closeRune, depth: 1})
			inDouble = false
			atWordStart = r == '('
			b.WriteRune(r)
		case inSingle || inDouble:
			atWordStart = false
			if r == '\n' {
				b.WriteRune('\n')
			} else {
				b.WriteRune(' ')
			}
		default:
			if len(subst) > 0 {
				top := &subst[len(subst)-1]
				switch {
				case top.close == ')' && r == '(' || top.close == '}' && r == '{' && prev == '$':
					top.depth++
				case r == top.close:
					top.depth--
					if top.depth == 0 {
						subst = subst[:len(subst)-1]
						inDouble = true
						atWordStart = false
						b.WriteRune(r)
						prev = cur
						continue
					}
				}
			}
			n := len(nesting)
			switch {
			case r == '(' || r == '{' && prev == '$':
				nesting = append(nesting, r)
			case n > 0 && (r == ')' && nesting[n-1] == '(' || r == '}' && nesting[n-1] == '{'):
				nesting = nesting[:n-1]
			}
			atWordStart = isShellWordSep(r)
			b.WriteRune(r)
		}
		prev = cur
	}
	if inSingle || inDouble || len(subst) > 0 {
		return b.String()[:quoteOut] + value[quoteIn:]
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
