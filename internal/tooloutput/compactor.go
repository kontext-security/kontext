// Package tooloutput implements tool output compaction. The daemon sends a
// large tool output to the Kontext API and applies what comes back: Claude
// Code and Codex outputs are shortened live, with the full output saved where
// the agent can read it back. No secret leaves the device with an output or
// its context, and the agent sees the lines it is shown as they were (see
// hideSecrets). An output no hook can change, such as that of a shell call a
// code mode script makes, is never sent; the Codex proxy shortens code mode
// results in the model's requests instead (see ProxyOutput). The endpoint
// configuration's switch turns it on, and every failure leaves the output as
// it was.
package tooloutput

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kontext-security/kontext/internal/diagnostic"
	"github.com/kontext-security/kontext/internal/hook"
	"github.com/kontext-security/kontext/internal/modelusage"
)

// HookWait bounds the whole live round trip as the hook sees it.
const HookWait = 3 * time.Second

// apiWait bounds the daemon's part, transcript read and API call included,
// leaving it time to save the output and answer the hook before HookWait
// runs out. A variable so tests need not wait it out.
var apiWait = 2750 * time.Millisecond

const (
	readBackWait = 10 * time.Second
	// maxLive bounds live calls in flight. Each holds a hook connection, and
	// policy decisions must never queue behind them.
	maxLive = 8
	// maxProxyLive bounds the Codex proxy's calls in flight. A model request's
	// parts share one connection, so they wait for a call, within the
	// proxy's budget, and take none of the hooks'.
	maxProxyLive = 8
	queueSize    = 32
	// Retention is how long a session's saved outputs are kept after the
	// newest of them was saved.
	Retention = 7 * 24 * time.Hour
	// maxSavedBytes caps the saved outputs of all sessions together (see
	// Prune).
	maxSavedBytes = 512 << 20
	pruneInterval = time.Hour
	// sessionIdle is how long a session's state is kept in memory after its
	// last event. Saved records reload from disk if it comes back.
	sessionIdle = 24 * time.Hour
)

type Options struct {
	// Client is the API client; without one nothing is sent.
	Client *Client
	// Enabled reports the endpoint's switch. Nil reads as off.
	Enabled func() bool
	// Dir is where full outputs are saved (DefaultDirForDB).
	Dir        string
	Diagnostic diagnostic.Logger
	// Home is the user's home directory, for ~ in paths and the check that
	// keeps the daemon out of folders macOS guards; "" means the current
	// user's.
	Home string
	Now  func() time.Time
	// OnFailOpen is invoked (nil-safe) whenever compaction leaves an output
	// unchanged because of an error (API failure, timeout, or saturation).
	OnFailOpen func(error)
}

type Compactor struct {
	client     *Client
	enabled    func() bool
	dir        string
	refs       *regexp.Regexp
	dirName    string
	diagnostic diagnostic.Logger
	home       string
	now        func() time.Time
	onFailOpen func(error)

	live      chan struct{}
	proxyLive chan struct{}
	readBacks chan ReadBack

	mu       sync.Mutex
	sessions map[string]*session
}

// session is what the compactor knows about one agent session.
type session struct {
	goal     string
	touched  time.Time
	records  []record
	reported map[[2]string]bool
	// claimed holds the calls whose output was taken up (see claim).
	claimed map[string]bool
	// decided holds the proxy's answers by call and part (see proxyName), so
	// asking again gets the same answer. Nil keeps the part.
	decided map[string]*string
}

// record is a compaction the agent saw, kept to recognize its read-backs. It
// is saved next to the output as <toolUseId>.json.
type record struct {
	EventID   string `json:"eventId"`
	ToolUseID string `json:"toolUseId"`
	// Part is set on a printed part of a code mode result the proxy changed.
	Part int    `json:"part,omitempty"`
	Kind string `json:"kind"`
	// FilePath and Omitted (file line ranges, both ends included) describe a
	// compacted Read.
	FilePath          string   `json:"filePath,omitempty"`
	Omitted           [][2]int `json:"omitted,omitempty"`
	FirstLine         int      `json:"firstLine,omitempty"`
	ReadBackTokenEnds []int    `json:"readBackTokenEnds,omitempty"`
	// At orders a session's records, newest last, across a restart.
	At time.Time `json:"at"`
}

func New(opts Options) *Compactor {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	// The agent is told where a saved output is; that must not depend on
	// its working directory.
	if dir, err := filepath.Abs(opts.Dir); err == nil && opts.Dir != "" {
		opts.Dir = dir
	}
	dirName := saveDirName(opts.Dir)
	return &Compactor{
		client:     opts.Client,
		enabled:    opts.Enabled,
		dir:        opts.Dir,
		refs:       savedRefPattern(dirName),
		dirName:    dirName,
		diagnostic: opts.Diagnostic,
		home:       opts.Home,
		now:        now,
		onFailOpen: opts.OnFailOpen,
		live:       make(chan struct{}, maxLive),
		proxyLive:  make(chan struct{}, maxProxyLive),
		readBacks:  make(chan ReadBack, queueSize),
		sessions:   map[string]*session{},
	}
}

func (c *Compactor) on() bool {
	return c != nil && c.client != nil && c.dir != "" && c.enabled != nil && c.enabled()
}

func (c *Compactor) reportFailOpen(err error) {
	if c != nil && c.onFailOpen != nil {
		c.onFailOpen(err)
	}
}

// Offers reports whether a PostToolUse is one live compaction would take up,
// for the daemon's answer to offer it: the switch is on and the output is a
// candidate. It is cheap; Compact makes the rest of the checks.
func (c *Compactor) Offers(event hook.Event) bool {
	_, ok := liveOutput(event)
	return ok && c.on()
}

// Compact runs live compaction for a PostToolUse and returns the tool
// response the agent should see instead, or nil to leave the output
// unchanged: when the switch is off, the output is not a candidate, the call
// reads a saved output back or was taken up already, or anything fails. The
// output comes with the event, so no file of the call is opened, wherever it
// is.
func (c *Compactor) Compact(ctx context.Context, event hook.Event) map[string]any {
	out, ok := liveOutput(event)
	if !ok || !c.on() || c.readsBack(event) {
		return nil
	}
	if !safeSegment(event.SessionID) || !safeSegment(event.ToolUseID) || !c.claim(event) {
		return nil
	}
	select {
	case c.live <- struct{}{}:
		defer func() { <-c.live }()
	default:
		c.diagnostic.Printf("tool output compaction: too many calls in flight; output left as is\n")
		c.reportFailOpen(errors.New("tool output compaction: too many calls in flight"))
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, apiWait)
	defer cancel()

	// Codex's model gets the shorter output in place of the whole tool
	// result, which starts with how the command exited. A call whose command
	// has not finished, or whose output the model already has, is left as is.
	head := ""
	if event.Agent == "codex" {
		code, finished := codexExitCode(event, c.home)
		if !finished {
			return nil
		}
		head = "Process exited with code " + strconv.Itoa(code) + "\n"
	}
	saved := filepath.Join(c.dir, event.SessionID, event.ToolUseID+".txt")
	request := c.request(event, out, c.goal(event.SessionID))
	if out.kind == KindText {
		request.Output.RecoveryPath = saved
	}
	response, replacement, ok := c.ask(ctx, request)
	if !ok || !out.acceptable(replacement) {
		return nil
	}
	text := head + replacement
	if out.limit > 0 && len(text) > out.limit {
		c.diagnostic.Printf("tool output compaction: shortened output too long for the agent; output left as is\n")
		return nil
	}
	compaction := record{
		EventID: response.EventID, ToolUseID: event.ToolUseID, Kind: out.kind, At: c.now(),
		FirstLine: max(1, out.startLine), ReadBackTokenEnds: response.ReadBackTokenEnds,
	}
	if out.kind == KindText {
		// The full output must be readable before the agent is told where.
		if err := writePrivate(c.dir, saved, []byte(out.text)); err != nil {
			c.diagnostic.Printf("tool output compaction: %v; output left as is\n", err)
			c.reportFailOpen(err)
			return nil
		}
	} else {
		compaction.FilePath = filepath.Clean(out.filePath)
		compaction.Omitted = omittedLines(out.text, replacement, out.startLine)
	}
	c.remember(event.SessionID, compaction)
	return out.rebuild(text)
}

// Observe follows the hook events the daemon answers: the person's prompts,
// for context, and calls that read a compacted output back, which are
// reported. It only queues network work, so it never delays a hook.
func (c *Compactor) Observe(_ context.Context, event hook.Event) {
	if c == nil || event.SessionID == "" {
		return
	}
	switch event.HookName {
	case hook.HookUserPromptSubmit:
		prompt, _ := event.ToolInput["prompt"].(string)
		if prompt != "" && !modelusage.IsHarnessEnvelope(prompt) {
			c.mu.Lock()
			c.session(event.SessionID).goal = modelusage.WithoutSystemReminders(prompt)
			c.mu.Unlock()
		}
	case hook.HookPreToolUse, hook.HookPostToolUse:
		if !c.on() {
			return
		}
		if event.Agent == "claude" || event.Agent == "codex" {
			c.reportReadBacks(event)
		}
	}
}

// Run sends queued read-backs, and prunes saved outputs (see Prune), until
// ctx ends.
func (c *Compactor) Run(ctx context.Context) {
	c.Prune()
	ticker := time.NewTicker(pruneInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case readBack := <-c.readBacks:
			if !c.on() {
				continue
			}
			sendCtx, cancel := context.WithTimeout(ctx, readBackWait)
			if err := c.client.ReportReadBack(sendCtx, readBack); err != nil {
				c.diagnostic.Printf("tool output compaction read-back: %v\n", err)
			}
			cancel()
		case <-ticker.C:
			c.Prune()
		}
	}
}

func (c *Compactor) request(event hook.Event, out output, goal string) Request {
	withheld := func(input any) bool { return c.namesSaveDir(input, event.CWD) }
	context, model := requestContext(event, goal, c.home, withheld)
	if event.Model != "" {
		// What the hook names beats the transcript, whose last model may lie
		// before the part read, or in a folder macOS guards.
		model = &event.Model
	}
	agent := event.Agent
	if agent == "claude" {
		agent = "claude-code"
	}
	// The tool input goes as the context carries it, redacted.
	return Request{
		Mode:      ModeLive,
		Agent:     agent,
		SessionID: event.SessionID,
		ToolUseID: event.ToolUseID,
		ToolName:  event.ToolName,
		ToolInput: context.Current.ToolInput,
		Model:     model,
		Output:    Output{Kind: out.kind, Text: out.text, FilePath: out.filePath, StartLine: out.startLine},
		Context:   context,
	}
}

// ask sends a request, with its output's secrets hidden, and returns the
// server's answer and its shorter text with the secrets back in place. It
// returns false when the output stays as it is: it is too large for a
// request, hiding its secrets or the call fails, the server keeps it, or
// the text that comes back cannot stand in for it.
func (c *Compactor) ask(ctx context.Context, request Request) (Response, string, bool) {
	// An output no request can carry is not worth redacting, and a text
	// stands in for an output only if it is shorter.
	size := len(request.Output.Text)
	if size > MaxRequestBytes {
		c.diagnostic.Printf("tool output compaction: output too large for a request; output left as is\n")
		return Response{}, "", false
	}
	found, err := hideOutput(&request.Output)
	if err != nil {
		c.diagnostic.Printf("tool output compaction: %v; output left as is\n", err)
		return Response{}, "", false
	}
	body, fits := encode(request)
	if !fits {
		c.diagnostic.Printf("tool output compaction: output too large for a request; output left as is\n")
		return Response{}, "", false
	}
	response, err := c.client.Compact(ctx, body)
	if err != nil {
		c.diagnostic.Printf("%v; output left as is\n", err)
		c.reportFailOpen(err)
		return Response{}, "", false
	}
	if response.Decision != DecisionReplace {
		return Response{}, "", false
	}
	text, err := found.reveal(*response.Text, size)
	if err != nil {
		c.diagnostic.Printf("tool output compaction: %v; output left as is\n", err)
		c.reportFailOpen(err)
		return Response{}, "", false
	}
	return response, text, true
}

// encode returns the request's body within MaxRequestBytes, dropping the
// oldest history first, or false when even the bare output does not fit.
func encode(request Request) ([]byte, bool) {
	for {
		body, err := json.Marshal(request)
		if err != nil {
			return nil, false
		}
		if len(body) <= MaxRequestBytes {
			return body, true
		}
		if len(request.Context.History) == 0 {
			return nil, false
		}
		request.Context.History = request.Context.History[1:]
	}
}

// readsBack reports whether a call reads a compacted output back: it names
// the save directory, or reads lines of a compacted file that the compaction
// left out. Such a call is never compacted itself.
func (c *Compactor) readsBack(event hook.Event) bool {
	if c.namesSaveDir(event.ToolInput, event.CWD) {
		return true
	}
	_, found := c.omittedReadBack(event)
	return found
}

// namesSaveDir reports whether a call's input names the save directory,
// however the path is spelled. A call that does reads saved outputs, which
// never leave the machine again: not as its own output, and not in the
// history sent with a later one. An input too large to read in full counts
// as naming it.
func (c *Compactor) namesSaveDir(input any, cwd string) bool {
	named := false
	eachString(input, func(value string) bool {
		named = strings.Contains(normalizedPath(value), c.dirName)
		return !named
	})
	if named {
		return true
	}
	whole := c.eachPath(input, cwd, maxPathWords, maxScanBytes, func(path string) bool {
		named = inside(path, c.dir)
		return !named
	})
	return named || !whole
}

// eachPath calls visit with each path a call's input names (see pathScan),
// reading at most maxPaths paths and maxBytes of input, and reports whether
// it read the whole input.
func (c *Compactor) eachPath(input any, cwd string, maxPaths, maxBytes int, visit func(path string) bool) bool {
	home := c.home
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	scan := pathScan{home: home, visit: visit, maxPaths: maxPaths, maxBytes: maxBytes}
	eachString(input, func(value string) bool {
		scan.value(value, cwd, 0)
		return !scan.stopped
	})
	return !scan.short
}

// reportReadBacks queues a read-back for each compaction a call reads back,
// once per call and compaction.
func (c *Compactor) reportReadBacks(event hook.Event) {
	if event.Agent == "claude" && event.ToolName == "Read" {
		c.reportFileRead(event)
		return
	}
	var found []record
	// Unlike the scan that decides on compaction, this one reads every word a
	// hook message can carry, so a reference late in a long input counts.
	refer := func(text string) {
		for _, match := range c.refs.FindAllStringSubmatch(text, -1) {
			compaction, ok := c.saved(match[1], match[2])
			if ok && !slices.ContainsFunc(found, func(other record) bool { return other.EventID == compaction.EventID }) {
				found = append(found, compaction)
			}
		}
	}
	eachString(event.ToolInput, func(value string) bool {
		refer(normalizedPath(value))
		return true
	})
	c.eachPath(event.ToolInput, event.CWD, readBackPaths, readBackScanBytes, func(path string) bool {
		refer(filepath.ToSlash(path))
		return true
	})
	for _, compaction := range found {
		if compaction.ToolUseID != event.ToolUseID {
			c.queueReadBack(ReadBack{SessionID: event.SessionID, EventID: compaction.EventID, ToolUseID: event.ToolUseID})
		}
	}
}

// A requested window can be truncated, fail, or return an already-read notice.
// Measure the text in the completed hook, including Reads too short to compact.
func (c *Compactor) reportFileRead(event hook.Event) {
	if event.HookName != hook.HookPostToolUse || event.ToolResponse["type"] != "text" || event.Error != "" || event.IsInterrupt != nil && *event.IsInterrupt {
		return
	}
	file, _ := event.ToolResponse["file"].(map[string]any)
	path, _ := file["filePath"].(string)
	content, _ := file["content"].(string)
	first, ok := lineNumber(file["startLine"])
	if !ok || path == "" || content == "" {
		return
	}
	count := strings.Count(strings.TrimSuffix(content, "\n"), "\n") + 1
	if value, present := file["numLines"]; present {
		reported, ok := lineNumber(value)
		if !ok {
			return
		}
		count = min(count, reported)
	}
	last := first + min(count-1, math.MaxInt-first)
	path = filepath.Clean(path)
	// Saved outputs identify their source session in the path. Look up its
	// persisted record even when the reader is in a fresh session.
	dir := filepath.Dir(path)
	if filepath.Dir(dir) == filepath.Clean(c.dir) && filepath.Ext(path) == ".txt" {
		source := filepath.Base(dir)
		name := strings.TrimSuffix(filepath.Base(path), ".txt")
		if cut, ok := c.saved(source, name); ok {
			c.reportFileRange(event, source, cut, first, last)
			return
		}
	}
	c.mu.Lock()
	records := c.session(event.SessionID).records
	c.mu.Unlock()
	for _, cut := range records {
		if cut.coversOmittedLines(path, first, last) {
			c.reportFileRange(event, event.SessionID, cut, first, last)
		}
	}
}

func (c *Compactor) reportFileRange(event hook.Event, source string, cut record, first, last int) {
	read := ReadBack{SessionID: source, EventID: cut.EventID, ToolUseID: event.ToolUseID}
	if source != event.SessionID {
		read.ReaderSessionID = event.SessionID
	} else if cut.ToolUseID == event.ToolUseID {
		return
	}
	if len(cut.ReadBackTokenEnds) > 0 {
		lo := cut.tokensThrough(first - cut.FirstLine)
		hi := cut.tokensThrough(last - cut.FirstLine + 1)
		if lo >= hi {
			return
		}
		read.TokenRange = &[2]int{lo, hi}
	}
	c.queueReadBack(read)
}

// tokensThrough returns the cumulative removed tokens in the first n lines.
func (r record) tokensThrough(n int) int {
	n = min(n, len(r.ReadBackTokenEnds))
	if n <= 0 {
		return 0
	}
	return r.ReadBackTokenEnds[n-1]
}

func (r record) coversOmittedLines(path string, first, last int) bool {
	return r.Kind == KindFileLines && r.FilePath == path && slices.ContainsFunc(r.Omitted, func(lines [2]int) bool {
		return first <= lines[1] && last >= lines[0]
	})
}

// queueReadBack queues a read-back unless it already was. It counts as
// queued only once the queue takes it, so a full queue leaves it to the
// call's next hook event.
func (c *Compactor) queueReadBack(readBack ReadBack) {
	c.mu.Lock()
	defer c.mu.Unlock()
	reader := readBack.ReaderSessionID
	if reader == "" {
		reader = readBack.SessionID
	}
	reported := c.session(reader).reported
	key := [2]string{readBack.ToolUseID, readBack.EventID}
	if reported[key] {
		return
	}
	select {
	case c.readBacks <- readBack:
		reported[key] = true
	default:
		c.diagnostic.Printf("tool output compaction: read-back queue full; read-back not reported yet\n")
	}
}

// saved finds the record of the saved output <session>/<name>.txt.
func (c *Compactor) saved(sessionID, name string) (record, bool) {
	if !safeSegment(sessionID) || !safeSegment(name) {
		return record{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, compaction := range c.session(sessionID).records {
		if compaction.Kind == KindText && compaction.name() == name {
			return compaction, true
		}
	}
	return record{}, false
}

// omittedReadBack finds the latest compaction of the file a Read names whose
// omitted lines the Read covers. A Read without an offset starts at line 1,
// and one without a limit runs to the end of the file.
func (c *Compactor) omittedReadBack(event hook.Event) (record, bool) {
	path, _ := event.ToolInput["file_path"].(string)
	if event.ToolName != "Read" || path == "" {
		return record{}, false
	}
	first, last := 1, math.MaxInt
	if offset, ok := lineNumber(event.ToolInput["offset"]); ok {
		first = offset
	}
	if limit, ok := lineNumber(event.ToolInput["limit"]); ok && limit <= math.MaxInt-first {
		last = first + limit - 1
	}
	path = filepath.Clean(path)
	c.mu.Lock()
	defer c.mu.Unlock()
	records := c.session(event.SessionID).records
	for _, compaction := range slices.Backward(records) {
		if compaction.coversOmittedLines(path, first, last) {
			return compaction, true
		}
	}
	return record{}, false
}

// claim reports whether a call's output is the first of its call the
// compactor takes up. With two Kontext installs hooking an agent, every
// output arrives twice, and Codex shows its model the reason of every hook
// that blocks: answering both would show the shorter output twice.
func (c *Compactor) claim(event hook.Event) bool {
	if event.ToolUseID == "" {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	claimed := c.session(event.SessionID).claimed
	if claimed[event.ToolUseID] {
		return false
	}
	claimed[event.ToolUseID] = true
	return true
}

func (c *Compactor) goal(sessionID string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.session(sessionID).goal
}

// remember keeps a compaction in memory and, best effort, beside its output,
// so a restarted daemon still recognizes its read-backs.
func (c *Compactor) remember(sessionID string, compaction record) {
	c.mu.Lock()
	state := c.session(sessionID)
	state.records = append(state.records, compaction)
	c.mu.Unlock()
	data, err := json.Marshal(compaction)
	if err == nil {
		err = writePrivate(c.dir, filepath.Join(c.dir, sessionID, compaction.name()+".json"), data)
	}
	if err != nil {
		c.diagnostic.Printf("tool output compaction: %v\n", err)
	}
}

// session returns a session's state, loading its saved records the first
// time it is seen. c.mu must be held.
func (c *Compactor) session(sessionID string) *session {
	state := c.sessions[sessionID]
	if state == nil {
		state = &session{reported: map[[2]string]bool{}, claimed: map[string]bool{}, decided: map[string]*string{}, records: c.load(sessionID)}
		c.sessions[sessionID] = state
	}
	state.touched = c.now()
	return state
}

func (c *Compactor) load(sessionID string) []record {
	if c.dir == "" || !safeSegment(sessionID) {
		return nil
	}
	dir := filepath.Join(c.dir, sessionID)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var records []record
	for _, entry := range entries {
		if !entry.Type().IsRegular() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		var compaction record
		if err == nil && json.Unmarshal(data, &compaction) == nil && compaction.EventID != "" {
			records = append(records, compaction)
		}
	}
	// Directory order is file name order; the search wants time order.
	slices.SortStableFunc(records, func(a, b record) int { return a.At.Compare(b.At) })
	return records
}

// Prune forgets sessions idle for a day, and deletes saved outputs a whole
// session at a time: the agent may read any output of a session back while
// the session goes on. A session goes once its newest file is older than
// Retention; a directory with no file goes by its own modification time.
// Then, while the sessions left with files hold more than maxSavedBytes
// together, the one whose newest file is oldest goes. The session with the
// newest file never goes for size, as the one most likely in use: when it
// alone holds more, it is kept whole and every other session goes. It goes
// like any other once another session saves an output after it, or
// Retention after its own newest file. Saves wait while it scans and deletes
// (see saving).
func (c *Compactor) Prune() {
	if c == nil {
		return
	}
	now := c.now()
	c.mu.Lock()
	for id, state := range c.sessions {
		if now.Sub(state.touched) > sessionIdle {
			delete(c.sessions, id)
		}
	}
	c.mu.Unlock()
	if c.dir == "" {
		return
	}
	saving.Lock()
	defer saving.Unlock()
	sessions, err := os.ReadDir(c.dir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			c.diagnostic.Printf("tool output compaction prune: %v\n", err)
		}
		return
	}
	var kept []savedSession
	var total int64
	for _, sessionDir := range sessions {
		session, ok := scanSession(c.dir, sessionDir)
		if !ok {
			continue
		}
		if now.Sub(session.last) > Retention {
			c.removeSession(session)
		} else if session.files > 0 {
			kept = append(kept, session)
			total += session.bytes
		}
	}
	// By newest file, oldest first, ties in directory (name) order. The last,
	// the session with the newest file, never goes for size.
	slices.SortStableFunc(kept, func(a, b savedSession) int { return a.last.Compare(b.last) })
	for i := 0; i < len(kept)-1 && total > maxSavedBytes; i++ {
		total -= c.removeSession(kept[i])
	}
}

// savedSession is a session directory as Prune found it.
type savedSession struct {
	dir string
	// last is when its newest file was modified, or the directory itself
	// when it holds no file.
	last  time.Time
	files int
	bytes int64
}

// scanSession reads a session directory, a directory and never a link to
// one, whose regular files are the session's outputs and records. It opens
// none of them.
func scanSession(root string, entry os.DirEntry) (savedSession, bool) {
	if !entry.IsDir() {
		return savedSession{}, false
	}
	info, err := entry.Info()
	if err != nil {
		return savedSession{}, false
	}
	session := savedSession{dir: filepath.Join(root, entry.Name()), last: info.ModTime()}
	files, err := os.ReadDir(session.dir)
	if err != nil {
		return savedSession{}, false
	}
	for _, file := range files {
		info, err := file.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if session.files == 0 || info.ModTime().After(session.last) {
			session.last = info.ModTime()
		}
		session.files++
		session.bytes += info.Size()
	}
	return session, true
}

// removeSession deletes a session directory and all it holds, following no
// link, and returns how many bytes of files it deleted: when part of it
// fails to go, the size Prune counts is what is left. What is left gets
// another try at the next Prune.
func (c *Compactor) removeSession(session savedSession) int64 {
	entries, failed := os.ReadDir(session.dir)
	var removed int64
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if err := os.RemoveAll(filepath.Join(session.dir, entry.Name())); err != nil {
			if failed == nil {
				failed = err
			}
			continue
		}
		if info.Mode().IsRegular() {
			removed += info.Size()
		}
	}
	if failed == nil {
		failed = os.Remove(session.dir)
	}
	if failed != nil {
		c.diagnostic.Printf("tool output compaction prune: %v\n", failed)
	}
	return removed
}
