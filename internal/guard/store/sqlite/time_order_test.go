package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The pair from #670: RFC3339Nano text order is the reverse of time order.
const (
	cursorEarlier = "2026-10-19T10:00:20.87Z"  // 20.870s
	cursorLater   = "2026-10-19T10:00:20.871Z" // 20.871s
)

func TestComparableTimeSQLOrdersTheLedgerCursorCounterexample(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`create table stamps(id text, at text)`); err != nil {
		t.Fatal(err)
	}
	rows := []struct{ id, at string }{
		{"later-millis", cursorLater},
		{"earlier-millis", cursorEarlier},
		{"half-second", "2026-10-19T10:00:20.5Z"},
		{"whole-second", "2026-10-19T10:00:20Z"},
	}
	for _, row := range rows {
		if _, err := db.Exec(`insert into stamps(id, at) values(?, ?)`, row.id, row.at); err != nil {
			t.Fatal(err)
		}
	}
	got := queryIDs(t, db, `select id from stamps order by `+comparableTimeSQL("at"))
	want := []string{"whole-second", "half-second", "earlier-millis", "later-millis"}
	if !sameIDs(got, want) {
		t.Fatalf("time order = %v, want %v", got, want)
	}
	text := queryIDs(t, db, `select id from stamps order by at`)
	if sameIDs(text, want) {
		t.Fatal("plain text order matched time order; the #670 counterexample no longer distinguishes them")
	}
	// A cursor bound at the earlier stamp must keep the later one and drop nothing that is newer.
	after := queryIDs(t, db, `select id from stamps where `+comparableTimeSQL("at")+` > ? order by `+comparableTimeSQL("at"), sortableTime(mustParse(cursorEarlier)))
	if !sameIDs(after, []string{"later-millis"}) {
		t.Fatalf("after %s = %v, want [later-millis]", cursorEarlier, after)
	}
	plain := queryIDs(t, db, `select id from stamps where at > ? order by at`, cursorEarlier)
	if sameIDs(plain, []string{"later-millis"}) {
		t.Fatal("plain text comparison already returned only the later stamp")
	}
}

func TestCloseStaleSessionUsesTimeOrder(t *testing.T) {
	ctx := context.Background()
	store := openOrderStore(t)
	for _, id := range []string{"live", "idle"} {
		if _, err := store.OpenSession(ctx, id, "claude", "/tmp/project", "daemon_observed", ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.db.ExecContext(ctx, `update agent_sessions set updated_at = ? where id = 'live'`, cursorLater); err != nil {
		t.Fatal(err)
	}
	// A whole second is before .87s, but its text sorts after ".87Z" because 'Z' > '.'.
	if _, err := store.db.ExecContext(ctx, `update agent_sessions set updated_at = ? where id = 'idle'`, "2026-10-19T10:00:20Z"); err != nil {
		t.Fatal(err)
	}
	// Cutoff is .87s. Text order closes the live session (.871Z < .87Z) and
	// leaves the idle one open (20Z > .87Z).
	if err := store.CloseStaleDaemonObservedSessions(ctx, mustParse(cursorEarlier)); err != nil {
		t.Fatal(err)
	}
	live, err := store.Session(ctx, "live")
	if err != nil {
		t.Fatal(err)
	}
	idle, err := store.Session(ctx, "idle")
	if err != nil {
		t.Fatal(err)
	}
	if live.Status != "open" {
		t.Fatalf("live session status = %s, want open", live.Status)
	}
	if idle.Status != "closed" {
		t.Fatalf("idle session status = %s, want closed", idle.Status)
	}
}

func TestToolUsageWindowUsesTimeOrder(t *testing.T) {
	ctx := context.Background()
	store := openOrderStore(t)
	insert := `insert into tool_usage_sources(session_id, transcript_path, agent, last_seen, fingerprint) values(?, ?, 'claude', ?, 'read')`
	if _, err := store.db.ExecContext(ctx, insert, "s", "/later", cursorLater); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, insert, "s", "/earlier", "2026-10-19T10:00:20Z"); err != nil {
		t.Fatal(err)
	}
	// now is one week after .87s, so the window starts there. The whole
	// second is before that instant and the later stamp is after it.
	now := mustParse(cursorEarlier).Add(7 * 24 * time.Hour)
	sources, err := store.toolUsageSources(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, src := range sources {
		paths = append(paths, src.path)
	}
	if !sameIDs(paths, []string{"/later"}) {
		t.Fatalf("sources = %v, want [/later]", paths)
	}
}

func TestSQLTimeTextCheckCatchesTheLedgerCursorBug(t *testing.T) {
	// The comparison #670 removed, reduced to the lines the scanner sees.
	src := []byte(`package sqlite
func (s *Store) RiskTypeAnnotations() {
	created := opts.CreatedAfter.UTC().Format(time.RFC3339Nano)
	conditions = append(conditions, "(annotation.created_at > ? or (annotation.created_at = ? and annotation.id > ?))")
	conditions = append(conditions, "annotation.created_at > ?")
}
`)
	got := timeTextViolations("risk_type_annotation.go", src)
	if len(got) == 0 {
		t.Fatal("scanner accepted the RFC3339Nano annotation cursor from #670")
	}
	for _, v := range got {
		if !strings.Contains(v, "comparableTimeSQL") && !strings.Contains(v, "sortableTime") {
			t.Fatalf("violation does not name the fix: %s", v)
		}
	}
}

func TestSQLTimeTextCheckAllowsFixedWidthColumns(t *testing.T) {
	src := []byte(`package sqlite
func (s *Store) CurrentTurn() {
	_ = "select id from turns where started_at <= ? order by started_at desc"
	_ = "order by updated_at_cursor_key, id"
	_ = "annotation.created_at > ?"
	_ = comparableTimeSQL("updated_at") + " < ?"
}
`)
	if got := timeTextViolations("turns.go", src); len(got) != 0 {
		t.Fatalf("fixed-width comparisons flagged: %v", got)
	}
}

func TestSQLTimeTextCheckHoldsOnThePackage(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("no caller")
	}
	dir := filepath.Dir(file)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var violations []string
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		violations = append(violations, timeTextViolations(name, src)...)
	}
	if len(violations) != 0 {
		t.Fatalf("SQL compares a timestamp as text:\n%s", strings.Join(violations, "\n"))
	}
}

func queryIDs(t *testing.T, db *sql.DB, query string, args ...any) []string {
	t.Helper()
	rows, err := db.Query(query, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return ids
}

func sameIDs(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

func mustParse(value string) time.Time {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		panic(err)
	}
	return parsed
}

func openOrderStore(t *testing.T) *Store {
	t.Helper()
	store, err := OpenStore(filepath.Join(t.TempDir(), "guard.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

var (
	timeCompare = regexp.MustCompile(`(?i)\b((?:[A-Za-z_]+\.)?(?:[A-Za-z_]*_at|last_seen))\s*(<=|>=|<|>)`)
	timeOrderBy = regexp.MustCompile(`(?i)\border\s+by\s+((?:[A-Za-z_]+\.)?(?:[A-Za-z_]*_at|last_seen))\b`)
)

// timeTextViolations reports SQL that compares or orders a timestamp as text.
// time.RFC3339Nano trims trailing zeros, so "…:20.871Z" sorts before "…:20.87Z".
// Compare the column with comparableTimeSQL and bind sortableTime.
// started_at, updated_at_cursor_key and annotation.created_at are stored in
// sortableTimeLayout and may be compared as text, except a function that
// binds time.RFC3339Nano against annotation.created_at (the #670 cursor).
func timeTextViolations(filename string, src []byte) []string {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, src, parser.ParseComments)
	if err != nil {
		return []string{filename + ": " + err.Error()}
	}
	var comments [][2]int
	for _, group := range file.Comments {
		for _, comment := range group.List {
			comments = append(comments, [2]int{
				fset.Position(comment.Pos()).Offset,
				fset.Position(comment.End()).Offset,
			})
		}
	}
	inComment := func(off int) bool {
		for _, span := range comments {
			if off >= span[0] && off < span[1] {
				return true
			}
		}
		return false
	}
	type fn struct{ start, end int }
	var fns []fn
	for _, decl := range file.Decls {
		fns = append(fns, fn{fset.Position(decl.Pos()).Offset, fset.Position(decl.End()).Offset})
	}
	functionHasRFC3339 := func(off int) bool {
		for _, fn := range fns {
			if off < fn.start || off >= fn.end {
				continue
			}
			body := stripComments(src[fn.start:fn.end], comments, fn.start)
			return strings.Contains(body, "Format(time.RFC3339Nano)")
		}
		return false
	}
	var out []string
	report := func(off int, column string) {
		if inComment(off) {
			return
		}
		if allowedTimeColumn(column) {
			if column == "annotation.created_at" && functionHasRFC3339(off) {
				out = append(out, violationAt(filename, src, off, column))
			}
			return
		}
		out = append(out, violationAt(filename, src, off, column))
	}
	for _, match := range timeCompare.FindAllSubmatchIndex(src, -1) {
		report(match[0], string(src[match[2]:match[3]]))
	}
	for _, match := range timeOrderBy.FindAllSubmatchIndex(src, -1) {
		report(match[0], string(src[match[2]:match[3]]))
	}
	return out
}

func allowedTimeColumn(column string) bool {
	base := column
	if i := strings.LastIndex(column, "."); i >= 0 {
		base = column[i+1:]
	}
	switch base {
	case "started_at", "updated_at_cursor_key":
		return true
	default:
		return column == "annotation.created_at"
	}
}

func stripComments(body []byte, comments [][2]int, base int) string {
	var b strings.Builder
	b.Grow(len(body))
	for i := 0; i < len(body); {
		off := base + i
		skipped := false
		for _, span := range comments {
			if off >= span[0] && off < span[1] {
				i += span[1] - off
				skipped = true
				break
			}
		}
		if skipped {
			continue
		}
		b.WriteByte(body[i])
		i++
	}
	return b.String()
}

func violationAt(filename string, src []byte, off int, column string) string {
	line := 1 + bytes.Count(src[:off], []byte{'\n'})
	return filename + ":" + strconv.Itoa(line) + ": SQL compares " + column + " as text. time.RFC3339Nano trims trailing zeros, so \"…:20.871Z\" sorts before \"…:20.87Z\" (#670). Compare the column with comparableTimeSQL and bind sortableTime."
}
