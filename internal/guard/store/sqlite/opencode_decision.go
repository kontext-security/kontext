package sqlite

import (
	"context"
	"database/sql"
	"time"
)

// OpenCodeDecision keeps the daemon's response separate from Cedar's verdict.
// In observe mode the daemon can allow a call that Cedar would deny.
type OpenCodeDecision struct {
	At          time.Time
	Result      string
	AppliedMode string
	CedarAction string
}

// LastOpenCodeDecision reads one decided row without creating or migrating
// the daemon's store. Its cursor key orders the append-only rows by time.
func LastOpenCodeDecision(ctx context.Context, dbPath string) (OpenCodeDecision, error) {
	var d OpenCodeDecision
	db, err := sql.Open("sqlite", readOnlyURI(dbPath))
	if err != nil {
		return d, err
	}
	defer db.Close()
	var at string
	err = db.QueryRowContext(ctx, `
		select a.decision_at, a.decision_result, a.applied_mode, coalesce(a.cedar_action, 'none')
		from authorization_actions a join agent_sessions s on s.id = a.session_id
		where s.agent = 'opencode' and a.canonical_event_type = ? and a.adapter_event_name = 'PreToolUse'
		order by a.updated_at_cursor_key desc, a.id desc limit 1
	`, canonicalEventRequestDecided).Scan(&at, &d.Result, &d.AppliedMode, &d.CedarAction)
	if err != nil {
		return d, err
	}
	d.At, err = parseStoredTime("OpenCode decision", at)
	return d, err
}
