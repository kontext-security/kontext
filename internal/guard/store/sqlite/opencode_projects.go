package sqlite

import (
	"context"
	"database/sql"
)

// OpenCodeProjects uses the daemon's own session evidence. Discovery does not
// need access to OpenCode's transcripts or application database.
func OpenCodeProjects(ctx context.Context, path string) ([]string, error) {
	db, err := sql.Open("sqlite", readOnlyURI(path))
	if err != nil {
		return nil, err
	}
	defer db.Close()
	// One extra directory lets the caller report an incomplete scan.
	rows, err := db.QueryContext(ctx, `SELECT cwd FROM agent_sessions
		WHERE agent = 'opencode' AND source = 'daemon_observed' AND length(cwd) BETWEEN 1 AND 4096
		GROUP BY cwd ORDER BY max(updated_at) DESC, cwd LIMIT 33`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var paths []string
	for rows.Next() {
		var path string
		if err := rows.Scan(&path); err != nil {
			return nil, err
		}
		paths = append(paths, path)
	}
	return paths, rows.Err()
}
