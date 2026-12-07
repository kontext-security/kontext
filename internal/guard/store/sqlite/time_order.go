package sqlite

import (
	"fmt"
	"time"
)

// sortableTimeLayout is fixed-width UTC. time.RFC3339Nano trims trailing
// zeros, so its text order is not time order: "…:20.871Z" sorts before
// "…:20.87Z", and "…:20.5Z" sorts before "…:20Z". Comparing or ordering a
// column stored that way dropped ledger rows (#670). sortableTime is that
// layout; comparableTimeSQL pads a stored value to it inside a query.
const sortableTimeLayout = "2006-01-02T15:04:05.000000000Z07:00"

// sortableTime renders t so that text order is time order.
func sortableTime(t time.Time) string {
	return t.UTC().Format(sortableTimeLayout)
}

// comparableTimeSQL returns a SQL expression whose text order is time order
// for a UTC timestamp stored with time.RFC3339Nano or sortableTimeLayout.
// column is a SQL column or alias, such as "updated_at" or "s.last_seen",
// not a placeholder: a stored "…:20.871Z" and a bound sortableTime compare
// as the same width.
func comparableTimeSQL(column string) string {
	return fmt.Sprintf(
		"substr(%[1]s, 1, 19) || '.' || substr(substr(%[1]s, 21, max(length(%[1]s) - 21, 0)) || '000000000', 1, 9) || 'Z'",
		column,
	)
}
