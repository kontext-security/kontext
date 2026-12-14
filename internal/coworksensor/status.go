package coworksensor

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// StatusSnapshot holds strictly non-sensitive operational diagnostics written
// to /run/kontext-cowork/status.txt (mode 0644) so local QA can verify sensor
// health without root access or exposing any secrets/tokens.
type StatusSnapshot struct {
	State          string
	LocalReady     bool
	Version        string
	Arch           string
	PID            int
	UID            int
	GID            int
	HostRef        string
	InstallationID string
	BatchesSent    uint64
	EventsSent     uint64
	LastError      string
	UpdatedAt      time.Time
}

// StatusWriter atomically writes StatusSnapshot to a world-readable status file
// inside RuntimeDir (never /tmp or /var/tmp). Never writes credentials or tokens.
type StatusWriter struct {
	path          string
	mu            sync.Mutex
	cur           StatusSnapshot
	eventsDecoded atomic.Uint64
}

func NewStatusWriter(path string, initial StatusSnapshot) *StatusWriter {
	w := &StatusWriter{path: path, cur: initial}
	w.writeLocked()
	return w
}

func (w *StatusWriter) IncEventsDecoded() {
	if w != nil {
		w.eventsDecoded.Add(1)
	}
}

func (w *StatusWriter) Update(fn func(*StatusSnapshot)) {
	if w == nil || w.path == "" {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	fn(&w.cur)
	w.cur.UpdatedAt = time.Now().UTC()
	w.writeLocked()
}

func (w *StatusWriter) writeLocked() {
	if w.path == "" {
		return
	}
	dir := filepath.Dir(w.path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return
	}
	content := fmt.Sprintf(
		"state=%s\nlocal_ready=%t\nversion=%s\narch=%s\npid=%d\nuid=%d\ngid=%d\nhost_ref=%s\ninstallation_id=%s\nevents_decoded=%d\nbatches_sent=%d\nevents_sent=%d\nlast_error=%s\nupdated_at=%s\n",
		w.cur.State,
		w.cur.LocalReady,
		w.cur.Version,
		w.cur.Arch,
		w.cur.PID,
		w.cur.UID,
		w.cur.GID,
		w.cur.HostRef,
		w.cur.InstallationID,
		w.eventsDecoded.Load(),
		w.cur.BatchesSent,
		w.cur.EventsSent,
		w.cur.LastError,
		w.cur.UpdatedAt.UTC().Format(time.RFC3339),
	)
	tmp, err := os.CreateTemp(dir, ".status.tmp-*")
	if err != nil {
		return
	}
	tmpPath := tmp.Name()
	if _, err := tmp.WriteString(content); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return
	}
	_ = tmp.Chmod(0o644)
	_ = tmp.Close()
	_ = os.Rename(tmpPath, w.path)
}
