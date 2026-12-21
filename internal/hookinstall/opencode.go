package hookinstall

import (
	"crypto/rand"
	"os"
	"path/filepath"
)

// applyOpenCode publishes a generated module atomically. Unlike editable
// settings, the module needs no backup and must never follow a link to a
// different file. Confine writes to the config root even if a directory
// changes between planning and installation.
func applyOpenCode(c change, unchanged func() error) error {
	path := c.result.File.Path
	// <config root>/opencode/plugins/kontext.js
	base := filepath.Dir(filepath.Dir(filepath.Dir(path)))
	rel, err := filepath.Rel(base, path)
	if err != nil {
		return err
	}
	if c.after != nil {
		if err := os.MkdirAll(base, 0o755); err != nil {
			return err
		}
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return err
	}
	defer root.Close()
	if c.after == nil {
		if err := unchanged(); err != nil {
			return err
		}
		return root.Remove(rel)
	}
	dir := filepath.Dir(rel)
	if err := root.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp := filepath.Join(dir, ".kontext-"+rand.Text()+".tmp")
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer root.Remove(tmp)
	_, err = f.Write(c.after)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := unchanged(); err != nil {
		return err
	}
	if c.missing {
		// If another writer created a file first, leave theirs alone.
		return root.Link(tmp, rel)
	}
	return root.Rename(tmp, rel)
}
