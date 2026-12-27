// Package opencodemanaged owns the OpenCode v1 plugin installed by Kontext.
// It never loads or evaluates JavaScript to check its provenance.
package opencodemanaged

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

//go:embed plugin.js
var plugin []byte

const declaration = "const binary = "

func UserHooksPath(home string) string {
	base := filepath.Join(home, ".config")
	// Ignore the installer's environment when listing another user's files.
	if current, err := os.UserHomeDir(); err == nil && filepath.IsAbs(home) && filepath.Clean(current) == filepath.Clean(home) {
		if xdg := os.Getenv("XDG_CONFIG_HOME"); filepath.IsAbs(xdg) {
			base = xdg
		}
	}
	return filepath.Join(base, "opencode", "plugins", "kontext.js")
}

// Template serializes a literal executable path. The plugin never invokes a shell.
func Template(binary string) ([]byte, error) {
	if !filepath.IsAbs(binary) || filepath.Base(binary) != "kontext" || strings.ContainsRune(binary, 0) {
		return nil, errors.New("expected an absolute path to kontext")
	}
	encoded, err := json.Marshal(binary)
	if err != nil {
		return nil, err
	}
	return bytes.Replace(plugin, []byte(declaration+"null"), append([]byte(declaration), encoded...), 1), nil
}

// ValidateInstalled recognizes exact generated files only. When updating
// plugin.js, keep earlier shipped templates recognizable for upgrades.
func ValidateInstalled(data []byte) (string, error) {
	_, tail, ok := bytes.Cut(data, []byte(declaration))
	value, _, _ := bytes.Cut(tail, []byte("\n"))
	var binary string
	if ok && json.Unmarshal(value, &binary) == nil {
		if rendered, err := Template(binary); err == nil && bytes.Equal(rendered, data) {
			return binary, nil
		}
	}
	return "", errors.New("missing or modified Kontext OpenCode plugin")
}

// IsManaged protects a same-named plugin or a file edited by the user.
func IsManaged(data []byte) bool {
	_, err := ValidateInstalled(data)
	return err == nil
}

// ReadFile refuses redirected plugin directories, special files and large
// inputs. Preserve os.ErrNotExist so installation can distinguish a new file.
func ReadFile(path string) ([]byte, error) {
	dir := filepath.Dir(path)
	for _, p := range []string{filepath.Dir(dir), dir} {
		info, err := os.Lstat(p)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("%s is not a plugin directory", p)
		}
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	const limit = 1 << 20
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("expected a regular plugin file of at most 1 MiB")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, errors.New("plugin changed while opening it")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if len(data) > limit {
		return nil, errors.New("plugin exceeds 1 MiB")
	}
	return data, err
}
