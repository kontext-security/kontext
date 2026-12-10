//go:build !linux

package coworksensor

import "errors"

// DropPrivileges is only supported on Linux (inside the Cowork VM).
func DropPrivileges(string) error {
	return errors.New("privilege drop is only supported on Linux")
}
