//go:build !linux

package coworksensor

import (
	"context"
	"errors"
)

// Run is only supported inside the Cowork Linux VM.
func Run(context.Context, RunOptions) error {
	return errors.New("cowork-sensor only runs on Linux")
}
