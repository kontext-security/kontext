package pluginsession

import "errors"

// startDetached has nothing to start on Windows: every hosted session is a
// Linux VM, and DetectSurface answers false here before this is reached.
func startDetached([]string, string, string) error {
	return errors.New("the plugin's daemon start is for hosted Linux sessions")
}
