//go:build !windows

package pluginsession

import (
	"os"
	"os/exec"
	"syscall"
)

// startDetached runs this binary's daemon in a session of its own, with its
// output in a file. A daemon that kept the hook's pipes open would keep
// Claude waiting on the hook.
func startDetached(env []string, dir, logPath string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	log, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer log.Close()
	cmd := exec.Command(self, "managed-observe-daemon")
	cmd.Env = env
	cmd.Dir = dir
	cmd.Stdout = log
	cmd.Stderr = log
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}
