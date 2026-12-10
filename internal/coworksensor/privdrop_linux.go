//go:build linux

package coworksensor

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/user"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// DropPrivileges permanently transitions the running process from root to the
// unprivileged sensor user, enables PR_SET_NO_NEW_PRIVS, clears all Linux
// capabilities, and fails closed if any privilege remains.
func DropPrivileges(username string) error {
	if strings.TrimSpace(username) == "" {
		return errors.New("sensor username is required")
	}
	u, err := user.Lookup(username)
	if err != nil {
		return fmt.Errorf("lookup sensor user %q: %w", username, err)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil || uid <= 0 {
		return fmt.Errorf("invalid non-root uid %q for %q", u.Uid, username)
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil || gid <= 0 {
		return fmt.Errorf("invalid non-root gid %q for %q", u.Gid, username)
	}

	if err := syscall.Setgroups([]int{}); err != nil {
		return fmt.Errorf("clear supplementary groups: %w", err)
	}
	if err := syscall.Setgid(gid); err != nil {
		return fmt.Errorf("setgid(%d): %w", gid, err)
	}
	if err := syscall.Setuid(uid); err != nil {
		return fmt.Errorf("setuid(%d): %w", uid, err)
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("prctl(PR_SET_NO_NEW_PRIVS): %w", err)
	}

	hdr := &unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capset(hdr, &data[0]); err != nil {
		return fmt.Errorf("capset clear: %w", err)
	}

	return verifyUnprivileged(uid, gid)
}

func verifyUnprivileged(wantUID, wantGID int) error {
	if os.Getuid() != wantUID || os.Geteuid() != wantUID {
		return fmt.Errorf("uid verification failed: uid=%d euid=%d want=%d", os.Getuid(), os.Geteuid(), wantUID)
	}
	if os.Getgid() != wantGID || os.Getegid() != wantGID {
		return fmt.Errorf("gid verification failed: gid=%d egid=%d want=%d", os.Getgid(), os.Getegid(), wantGID)
	}

	f, err := os.Open("/proc/self/status")
	if err != nil {
		return fmt.Errorf("read /proc/self/status: %w", err)
	}
	defer f.Close()

	var capEff, capPrm, capInh, noNewPrivs string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		switch key {
		case "CapEff":
			capEff = val
		case "CapPrm":
			capPrm = val
		case "CapInh":
			capInh = val
		case "NoNewPrivs":
			noNewPrivs = val
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("scan /proc/self/status: %w", err)
	}
	if strings.Trim(capEff, "0") != "" || strings.Trim(capPrm, "0") != "" || strings.Trim(capInh, "0") != "" {
		return fmt.Errorf("capabilities remained after drop: CapEff=%s CapPrm=%s CapInh=%s", capEff, capPrm, capInh)
	}
	if noNewPrivs != "1" {
		return fmt.Errorf("NoNewPrivs=%q, want 1", noNewPrivs)
	}
	return nil
}
