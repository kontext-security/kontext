//go:build linux

package coworksensor

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// DropPrivileges permanently transitions ALL OS threads of the running process
// from root to the unprivileged sensor user, enables PR_SET_NO_NEW_PRIVS across
// all threads, clears all Linux capabilities across all threads, and fails
// closed if any thread retains any privilege.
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
	// Go's runtime is multi-threaded; prctl(PR_SET_NO_NEW_PRIVS) and capset are
	// per-thread syscalls on Linux, so broadcast them to every OS thread via
	// AllThreadsSyscall* (future threads inherit both flags on clone).
	if _, _, errno := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("prctl(PR_SET_NO_NEW_PRIVS) across all threads: %w", errno)
	}

	hdr := &unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if _, _, errno := syscall.AllThreadsSyscall(
		unix.SYS_CAPSET,
		uintptr(unsafe.Pointer(hdr)),
		uintptr(unsafe.Pointer(&data[0])),
		0,
	); errno != 0 {
		return fmt.Errorf("capset clear across all threads: %w", errno)
	}
	runtime.KeepAlive(hdr)
	runtime.KeepAlive(&data)

	return verifyUnprivileged(uid, gid)
}

func verifyUnprivileged(wantUID, wantGID int) error {
	if os.Getuid() != wantUID || os.Geteuid() != wantUID {
		return fmt.Errorf("uid verification failed: uid=%d euid=%d want=%d", os.Getuid(), os.Geteuid(), wantUID)
	}
	if os.Getgid() != wantGID || os.Getegid() != wantGID {
		return fmt.Errorf("gid verification failed: gid=%d egid=%d want=%d", os.Getgid(), os.Getegid(), wantGID)
	}

	if err := verifyProcStatusFile("/proc/self/status", wantUID, wantGID); err != nil {
		return err
	}

	entries, err := os.ReadDir("/proc/self/task")
	if err != nil {
		return fmt.Errorf("read /proc/self/task: %w", err)
	}
	checked := 0
	for _, entry := range entries {
		statusPath := filepath.Join("/proc/self/task", entry.Name(), "status")
		if err := verifyProcStatusFile(statusPath, wantUID, wantGID); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return err
		}
		checked++
	}
	if checked == 0 {
		return errors.New("no threads verified in /proc/self/task")
	}
	return nil
}

func verifyProcStatusFile(path string, wantUID, wantGID int) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	defer f.Close()

	wantUIDStr := strconv.Itoa(wantUID)
	wantGIDStr := strconv.Itoa(wantGID)
	var capEff, capPrm, capInh, noNewPrivs, uidLine, gidLine string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		switch key {
		case "Uid":
			uidLine = val
		case "Gid":
			gidLine = val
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
		return fmt.Errorf("scan %s: %w", path, err)
	}
	for _, field := range strings.Fields(uidLine) {
		if field != wantUIDStr {
			return fmt.Errorf("%s Uid=%q, want all %s", path, uidLine, wantUIDStr)
		}
	}
	for _, field := range strings.Fields(gidLine) {
		if field != wantGIDStr {
			return fmt.Errorf("%s Gid=%q, want all %s", path, gidLine, wantGIDStr)
		}
	}
	if strings.Trim(capEff, "0") != "" || strings.Trim(capPrm, "0") != "" || strings.Trim(capInh, "0") != "" {
		return fmt.Errorf("%s capabilities remained after drop: CapEff=%s CapPrm=%s CapInh=%s", path, capEff, capPrm, capInh)
	}
	if noNewPrivs != "1" {
		return fmt.Errorf("%s NoNewPrivs=%q, want 1", path, noNewPrivs)
	}
	return nil
}
