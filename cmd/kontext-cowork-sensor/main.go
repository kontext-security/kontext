package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/kontext-security/kontext/internal/coworksensor"
)

var version = "dev"

func main() {
	var (
		enrollConfig = flag.String("enroll-config", "/etc/kontext-cowork/enroll.json", "path to private enrolment JSON file")
		hostRefFile  = flag.String("host-ref-file", "/etc/kontext-cowork/host-ref", "optional path to sanitized host_ref file")
		stateDir     = flag.String("state-dir", "/var/lib/kontext-cowork", "persistent state directory owned by sensor user")
		statusFile   = flag.String("status-file", "/run/kontext-cowork/status.txt", "non-secret operational status file path")
		sensorUser   = flag.String("user", "kontext-cowork", "unprivileged user to drop privileges to after attaching eBPF")
		showVersion  = flag.Bool("version", false, "print sensor version and exit")
	)
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	err := coworksensor.Run(ctx, coworksensor.RunOptions{
		EnrollConfigPath: *enrollConfig,
		HostRefPath:      *hostRefFile,
		StateDir:         *stateDir,
		StatusFilePath:   *statusFile,
		SensorUser:       *sensorUser,
		SensorVersion:    version,
		Log:              os.Stderr,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "cowork-sensor: fatal: %v\n", err)
		os.Exit(1)
	}
}
