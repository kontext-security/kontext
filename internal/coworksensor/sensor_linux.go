//go:build linux

package coworksensor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"sync"
	"time"

	"github.com/kontext-security/kontext/internal/coworksensor/bpf"
)

// Run executes the single-process Cowork VM EDR sensor lifecycle:
//  1. Load & validate root-owned enroll.json and optional host-ref.
//  2. Load & attach CO-RE eBPF probes (exec + outbound connect) with self-PID filter.
//  3. Permanently drop privileges to the unprivileged sensor user (CapEff=0, NoNewPrivs=1).
//  4. Stream & scrub events in-VM, enroll once into persistent StateDir, and ship batches.
func Run(ctx context.Context, opts RunOptions) error {
	log := opts.Log
	if log == nil {
		log = io.Discard
	}
	if opts.EnrollConfigPath == "" {
		return errors.New("enroll config path is required")
	}
	if opts.StateDir == "" {
		return errors.New("state dir is required")
	}

	status := NewStatusWriter(opts.StatusFilePath, StatusSnapshot{
		State:     "starting",
		Version:   opts.SensorVersion,
		Arch:      runtime.GOARCH,
		PID:       os.Getpid(),
		UID:       os.Geteuid(),
		GID:       os.Getegid(),
		UpdatedAt: time.Now().UTC(),
	})

	enrollCfg, err := LoadEnrollConfig(opts.EnrollConfigPath)
	if err != nil {
		status.Update(func(st *StatusSnapshot) { st.State = "config_error"; st.LastError = err.Error() })
		return err
	}
	hostRef, err := LoadHostRef(opts.HostRefPath)
	if err != nil {
		status.Update(func(st *StatusSnapshot) { st.State = "config_error"; st.LastError = err.Error() })
		return err
	}
	status.Update(func(st *StatusSnapshot) { st.HostRef = hostRef })

	probe, err := bpf.Open(uint32(os.Getpid()))
	if err != nil {
		status.Update(func(st *StatusSnapshot) { st.State = "bpf_error"; st.LastError = err.Error() })
		return fmt.Errorf("start eBPF probe: %w", err)
	}
	defer func() { _ = probe.Close() }()

	if opts.SensorUser != "" {
		if err := DropPrivileges(opts.SensorUser); err != nil {
			status.Update(func(st *StatusSnapshot) { st.State = "privdrop_error"; st.LastError = err.Error() })
			return fmt.Errorf("drop privileges to %q: %w", opts.SensorUser, err)
		}
	}

	queue := NewQueue(DefaultMaxQueueEvents, DefaultFlushThreshold)
	shipper, err := NewShipper(ShipperOptions{
		Enroll:            enrollCfg,
		HostRef:           hostRef,
		StateDir:          opts.StateDir,
		BootID:            NewBootRunID(),
		SensorVersion:     opts.SensorVersion,
		Arch:              runtime.GOARCH,
		Queue:             queue,
		KernelDrops:       probe.KernelDrops,
		FlushInterval:     opts.FlushInterval,
		HeartbeatInterval: opts.HeartbeatInterval,
		Status:            status,
		Log:               log,
	})
	if err != nil {
		status.Update(func(st *StatusSnapshot) { st.State = "shipper_error"; st.LastError = err.Error() })
		return fmt.Errorf("init shipper: %w", err)
	}

	status.Update(func(st *StatusSnapshot) {
		st.State = "ready"
		st.LocalReady = true
		st.UID = os.Geteuid()
		st.GID = os.Getegid()
		if shipper.creds != nil {
			st.InstallationID = shipper.creds.InstallationID
		}
	})

	fmt.Fprintf(log, "cowork-sensor: ready (version=%s arch=%s pid=%d uid=%d)\n",
		opts.SensorVersion, runtime.GOARCH, os.Getpid(), os.Geteuid())

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			raw, readErr := probe.Read()
			if readErr != nil {
				if bpf.IsClosed(readErr) || ctx.Err() != nil {
					return
				}
				fmt.Fprintf(log, "cowork-sensor: ringbuf read error: %v\n", readErr)
				continue
			}
			ev, ok, decErr := DecodeRawEvent(raw, time.Now())
			if decErr != nil {
				queue.RecordDrop(1)
				continue
			}
			if !ok {
				continue
			}
			queue.Enqueue(ev)
			status.IncEventsDecoded()
		}
	}()

	err = shipper.Run(ctx)
	_ = probe.Close()
	wg.Wait()
	return err
}
