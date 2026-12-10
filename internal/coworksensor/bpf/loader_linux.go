//go:build linux

package bpf

import (
	"errors"
	"fmt"
	"sync"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// Probe holds the attached kernel tracepoints and ring buffer reader.
type Probe struct {
	objs        sensorObjects
	execLink    link.Link
	connectLink link.Link
	reader      *ringbuf.Reader
	closeOnce   sync.Once
	closeErr    error
}

// Open loads the CO-RE eBPF programs, configures self-PID filtering, attaches
// sched_process_exec and sys_enter_connect, and opens the shared ring buffer.
// Must be called while the process still holds CAP_BPF / CAP_PERFMON.
func Open(selfPID uint32) (*Probe, error) {
	// Best-effort memlock removal; modern cgroup-v2 kernels may not require it.
	_ = rlimit.RemoveMemlock()

	var objs sensorObjects
	if err := loadSensorObjects(&objs, nil); err != nil {
		return nil, fmt.Errorf("load eBPF objects: %w", err)
	}

	cleanup := func() {
		_ = objs.Close()
	}

	if selfPID != 0 {
		key := uint32(0)
		if err := objs.ConfigMap.Put(key, selfPID); err != nil {
			cleanup()
			return nil, fmt.Errorf("configure self PID filter: %w", err)
		}
	}

	execLink, err := link.AttachRawTracepoint(link.RawTracepointOptions{
		Name:    "sched_process_exec",
		Program: objs.HandleExec,
	})
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("attach raw_tracepoint/sched_process_exec: %w", err)
	}

	connectLink, err := link.Tracepoint("syscalls", "sys_enter_connect", objs.HandleConnect, nil)
	if err != nil {
		_ = execLink.Close()
		cleanup()
		return nil, fmt.Errorf("attach tracepoint/syscalls/sys_enter_connect: %w", err)
	}

	reader, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		_ = connectLink.Close()
		_ = execLink.Close()
		cleanup()
		return nil, fmt.Errorf("open ringbuf reader: %w", err)
	}

	return &Probe{
		objs:        objs,
		execLink:    execLink,
		connectLink: connectLink,
		reader:      reader,
	}, nil
}

// Read blocks until the next raw kernel event is available or Close is called.
func (p *Probe) Read() ([]byte, error) {
	rec, err := p.reader.Read()
	if err != nil {
		return nil, err
	}
	return rec.RawSample, nil
}

// IsClosed reports whether err indicates the ring buffer reader was closed.
func IsClosed(err error) bool {
	return errors.Is(err, ringbuf.ErrClosed)
}

// KernelDrops returns the cumulative count of events dropped in-kernel when
// the ring buffer was full.
func (p *Probe) KernelDrops() (uint64, error) {
	var key uint32
	var total uint64
	if err := p.objs.StatsMap.Lookup(key, &total); err != nil {
		return 0, err
	}
	return total, nil
}

// Close detaches tracepoints, closes the ring buffer reader, and releases maps.
func (p *Probe) Close() error {
	p.closeOnce.Do(func() {
		var errs []error
		if p.reader != nil {
			errs = append(errs, p.reader.Close())
		}
		if p.connectLink != nil {
			errs = append(errs, p.connectLink.Close())
		}
		if p.execLink != nil {
			errs = append(errs, p.execLink.Close())
		}
		errs = append(errs, p.objs.Close())
		p.closeErr = errors.Join(errs...)
	})
	return p.closeErr
}
