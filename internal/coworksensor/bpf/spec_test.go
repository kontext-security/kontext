package bpf

import (
	"testing"

	"github.com/cilium/ebpf"
)

func TestEmbeddedBPFSpec(t *testing.T) {
	spec, err := loadSensor()
	if err != nil {
		t.Fatalf("loadSensor failed: %v", err)
	}

	for _, name := range []string{sensorMapConfigMap, sensorMapStatsMap, sensorMapEvents} {
		if _, ok := spec.Maps[name]; !ok {
			t.Fatalf("missing expected BPF map %q", name)
		}
	}
	if got := spec.Maps[sensorMapEvents].Type; got != ebpf.RingBuf {
		t.Fatalf("events map type = %v, want RingBuf", got)
	}

	execProg, ok := spec.Programs[sensorProgHandleExec]
	if !ok {
		t.Fatalf("missing program %q", sensorProgHandleExec)
	}
	if execProg.Type != ebpf.RawTracepoint {
		t.Fatalf("handle_exec type = %v, want RawTracepoint", execProg.Type)
	}

	connProg, ok := spec.Programs[sensorProgHandleConnect]
	if !ok {
		t.Fatalf("missing program %q", sensorProgHandleConnect)
	}
	if connProg.Type != ebpf.TracePoint {
		t.Fatalf("handle_connect type = %v, want TracePoint", connProg.Type)
	}
}
