package coworksensor

import (
	"io"
	"time"
)

// RunOptions defines runtime paths and limits for the single-process Cowork VM sensor.
type RunOptions struct {
	EnrollConfigPath  string
	HostRefPath       string
	StateDir          string
	StatusFilePath    string
	SensorUser        string
	SensorVersion     string
	FlushInterval     time.Duration
	HeartbeatInterval time.Duration
	Log               io.Writer
}
