package managedstream

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"sync"
	"syscall"
	"time"
)

// Closed error codes matching kontext-cloud's DEVICE_HEALTH_ERROR_CODES enum.
// Raw error strings, URLs, paths, and credentials must never cross the wire.
const (
	HealthErrNone               = "none"
	HealthErrTimeout            = "timeout"
	HealthErrDNS                = "dns_error"
	HealthErrTLS                = "tls_error"
	HealthErrConnectionRefused  = "connection_refused"
	HealthErrNetworkUnreachable = "network_unreachable"
	HealthErrHTTP4xx            = "http_4xx"
	HealthErrHTTP5xx            = "http_5xx"
	HealthErrOffline            = "offline"
	HealthErrOther              = "other"

	// maxHealthCounter matches kontext-cloud's hostedLedgerDeviceHealthSchema cap.
	maxHealthCounter = 1_000_000
)

// EndpointHealth is device.health: delta counts of local daemon failures since
// the previous accepted flush plus a closed transport error code.
type EndpointHealth struct {
	CompactionFailOpens int     `json:"compaction_fail_opens,omitempty"`
	CompactionTimeouts  int     `json:"compaction_timeouts,omitempty"`
	PolicyPollFailures  int     `json:"policy_poll_failures,omitempty"`
	ConfigPollFailures  int     `json:"config_poll_failures,omitempty"`
	PendingBatches      int     `json:"pending_batches,omitempty"`
	OldestPendingAt     *string `json:"oldest_pending_at,omitempty"`
	LastError           string  `json:"last_error,omitempty"`
}

// httpStatusCoder is satisfied by internal HTTP client error types that carry
// an HTTP status code without coupling packages together.
type httpStatusCoder interface {
	HTTPStatusCode() int
}

// ClassifyHealthError maps any local failure to the closed health error enum.
// It never returns raw error text.
func ClassifyHealthError(err error) string {
	if err == nil {
		return HealthErrNone
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return HealthErrTimeout
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsTimeout {
			return HealthErrTimeout
		}
		return HealthErrDNS
	}
	if isTLSError(err) {
		return HealthErrTLS
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return HealthErrConnectionRefused
	}
	if errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETDOWN) {
		return HealthErrNetworkUnreachable
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return HealthErrTimeout
	}
	if status, ok := httpStatusFromError(err); ok {
		switch {
		case status >= 400 && status < 500:
			return HealthErrHTTP4xx
		case status >= 500 && status < 600:
			return HealthErrHTTP5xx
		}
	}
	return HealthErrOther
}

func isTLSError(err error) bool {
	var certInvalid x509.CertificateInvalidError
	if errors.As(err, &certInvalid) {
		return true
	}
	var unknownAuth x509.UnknownAuthorityError
	if errors.As(err, &unknownAuth) {
		return true
	}
	var hostErr x509.HostnameError
	if errors.As(err, &hostErr) {
		return true
	}
	var sysRoots x509.SystemRootsError
	if errors.As(err, &sysRoots) {
		return true
	}
	var recordErr tls.RecordHeaderError
	if errors.As(err, &recordErr) {
		return true
	}
	var alertErr tls.AlertError
	if errors.As(err, &alertErr) {
		return true
	}
	var verifyErr *tls.CertificateVerificationError
	return errors.As(err, &verifyErr)
}

func httpStatusFromError(err error) (int, bool) {
	var hosted *hostedIngestError
	if errors.As(err, &hosted) {
		return hosted.StatusCode, true
	}
	var coder httpStatusCoder
	if errors.As(err, &coder) {
		return coder.HTTPStatusCode(), true
	}
	return 0, false
}

// HealthTracker accumulates local daemon failure deltas until the hosted API
// accepts a batch or heartbeat carrying them.
type HealthTracker struct {
	mu                  sync.Mutex
	compactionFailOpens int
	compactionTimeouts  int
	policyPollFailures  int
	configPollFailures  int
	pendingBatches      int
	oldestPendingAt     time.Time
	lastError           string
	generation          uint64
}

func NewHealthTracker() *HealthTracker {
	return &HealthTracker{}
}

func (t *HealthTracker) RecordCompactionFailOpen(err error) {
	if t == nil {
		return
	}
	code := ClassifyHealthError(err)
	t.mu.Lock()
	defer t.mu.Unlock()
	t.compactionFailOpens = clampCounter(t.compactionFailOpens + 1)
	if code == HealthErrTimeout {
		t.compactionTimeouts = clampCounter(t.compactionTimeouts + 1)
	}
	if code != HealthErrNone {
		t.lastError = code
	}
	t.generation++
}

func (t *HealthTracker) RecordPolicyPollFailure(err error) {
	if t == nil {
		return
	}
	code := ClassifyHealthError(err)
	t.mu.Lock()
	defer t.mu.Unlock()
	t.policyPollFailures = clampCounter(t.policyPollFailures + 1)
	if code != HealthErrNone {
		t.lastError = code
	}
	t.generation++
}

func (t *HealthTracker) RecordConfigPollFailure(err error) {
	if t == nil {
		return
	}
	code := ClassifyHealthError(err)
	t.mu.Lock()
	defer t.mu.Unlock()
	t.configPollFailures = clampCounter(t.configPollFailures + 1)
	if code != HealthErrNone {
		t.lastError = code
	}
	t.generation++
}

func (t *HealthTracker) RecordFlushFailure(err error, at time.Time) {
	if t == nil {
		return
	}
	code := ClassifyHealthError(err)
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pendingBatches = clampCounter(t.pendingBatches + 1)
	if t.oldestPendingAt.IsZero() && !at.IsZero() {
		t.oldestPendingAt = at.UTC()
	}
	if code != HealthErrNone {
		t.lastError = code
	}
	t.generation++
}

// Snapshot returns the pending health block and an ack function that subtracts
// only the snapshotted deltas once the cloud accepts the post. Clean endpoints
// return (nil, nil) so healthy heartbeats carry no extra payload.
func (t *HealthTracker) Snapshot() (*EndpointHealth, func()) {
	if t == nil {
		return nil, nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.compactionFailOpens == 0 &&
		t.compactionTimeouts == 0 &&
		t.policyPollFailures == 0 &&
		t.configPollFailures == 0 &&
		t.pendingBatches == 0 &&
		(t.lastError == "" || t.lastError == HealthErrNone) {
		return nil, nil
	}

	snap := &EndpointHealth{
		CompactionFailOpens: clampCounter(t.compactionFailOpens),
		CompactionTimeouts:  clampCounter(t.compactionTimeouts),
		PolicyPollFailures:  clampCounter(t.policyPollFailures),
		ConfigPollFailures:  clampCounter(t.configPollFailures),
		PendingBatches:      clampCounter(t.pendingBatches),
		LastError:           t.lastError,
	}
	if !t.oldestPendingAt.IsZero() {
		ts := t.oldestPendingAt.UTC().Format(time.RFC3339Nano)
		snap.OldestPendingAt = &ts
	}
	snapGen := t.generation

	var once sync.Once
	ack := func() {
		once.Do(func() {
			t.mu.Lock()
			defer t.mu.Unlock()
			t.compactionFailOpens = max(0, t.compactionFailOpens-snap.CompactionFailOpens)
			t.compactionTimeouts = max(0, t.compactionTimeouts-snap.CompactionTimeouts)
			t.policyPollFailures = max(0, t.policyPollFailures-snap.PolicyPollFailures)
			t.configPollFailures = max(0, t.configPollFailures-snap.ConfigPollFailures)
			t.pendingBatches = max(0, t.pendingBatches-snap.PendingBatches)
			if t.pendingBatches == 0 {
				t.oldestPendingAt = time.Time{}
			}
			if t.generation == snapGen {
				t.lastError = ""
			}
		})
	}
	return snap, ack
}

func clampCounter(v int) int {
	if v < 0 {
		return 0
	}
	if v > maxHealthCounter {
		return maxHealthCounter
	}
	return v
}

// addHealth attaches any pending endpoint health counters to the payload; the
// payload remembers how to acknowledge them once the cloud accepts it.
func addHealth(payload *Payload, opts Options) {
	if opts.HealthFact == nil {
		return
	}
	health, sent := opts.HealthFact()
	if health == nil {
		return
	}
	if payload.Device == nil {
		payload.Device = &Device{}
	}
	payload.Device.Health = health
	payload.healthSent = sent
}

// dropHealth takes the health block off an oversized minimum batch without
// acknowledging it, so the counters wait for the next accepted post.
func dropHealth(payload *Payload) {
	if payload.Device != nil {
		payload.Device.Health = nil
	}
	payload.healthSent = nil
}

// ackHealth clears the health deltas that an accepted post carried.
func ackHealth(payload Payload) {
	if payload.healthSent != nil {
		payload.healthSent()
	}
}
