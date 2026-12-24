package coworksensor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net/http"
	"runtime"
	"strconv"
	"sync"
	"time"

	"github.com/kontext-security/kontext/internal/cloudhttp"
)

const (
	EnrolEndpoint = "/api/v1/enrolments"
	BatchEndpoint = "/api/v1/cowork-edr/batches"

	DefaultMaxQueueEvents    = 2048
	DefaultMaxBatchEvents    = 100
	DefaultMaxBatchBytes     = 256 * 1024
	DefaultFlushThreshold    = 50
	DefaultFlushInterval     = 3 * time.Second
	DefaultHeartbeatInterval = 5 * time.Minute
	DefaultHTTPTimeout       = 15 * time.Second
	DefaultMinBackoff        = 2 * time.Second
	DefaultMaxBackoff        = 60 * time.Second
	renewalWindow            = 6 * time.Hour

	maxResponseReadBytes = 8 * 1024
)

var (
	errEnrolmentUnavailable     = errors.New("enrolment temporarily unavailable")
	errProactiveRenewalRejected = errors.New("proactive renewal rejected")
)

// Queue is a bounded thread-safe FIFO buffer for scrubbed VM events.
// Under flood it drops incoming events and tracks exact cumulative drop counts.
type Queue struct {
	mu           sync.Mutex
	maxLen       int
	nextSeq      uint64
	events       []Event
	droppedTotal uint64
	notifyCh     chan struct{}
	threshold    int
}

// NewQueue constructs a bounded event queue.
func NewQueue(maxLen, flushThreshold int) *Queue {
	if maxLen <= 0 {
		maxLen = DefaultMaxQueueEvents
	}
	if flushThreshold <= 0 || flushThreshold > maxLen {
		flushThreshold = min(DefaultFlushThreshold, maxLen)
	}
	return &Queue{
		maxLen:    maxLen,
		events:    make([]Event, 0, min(maxLen, 256)),
		notifyCh:  make(chan struct{}, 1),
		threshold: flushThreshold,
	}
}

// Enqueue assigns the next monotonic sequence number and appends ev if space
// permits. When full, the event is dropped and accounted for in DroppedTotal.
func (q *Queue) Enqueue(ev Event) bool {
	q.mu.Lock()
	if len(q.events) >= q.maxLen {
		q.droppedTotal++
		q.mu.Unlock()
		return false
	}
	q.nextSeq++
	ev.Seq = q.nextSeq
	q.events = append(q.events, ev)
	shouldNotify := len(q.events) >= q.threshold
	q.mu.Unlock()

	if shouldNotify {
		select {
		case q.notifyCh <- struct{}{}:
		default:
		}
	}
	return true
}

// Notify returns a channel signaled when queued events reach the flush threshold.
func (q *Queue) Notify() <-chan struct{} {
	return q.notifyCh
}

// PopBatch removes up to maxEvents whose estimated serialized payload fits
// within maxBytes (always taking at least 1 event if non-empty).
func (q *Queue) PopBatch(maxEvents, maxBytes int) []Event {
	if maxEvents <= 0 {
		maxEvents = DefaultMaxBatchEvents
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBatchBytes
	}

	q.mu.Lock()
	defer q.mu.Unlock()

	if len(q.events) == 0 {
		return nil
	}

	count := 0
	usedBytes := 512 // conservative batch envelope overhead
	for count < len(q.events) && count < maxEvents {
		est := encodedEventBytes(q.events[count])
		if count > 0 && usedBytes+est > maxBytes {
			break
		}
		usedBytes += est
		count++
	}

	batch := make([]Event, count)
	copy(batch, q.events[:count])
	remaining := copy(q.events, q.events[count:])
	clear(q.events[remaining:])
	q.events = q.events[:remaining]
	return batch
}

// RequeueFront returns an unacknowledged batch to the front of the queue on a
// retryable failure, preserving sequence order. Excess tail events are dropped
// and counted if the queue grew while the POST was in flight.
func (q *Queue) RequeueFront(batch []Event) {
	if len(batch) == 0 {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()

	total := len(batch) + len(q.events)
	keepExisting := len(q.events)
	if total > q.maxLen {
		overflow := total - q.maxLen
		if overflow >= keepExisting {
			q.droppedTotal += uint64(keepExisting)
			keepExisting = 0
		} else {
			q.droppedTotal += uint64(overflow)
			keepExisting -= overflow
		}
	}
	if len(batch) > q.maxLen {
		q.droppedTotal += uint64(len(batch) - q.maxLen)
		batch = batch[:q.maxLen]
		keepExisting = 0
	}

	merged := make([]Event, 0, len(batch)+keepExisting)
	merged = append(merged, batch...)
	merged = append(merged, q.events[:keepExisting]...)
	q.events = merged
}

// RecordDrop adds count to the cumulative user-space drop counter (for example,
// when dropping a permanently rejected batch).
func (q *Queue) RecordDrop(count uint64) {
	if count == 0 {
		return
	}
	q.mu.Lock()
	q.droppedTotal += count
	q.mu.Unlock()
}

// DroppedTotal returns cumulative user-space dropped events.
func (q *Queue) DroppedTotal() uint64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.droppedTotal
}

// Len returns the current number of queued events.
func (q *Queue) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.events)
}

func encodedEventBytes(ev Event) int {
	raw, err := json.Marshal(ev)
	if err == nil {
		return len(raw) + 1 // +1 for JSON array comma
	}
	// Fallback conservative worst-case bound (6x for \u00XX escaping).
	size := 256 + 6*(len(ev.Comm)+len(ev.Filename)+len(ev.Addr))
	for _, a := range ev.Argv {
		size += 6*len(a) + 4
	}
	return size
}

// ShipperOptions configures enrolment and batch uploads.
type ShipperOptions struct {
	Enroll            EnrollConfig
	HostRef           string
	StateDir          string
	BootID            string
	SensorVersion     string
	Arch              string
	Queue             *Queue
	KernelDrops       func() (uint64, error)
	HTTPClient        *http.Client
	FlushInterval     time.Duration
	HeartbeatInterval time.Duration
	MinBackoff        time.Duration
	MaxBackoff        time.Duration
	MaxBatchEvents    int
	MaxBatchBytes     int
	Status            *StatusWriter
	Log               io.Writer
	Now               func() time.Time
	Jitter            func(limit time.Duration) time.Duration // Additional delay in [0, limit].
}

// Shipper handles one-time VM enrolment and reliable, idempotent batch uploads.
type Shipper struct {
	opts             ShipperOptions
	client           *http.Client
	creds            *Credentials
	ackedUserDrops   uint64
	ackedKernelDrops uint64
	nextRetryAt      time.Time
	backoff          time.Duration
	lastSuccessAt    time.Time
	sentInitialBeat  bool
	renewRequired    bool
	nextRenewalAt    time.Time
}

type enrolRequest struct {
	Method         string `json:"method"`
	EnrolmentToken string `json:"enrolment_token"`
	InstallationID string `json:"installation_id"`
	SensorVersion  string `json:"sensor_version"`
	Arch           string `json:"arch"`
	HostRef        string `json:"host_ref,omitempty"`
}

type enrolResponse struct {
	InstallationID string `json:"installation_id"`
	ClientSecret   string `json:"client_secret"`
	ExpiresAt      string `json:"expires_at,omitempty"`
}

// NewShipper creates a Shipper using existing internal/cloudhttp transport
// defaults (HTTP/2 health-checked) with redirects disabled so auth headers
// can never leak to another origin.
func NewShipper(opts ShipperOptions) (*Shipper, error) {
	if err := opts.Enroll.Validate(); err != nil {
		return nil, err
	}
	if opts.StateDir == "" {
		return nil, errors.New("state_dir is required")
	}
	if opts.Queue == nil {
		opts.Queue = NewQueue(DefaultMaxQueueEvents, DefaultFlushThreshold)
	}
	if opts.Arch == "" {
		opts.Arch = runtime.GOARCH
	}
	if opts.BootID == "" {
		opts.BootID = NewBootRunID()
	}
	if opts.FlushInterval <= 0 {
		opts.FlushInterval = DefaultFlushInterval
	}
	if opts.HeartbeatInterval <= 0 {
		opts.HeartbeatInterval = DefaultHeartbeatInterval
	}
	if opts.MinBackoff <= 0 {
		opts.MinBackoff = DefaultMinBackoff
	}
	if opts.MaxBackoff <= 0 {
		opts.MaxBackoff = DefaultMaxBackoff
	}
	if opts.MaxBatchEvents <= 0 {
		opts.MaxBatchEvents = DefaultMaxBatchEvents
	}
	if opts.MaxBatchBytes <= 0 {
		opts.MaxBatchBytes = DefaultMaxBatchBytes
	}
	if opts.Log == nil {
		opts.Log = io.Discard
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Jitter == nil {
		opts.Jitter = func(limit time.Duration) time.Duration { return rand.N(limit + 1) }
	}

	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{
			Timeout:   DefaultHTTPTimeout,
			Transport: cloudhttp.NewTransport(cloudhttp.PingAfter, cloudhttp.PingTimeout),
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	s := &Shipper{
		opts:   opts,
		client: client,
	}

	creds, ok, err := LoadCredentials(opts.StateDir, opts.Enroll.AllowHTTPLoopback)
	if err != nil {
		fmt.Fprintf(opts.Log, "cowork-sensor: stored credentials unreadable (%v); will enrol\n", err)
	} else if ok && creds.CloudURL == opts.Enroll.CloudURL {
		s.creds = &creds
		s.renewRequired = creds.EnrolmentTokenSHA256 != opts.Enroll.TokenSHA256()
	}

	return s, nil
}

// Run flushes queued batches and heartbeats until ctx is cancelled, then makes
// one bounded final flush attempt so shutdown events are not silently lost.
func (s *Shipper) Run(ctx context.Context) error {
	// Immediate startup tick (non-fatal if offline).
	_ = s.Step(ctx)

	ticker := time.NewTicker(s.opts.FlushInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			flushCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if s.usableCredential(s.opts.Now()) {
				// The reader can still enqueue events during shutdown.
				_ = s.flushAll(flushCtx, max(3, s.opts.Queue.Len()))
			}
			return nil
		case <-s.opts.Queue.Notify():
			_ = s.Step(ctx)
		case <-ticker.C:
			_ = s.Step(ctx)
		}
	}
}

// Step performs one bounded enrolment / upload pass, respecting retry backoff.
func (s *Shipper) Step(ctx context.Context) error {
	now := s.opts.Now()
	if !s.nextRetryAt.IsZero() && now.Before(s.nextRetryAt) {
		return nil
	}

	if s.needsEnrolment(now) {
		if err := s.enrol(ctx); err != nil {
			now = s.opts.Now()
			if (errors.Is(err, errEnrolmentUnavailable) || errors.Is(err, errProactiveRenewalRejected)) && s.usableCredential(now) {
				// MaxBackoff already covers any capped Retry-After. Spread
				// renewal attempts without delaying uploads.
				s.nextRenewalAt = now.Add(s.jittered(s.opts.MaxBackoff))
				if uploadErr := s.flushAll(ctx, 10); uploadErr != nil {
					return uploadErr
				}
				s.opts.Status.Update(func(st *StatusSnapshot) {
					st.State = "degraded"
					st.LastError = err.Error()
				})
				return err
			}
			s.scheduleBackoff(now, err)
			return err
		}
		s.resetBackoff()
	}

	return s.flushAll(ctx, 10)
}

func (s *Shipper) usableCredential(now time.Time) bool {
	if s.creds == nil || s.renewRequired {
		return false
	}
	expiry, err := time.Parse(time.RFC3339, s.creds.ExpiresAt)
	return err == nil && expiry.After(now)
}

func (s *Shipper) needsEnrolment(now time.Time) bool {
	return !s.usableCredential(now) ||
		(!now.Before(s.nextRenewalAt) && !s.usableCredential(now.Add(renewalWindow)))
}

func (s *Shipper) flushAll(ctx context.Context, maxBatches int) error {
	if s.creds == nil {
		return nil
	}
	for i := 0; i < maxBatches; i++ {
		events := s.opts.Queue.PopBatch(s.opts.MaxBatchEvents, s.opts.MaxBatchBytes)
		if len(events) == 0 {
			if i == 0 && s.shouldSendHeartbeat() {
				if err := s.postBatch(ctx, []Event{}); err != nil {
					return err
				}
				s.sentInitialBeat = true
			}
			return nil
		}
		if err := s.postBatch(ctx, events); err != nil {
			return err
		}
		s.sentInitialBeat = true
	}
	return nil
}

func (s *Shipper) shouldSendHeartbeat() bool {
	if !s.sentInitialBeat {
		return true
	}
	return s.opts.Now().Sub(s.lastSuccessAt) >= s.opts.HeartbeatInterval
}

func (s *Shipper) enrol(ctx context.Context) error {
	installID, err := LoadOrCreateInstallationID(s.opts.StateDir)
	if err != nil {
		return fmt.Errorf("prepare installation id: %w", err)
	}

	method := "enrolment_token"
	if s.creds != nil {
		if s.creds.InstallationID != installID {
			return errors.New("stored credentials do not match installation id")
		}
		method = "renew"
	}
	body, err := json.Marshal(enrolRequest{
		Method:         method,
		EnrolmentToken: s.opts.Enroll.EnrolmentToken,
		InstallationID: installID,
		SensorVersion:  s.opts.SensorVersion,
		Arch:           s.opts.Arch,
		HostRef:        s.opts.HostRef,
	})
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.opts.Enroll.CloudURL+EnrolEndpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if s.creds != nil {
		req.Header.Set("Authorization", "Bearer "+s.creds.ClientSecret)
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %w", errEnrolmentUnavailable, err)
	}
	defer resp.Body.Close()
	rawResp, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseReadBytes))

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		// Rejection of a proactive renewal does not invalidate the current secret.
		if s.usableCredential(s.opts.Now()) {
			return fmt.Errorf("%w (HTTP %d)", errProactiveRenewalRejected, resp.StatusCode)
		}
		// Initial enrolment and mandatory renewal must fail closed.
		s.renewRequired = true
		s.backoff = s.opts.MaxBackoff
		return fmt.Errorf("enrolment rejected (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return s.withRetryAfter(resp, fmt.Errorf("%w (HTTP %d)", errEnrolmentUnavailable, resp.StatusCode))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("enrolment failed (HTTP %d)", resp.StatusCode)
	}

	var parsed enrolResponse
	if err := json.Unmarshal(rawResp, &parsed); err != nil {
		return fmt.Errorf("decode enrolment response: %w", err)
	}
	if parsed.InstallationID != installID {
		return errors.New("enrolment response installation id mismatch")
	}
	expiry, err := time.Parse(time.RFC3339, parsed.ExpiresAt)
	if err != nil || !expiry.After(s.opts.Now().Add(renewalWindow)) {
		return errors.New("invalid enrolment response expiry")
	}
	creds := Credentials{
		InstallationID:       parsed.InstallationID,
		ClientSecret:         parsed.ClientSecret,
		CloudURL:             s.opts.Enroll.CloudURL,
		EnrolmentTokenSHA256: s.opts.Enroll.TokenSHA256(),
		ExpiresAt:            parsed.ExpiresAt,
	}
	if err := creds.Validate(s.opts.Enroll.AllowHTTPLoopback); err != nil {
		return fmt.Errorf("invalid enrolment response credentials: %w", err)
	}
	if err := SaveCredentials(s.opts.StateDir, creds); err != nil {
		return fmt.Errorf("persist credentials: %w", err)
	}
	s.creds = &creds
	s.renewRequired = false
	s.nextRenewalAt = time.Time{}
	s.sentInitialBeat = false
	s.opts.Status.Update(func(st *StatusSnapshot) {
		st.State = "enrolled"
		st.InstallationID = creds.InstallationID
		st.LastError = ""
	})
	fmt.Fprintf(s.opts.Log, "cowork-sensor: enrolled installation %s\n", creds.InstallationID)
	return nil
}

func (s *Shipper) postBatch(ctx context.Context, events []Event) error {
	curUserDrops := s.opts.Queue.DroppedTotal()
	curKernelDrops := s.ackedKernelDrops
	if s.opts.KernelDrops != nil {
		if k, err := s.opts.KernelDrops(); err == nil && k >= s.ackedKernelDrops {
			curKernelDrops = k
		}
	}

	var reportedBootTotal uint64
	if curUserDrops > s.ackedUserDrops || curKernelDrops > s.ackedKernelDrops {
		reportedBootTotal = curUserDrops + curKernelDrops
	}

	payload := Batch{
		SchemaVersion: SchemaVersion,
		BootID:        s.opts.BootID,
		SensorVersion: s.opts.SensorVersion,
		Arch:          s.opts.Arch,
		HostRef:       s.opts.HostRef,
		DroppedEvents: reportedBootTotal,
		Events:        events,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		s.opts.Queue.RecordDrop(uint64(len(events)))
		return fmt.Errorf("marshal batch: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.creds.CloudURL+BatchEndpoint, bytes.NewReader(body))
	if err != nil {
		s.opts.Queue.RequeueFront(events)
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+s.creds.ClientSecret)

	resp, err := s.client.Do(req)
	if err != nil {
		s.opts.Queue.RequeueFront(events)
		s.scheduleBackoff(s.opts.Now(), err)
		return fmt.Errorf("batch upload failed: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseReadBytes))

	now := s.opts.Now()
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		s.ackedUserDrops = curUserDrops
		s.ackedKernelDrops = curKernelDrops
		s.lastSuccessAt = now
		s.resetBackoff()
		s.opts.Status.Update(func(st *StatusSnapshot) {
			st.State = "streaming"
			st.InstallationID = s.creds.InstallationID
			st.BatchesSent++
			st.EventsSent += uint64(len(events))
			st.LastError = ""
		})
		return nil

	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		// Fail closed: revoked/invalid client secret must NEVER silently re-enrol
		// using the old enrolment token. Keep events bounded and back off.
		s.opts.Queue.RequeueFront(events)
		if resp.StatusCode == http.StatusUnauthorized && resp.Header.Get("X-Kontext-Credential-Expired") == "true" {
			s.renewRequired = true
			err := errors.New("installation credential expired")
			s.scheduleBackoff(now, err)
			return err
		}
		s.backoff = s.opts.MaxBackoff
		s.nextRetryAt = now.Add(s.opts.MaxBackoff)
		err := fmt.Errorf("batch rejected: unauthorized (HTTP %d)", resp.StatusCode)
		s.opts.Status.Update(func(st *StatusSnapshot) {
			st.State = "degraded"
			st.LastError = err.Error()
		})
		fmt.Fprintf(s.opts.Log, "cowork-sensor: %v; holding off for %s\n", err, s.opts.MaxBackoff)
		return err

	case resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusRequestEntityTooLarge || resp.StatusCode == http.StatusUnprocessableEntity:
		// Permanently malformed/oversized batch: drop and account so queue never stalls.
		s.opts.Queue.RecordDrop(uint64(len(events)))
		err := fmt.Errorf("batch dropped: server rejected payload (HTTP %d)", resp.StatusCode)
		s.opts.Status.Update(func(st *StatusSnapshot) {
			st.LastError = err.Error()
		})
		fmt.Fprintf(s.opts.Log, "cowork-sensor: %v\n", err)
		return err

	default:
		// Transient 429 / 5xx / redirect: keep batch for idempotent retry.
		s.opts.Queue.RequeueFront(events)
		err := s.withRetryAfter(resp, fmt.Errorf("batch upload temporary error (HTTP %d)", resp.StatusCode))
		s.scheduleBackoff(now, err)
		return err
	}
}

type retryAfterError struct {
	error
	delay time.Duration
}

func (e *retryAfterError) Unwrap() error { return e.error }

func (s *Shipper) withRetryAfter(resp *http.Response, err error) error {
	if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode != http.StatusServiceUnavailable {
		return err
	}
	header := resp.Header.Get("Retry-After")
	if header == "" {
		return err
	}
	for i := 0; i < len(header); i++ {
		if header[i] < '0' || header[i] > '9' {
			return err
		}
	}
	seconds, parseErr := strconv.ParseInt(header, 10, 64)
	delay := s.opts.MaxBackoff
	if parseErr == nil {
		if maxSeconds := int64(delay / time.Second); seconds <= maxSeconds {
			delay = time.Duration(seconds) * time.Second
		}
	} else if !errors.Is(parseErr, strconv.ErrRange) {
		return err
	}
	return &retryAfterError{err, delay}
}

func (s *Shipper) jittered(base time.Duration) time.Duration {
	limit := min(base/4, math.MaxInt64-base)
	return base + min(limit, max(0, s.opts.Jitter(limit)))
}

func (s *Shipper) scheduleBackoff(now time.Time, err error) {
	// Keep the exponential sequence independent of jitter and server hints.
	if s.backoff <= 0 {
		s.backoff = min(s.opts.MinBackoff, s.opts.MaxBackoff)
	} else {
		s.backoff += min(s.backoff, s.opts.MaxBackoff-s.backoff)
	}
	delay := s.backoff
	if retry, ok := errors.AsType[*retryAfterError](err); ok {
		delay = max(delay, retry.delay)
	}
	delay = s.jittered(delay)
	s.nextRetryAt = now.Add(delay)
	s.opts.Status.Update(func(st *StatusSnapshot) {
		st.State = "degraded"
		st.LastError = err.Error()
	})
	fmt.Fprintf(s.opts.Log, "cowork-sensor: %v; retrying in %s\n", err, delay)
}

func (s *Shipper) resetBackoff() {
	s.backoff = 0
	s.nextRetryAt = time.Time{}
}
