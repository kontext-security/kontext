package coworksensor

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestShipperEnrolOnceAndReuseAcrossReboot(t *testing.T) {
	var enrolCalls atomic.Int32
	var mu sync.Mutex
	var received []Batch
	var authHeaders []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case EnrolEndpoint:
			enrolCalls.Add(1)
			var req enrolRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			if req.Method != "enrolment_token" || req.EnrolmentToken != "kxe_test_token" || !ValidateInstallationID(req.InstallationID) {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(enrolResponse{
				InstallationID: req.InstallationID,
				ClientSecret:   "kxi_per_vm_secret_1",
				ExpiresAt:      time.Now().Add(90 * 24 * time.Hour).UTC().Format(time.RFC3339),
			})
		case BatchEndpoint:
			var b Batch
			if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			mu.Lock()
			authHeaders = append(authHeaders, r.Header.Get("Authorization"))
			received = append(received, b)
			mu.Unlock()
			w.WriteHeader(http.StatusAccepted)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	stateDir := t.TempDir()
	enroll := EnrollConfig{
		CloudURL:          srv.URL,
		EnrolmentToken:    "kxe_test_token",
		AllowHTTPLoopback: true,
	}

	// Boot 1: enrols once and ships an event.
	q1 := NewQueue(64, 10)
	q1.Enqueue(Event{Kind: EventKindExec, Comm: "ls", Argv: []string{"ls", "-la"}})
	s1, err := NewShipper(ShipperOptions{
		Enroll:        enroll,
		HostRef:       "host=mac-qa-1",
		StateDir:      stateDir,
		BootID:        "boot-1:aaaa",
		SensorVersion: "test-1",
		Arch:          "arm64",
		Queue:         q1,
		HTTPClient:    srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewShipper boot 1 failed: %v", err)
	}
	if err := s1.Step(context.Background()); err != nil {
		t.Fatalf("boot 1 Step failed: %v", err)
	}
	if got := enrolCalls.Load(); got != 1 {
		t.Fatalf("boot 1 enrol calls = %d, want 1", got)
	}

	// Boot 2 (simulated VM reboot): reuses persisted credentials.json, ZERO new enrol calls.
	q2 := NewQueue(64, 10)
	port443 := uint16(443)
	q2.Enqueue(Event{Kind: EventKindConnect, Comm: "curl", Addr: "1.1.1.1", Port: &port443, Family: "ipv4"})
	s2, err := NewShipper(ShipperOptions{
		Enroll:        enroll,
		HostRef:       "host=mac-qa-1",
		StateDir:      stateDir,
		BootID:        "boot-2:bbbb",
		SensorVersion: "test-1",
		Arch:          "arm64",
		Queue:         q2,
		HTTPClient:    srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewShipper boot 2 failed: %v", err)
	}
	if err := s2.Step(context.Background()); err != nil {
		t.Fatalf("boot 2 Step failed: %v", err)
	}
	if got := enrolCalls.Load(); got != 1 {
		t.Fatalf("boot 2 enrol calls = %d, want 1 (must not re-enrol across reboot)", got)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 2 {
		t.Fatalf("received %d batches, want 2", len(received))
	}
	for i, hdr := range authHeaders {
		if hdr != "Bearer kxi_per_vm_secret_1" {
			t.Fatalf("batch %d auth header = %q", i, hdr)
		}
	}
	if received[0].HostRef != "host=mac-qa-1" || received[0].Events[0].Seq != 1 {
		t.Fatalf("unexpected batch 0: %+v", received[0])
	}
	if received[1].BootID != "boot-2:bbbb" || received[1].Events[0].Kind != EventKindConnect {
		t.Fatalf("unexpected batch 1: %+v", received[1])
	}
}

func TestShipperRevokedSecretFailsClosedWithoutReenrol(t *testing.T) {
	var enrolCalls atomic.Int32
	var batchStatus atomic.Int32
	batchStatus.Store(http.StatusAccepted)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case EnrolEndpoint:
			enrolCalls.Add(1)
			var req enrolRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			_ = json.NewEncoder(w).Encode(enrolResponse{
				InstallationID: req.InstallationID,
				ClientSecret:   "kxi_secret_revokable",
				ExpiresAt:      "2027-03-10T00:00:00Z",
			})
		case BatchEndpoint:
			w.WriteHeader(int(batchStatus.Load()))
		}
	}))
	defer srv.Close()

	stateDir := t.TempDir()
	now := time.Date(2026, 12, 10, 16, 0, 0, 0, time.UTC)
	q := NewQueue(32, 10)
	q.Enqueue(Event{Kind: EventKindExec, Comm: "id"})

	var logBuf bytes.Buffer
	s, err := NewShipper(ShipperOptions{
		Enroll: EnrollConfig{
			CloudURL:          srv.URL,
			EnrolmentToken:    "kxe_token_1",
			AllowHTTPLoopback: true,
		},
		StateDir:   stateDir,
		Queue:      q,
		HTTPClient: srv.Client(),
		MinBackoff: 1 * time.Second,
		MaxBackoff: 30 * time.Second,
		Log:        &logBuf,
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Step(context.Background()); err != nil {
		t.Fatalf("initial step failed: %v", err)
	}

	// Admin revokes kxi_ secret -> server returns 401.
	batchStatus.Store(http.StatusUnauthorized)
	q.Enqueue(Event{Kind: EventKindExec, Comm: "whoami"})
	if err := s.Step(context.Background()); err == nil {
		t.Fatal("expected error on 401 revoked secret")
	}

	// Advance past backoff and try again -> must NOT silently re-enrol with old kxe_ token.
	now = now.Add(31 * time.Second)
	_ = s.Step(context.Background())
	if got := enrolCalls.Load(); got != 1 {
		t.Fatalf("enrolCalls = %d, want 1 (revoked kxi_ must not silently re-enrol)", got)
	}
	// Never leak secrets in logs.
	if bytes.Contains(logBuf.Bytes(), []byte("kxi_secret_revokable")) || bytes.Contains(logBuf.Bytes(), []byte("kxe_token_1")) {
		t.Fatalf("secret leaked into log output: %s", logBuf.String())
	}
}

func TestShipperOfflineRetryAndDropAccounting(t *testing.T) {
	var failFirst atomic.Bool
	failFirst.Store(true)

	var mu sync.Mutex
	var batches []Batch

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case EnrolEndpoint:
			var req enrolRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			_ = json.NewEncoder(w).Encode(enrolResponse{
				InstallationID: req.InstallationID,
				ClientSecret:   "kxi_retry_secret",
				ExpiresAt:      "2027-03-10T00:00:00Z",
			})
		case BatchEndpoint:
			if failFirst.Swap(false) {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			var b Batch
			_ = json.NewDecoder(r.Body).Decode(&b)
			mu.Lock()
			batches = append(batches, b)
			mu.Unlock()
			w.WriteHeader(http.StatusAccepted)
		}
	}))
	defer srv.Close()

	var kernelDrops atomic.Uint64
	kernelDrops.Store(5)

	// Small queue (cap 3) to verify overflow drops are counted accurately.
	q := NewQueue(3, 10)
	for i := 0; i < 6; i++ {
		q.Enqueue(Event{Kind: EventKindExec, Comm: "echo"})
	}
	if q.Len() != 3 || q.DroppedTotal() != 3 {
		t.Fatalf("queue len=%d drops=%d, want 3 and 3", q.Len(), q.DroppedTotal())
	}

	now := time.Date(2026, 12, 10, 16, 0, 0, 0, time.UTC)
	s, err := NewShipper(ShipperOptions{
		Enroll: EnrollConfig{
			CloudURL:          srv.URL,
			EnrolmentToken:    "kxe_retry",
			AllowHTTPLoopback: true,
		},
		StateDir:    t.TempDir(),
		BootID:      "boot-retry:1111",
		Queue:       q,
		KernelDrops: func() (uint64, error) { return kernelDrops.Load(), nil },
		HTTPClient:  srv.Client(),
		MinBackoff:  2 * time.Second,
		MaxBackoff:  10 * time.Second,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// First batch POST returns 503 -> events must be requeued in original seq order,
	// and drop counters must NOT be acknowledged yet.
	if err := s.Step(context.Background()); err == nil {
		t.Fatal("expected 503 error on first attempt")
	}
	if q.Len() != 3 {
		t.Fatalf("expected 3 requeued events after 503, got %d", q.Len())
	}

	// Before backoff elapses, Step is a no-op.
	if err := s.Step(context.Background()); err != nil {
		t.Fatalf("expected no-op during backoff, got %v", err)
	}

	// After backoff elapses, retry succeeds with exact seqs 1..3 and 3 user + 5 kernel = 8 drops.
	now = now.Add(3 * time.Second)
	if err := s.Step(context.Background()); err != nil {
		t.Fatalf("retry Step failed: %v", err)
	}

	// Next event should report 0 dropped_events (prior 8 were acked).
	q.Enqueue(Event{Kind: EventKindExec, Comm: "date"})
	if err := s.Step(context.Background()); err != nil {
		t.Fatalf("second batch Step failed: %v", err)
	}

	kernelDrops.Add(2)
	now = now.Add(DefaultHeartbeatInterval)
	if err := s.Step(t.Context()); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(batches) != 3 {
		t.Fatalf("got %d batches, want 3", len(batches))
	}
	if batches[2].DroppedEvents != 10 || len(batches[2].Events) != 0 {
		t.Fatal("heartbeat must report the cumulative boot total")
	}
	if batches[0].DroppedEvents != 8 {
		t.Fatalf("first batch dropped_events = %d, want 8 (3 user + 5 kernel)", batches[0].DroppedEvents)
	}
	if len(batches[0].Events) != 3 || batches[0].Events[0].Seq != 1 || batches[0].Events[2].Seq != 3 {
		t.Fatalf("unexpected seq order on retry: %+v", batches[0].Events)
	}
	if batches[1].DroppedEvents != 0 {
		t.Fatalf("second batch dropped_events = %d, want 0", batches[1].DroppedEvents)
	}
}

func TestShipperCredentialLifecycle(t *testing.T) {
	for _, scenario := range []string{"near expiry", "token rotated", "expired on server", "different origin", "invalid response", "renewal denied", "renewal unavailable"} {
		t.Run(scenario, func(t *testing.T) {
			stateDir := t.TempDir()
			installID, err := LoadOrCreateInstallationID(stateDir)
			if err != nil {
				t.Fatal(err)
			}
			start := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
			now := start
			var enrolments, uploads atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				switch request.URL.Path {
				case EnrolEndpoint:
					enrolments.Add(1)
					var body enrolRequest
					if json.NewDecoder(request.Body).Decode(&body) != nil || body.InstallationID != installID || body.EnrolmentToken != "kxe_synthetic_current" {
						t.Error("invalid enrolment request")
					}
					if scenario == "different origin" {
						if body.Method != "enrolment_token" || request.Header.Get("Authorization") != "" {
							t.Error("previous credential forwarded to another origin")
						}
					} else if body.Method != "renew" || request.Header.Get("Authorization") != "Bearer kxi_synthetic_old" {
						t.Error("missing renewal proof")
					}
					if scenario == "renewal denied" {
						writer.WriteHeader(http.StatusForbidden)
						return
					}
					if scenario == "renewal unavailable" {
						writer.WriteHeader(http.StatusServiceUnavailable)
						return
					}
					expiry := start.Add(48 * time.Hour).Format(time.RFC3339)
					if scenario == "invalid response" {
						expiry = "invalid"
					}
					json.NewEncoder(writer).Encode(enrolResponse{InstallationID: installID, ClientSecret: "kxi_synthetic_new", ExpiresAt: expiry})
				case BatchEndpoint:
					if uploads.Add(1) == 1 && scenario == "expired on server" {
						writer.Header().Set("X-Kontext-Credential-Expired", "true")
						writer.WriteHeader(http.StatusUnauthorized)
						return
					}
					expected := "Bearer kxi_synthetic_new"
					if scenario == "renewal unavailable" {
						expected = "Bearer kxi_synthetic_old"
					}
					if request.Header.Get("Authorization") != expected {
						t.Error("stale upload credential")
					}
					writer.WriteHeader(http.StatusAccepted)
				default:
					t.Error("unexpected endpoint")
				}
			}))
			defer server.Close()
			enroll := EnrollConfig{CloudURL: server.URL, EnrolmentToken: "kxe_synthetic_current", AllowHTTPLoopback: true}
			old := Credentials{InstallationID: installID, ClientSecret: "kxi_synthetic_old", CloudURL: server.URL, EnrolmentTokenSHA256: enroll.TokenSHA256(), ExpiresAt: start.Add(6 * time.Hour).Format(time.RFC3339)}
			switch scenario {
			case "token rotated":
				previous := enroll
				previous.EnrolmentToken = "kxe_synthetic_previous"
				old.EnrolmentTokenSHA256 = previous.TokenSHA256()
				old.ExpiresAt = start.Add(24 * time.Hour).Format(time.RFC3339)
			case "expired on server":
				old.ExpiresAt = start.Add(24 * time.Hour).Format(time.RFC3339)
			case "different origin":
				old.CloudURL = "https://previous.invalid"
			}
			if err := SaveCredentials(stateDir, old); err != nil {
				t.Fatal(err)
			}
			queue := NewQueue(32, 10)
			queue.Enqueue(Event{Kind: EventKindExec, Comm: "id"})
			shipper, err := NewShipper(ShipperOptions{Enroll: enroll, StateDir: stateDir, Queue: queue, HTTPClient: server.Client(), Now: func() time.Time { return now }})
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "expired on server" {
				if shipper.Step(t.Context()) == nil || queue.Len() != 1 || shipper.Step(t.Context()) != nil || enrolments.Load() != 0 {
					t.Fatal("expected bounded retry with queued event")
				}
				now = now.Add(time.Minute)
			}
			stepErr := shipper.Step(t.Context())
			saved, found, err := LoadCredentials(stateDir, true)
			if err != nil || !found || enrolments.Load() != 1 {
				t.Fatal("expected a single enrolment attempt and saved credentials")
			}
			if scenario == "invalid response" || scenario == "renewal denied" {
				if stepErr == nil || queue.Len() != 1 || saved != old || uploads.Load() != 0 {
					t.Fatal("failed renewal must preserve state and queued events")
				}
				return
			}
			if scenario == "renewal unavailable" {
				if stepErr == nil || saved != old || queue.Len() != 0 || uploads.Load() != 1 {
					t.Fatal("transient renewal failure interrupted a valid upload")
				}
				queue.Enqueue(Event{Kind: EventKindExec, Comm: "id"})
				now = start.Add(renewalWindow)
				if shipper.Step(t.Context()) == nil || queue.Len() != 1 || uploads.Load() != 1 {
					t.Fatal("expired credentials must not be used during an outage")
				}
				return
			}
			if stepErr != nil || queue.Len() != 0 || saved.ClientSecret != "kxi_synthetic_new" || saved.EnrolmentTokenSHA256 != enroll.TokenSHA256() || saved.CloudURL != server.URL {
				t.Fatalf("credential change or upload failed: %v", stepErr)
			}
		})
	}
}

func TestShutdownFlushDuringRenewalWindow(t *testing.T) {
	for _, scenario := range []struct {
		name          string
		remaining     time.Duration
		renewRequired bool
		wantUploads   int32
	}{
		{"near expiry", time.Hour, false, 1},
		{"expired", -time.Minute, false, 0},
		{"replacement required", time.Hour, true, 0},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var uploads atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				if request.URL.Path != BatchEndpoint {
					t.Error("shutdown attempted enrolment")
				}
				uploads.Add(1)
				writer.WriteHeader(http.StatusAccepted)
			}))
			defer server.Close()
			now := time.Now().UTC()
			queue := NewQueue(4, 2)
			queue.Enqueue(Event{Kind: EventKindExec, Comm: "id"})
			shipper, err := NewShipper(ShipperOptions{
				Enroll:   EnrollConfig{CloudURL: server.URL, AllowHTTPLoopback: true, EnrolmentToken: "synthetic"},
				StateDir: t.TempDir(), Queue: queue, HTTPClient: server.Client(),
				Now: func() time.Time { return now },
			})
			if err != nil {
				t.Fatal(err)
			}
			shipper.creds = &Credentials{CloudURL: server.URL, ClientSecret: "synthetic", ExpiresAt: now.Add(scenario.remaining).Format(time.RFC3339)}
			shipper.renewRequired = scenario.renewRequired
			shipper.nextRetryAt = now.Add(time.Second)
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if err := shipper.Run(ctx); err != nil {
				t.Fatal(err)
			}
			if uploads.Load() != scenario.wantUploads || queue.Len() != 1-int(scenario.wantUploads) {
				t.Fatalf("shutdown uploads=%d queued=%d", uploads.Load(), queue.Len())
			}
		})
	}
}

func TestQueuePopBatchAccountsForJSONEscaping(t *testing.T) {
	q := NewQueue(64, 50)
	// '<' expands 6x to '\u003c' under Go's encoding/json; 16 * 16,000 raw bytes would
	// expand to ~1.54 MiB and breach a 256 KiB batch budget if measured unescaped.
	heavyArg := string(bytes.Repeat([]byte("<"), 16000))
	for i := 0; i < 16; i++ {
		q.Enqueue(Event{
			TS:       "2026-12-10T16:00:00Z",
			Kind:     EventKindExec,
			Comm:     "cat",
			Filename: "/bin/cat",
			Argv:     []string{"cat", heavyArg},
		})
	}

	batch := q.PopBatch(DefaultMaxBatchEvents, DefaultMaxBatchBytes)
	if len(batch) == 0 || len(batch) >= 16 {
		t.Fatalf("expected escaping-heavy batch to split well below 16 events, got %d", len(batch))
	}
	encoded, err := json.Marshal(Batch{
		SchemaVersion: SchemaVersion,
		BootID:        "boot-1:abcd1234",
		SensorVersion: "0.1.0-test",
		Arch:          "arm64",
		HostRef:       "host=test-1",
		Events:        batch,
	})
	if err != nil {
		t.Fatalf("marshal batch: %v", err)
	}
	if len(encoded) > DefaultMaxBatchBytes {
		t.Fatalf("encoded batch size %d exceeds DefaultMaxBatchBytes (%d)", len(encoded), DefaultMaxBatchBytes)
	}
}
