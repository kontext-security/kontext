package managedstream

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"
)

type fakeStatusError struct {
	code int
}

func (e fakeStatusError) Error() string       { return fmt.Sprintf("http %d", e.code) }
func (e fakeStatusError) HTTPStatusCode() int { return e.code }

type fakeTimeoutNetError struct{}

func (fakeTimeoutNetError) Error() string   { return "i/o timeout" }
func (fakeTimeoutNetError) Timeout() bool   { return true }
func (fakeTimeoutNetError) Temporary() bool { return true }

func TestClassifyHealthError(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"nil", nil, HealthErrNone},
		{"deadline exceeded", fmt.Errorf("request failed: %w", context.DeadlineExceeded), HealthErrTimeout},
		{"net timeout", fakeTimeoutNetError{}, HealthErrTimeout},
		{"dns lookup failure", &net.DNSError{Err: "no such host", Name: "api.kontext.dev"}, HealthErrDNS},
		{"dns timeout", &net.DNSError{Err: "i/o timeout", Name: "api.kontext.dev", IsTimeout: true}, HealthErrTimeout},
		{"x509 unknown authority", x509.UnknownAuthorityError{}, HealthErrTLS},
		{"x509 cert invalid", x509.CertificateInvalidError{Reason: x509.Expired}, HealthErrTLS},
		{"x509 hostname", x509.HostnameError{Host: "api.kontext.dev"}, HealthErrTLS},
		{"tls alert", tls.AlertError(42), HealthErrTLS},
		{"tls verify error", &tls.CertificateVerificationError{Err: errors.New("corporate mitm")}, HealthErrTLS},
		{"connection refused", fmt.Errorf("dial tcp: %w", syscall.ECONNREFUSED), HealthErrConnectionRefused},
		{"network unreachable", fmt.Errorf("dial tcp: %w", syscall.ENETUNREACH), HealthErrNetworkUnreachable},
		{"host unreachable", fmt.Errorf("dial tcp: %w", syscall.EHOSTUNREACH), HealthErrNetworkUnreachable},
		{"hosted ingest 401", &hostedIngestError{StatusCode: http.StatusUnauthorized, Body: "revoked"}, HealthErrHTTP4xx},
		{"hosted ingest 503", &hostedIngestError{StatusCode: http.StatusServiceUnavailable, Body: "down"}, HealthErrHTTP5xx},
		{"http status coder 402", fmt.Errorf("upstream: %w", fakeStatusError{code: http.StatusPaymentRequired}), HealthErrHTTP4xx},
		{"http status coder 502", fmt.Errorf("upstream: %w", fakeStatusError{code: http.StatusBadGateway}), HealthErrHTTP5xx},
		{"unknown never leaks raw text", errors.New("secret token=sk_live_12345 at /Users/alice/private"), HealthErrOther},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ClassifyHealthError(tc.err); got != tc.want {
				t.Fatalf("ClassifyHealthError(%v) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}
}

func TestHealthTrackerSnapshotAndAckSemantics(t *testing.T) {
	tracker := NewHealthTracker()

	if snap, ack := tracker.Snapshot(); snap != nil || ack != nil {
		t.Fatalf("clean tracker returned (%+v, ack=%t), want (nil, false)", snap, ack != nil)
	}

	firstFailure := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	secondFailure := firstFailure.Add(30 * time.Second)

	tracker.RecordCompactionFailOpen(fakeStatusError{code: http.StatusBadGateway})
	tracker.RecordCompactionFailOpen(context.DeadlineExceeded)
	tracker.RecordPolicyPollFailure(&net.DNSError{Err: "no such host", Name: "api.kontext.dev"})
	tracker.RecordConfigPollFailure(x509.UnknownAuthorityError{})
	tracker.RecordFlushFailure(syscall.ECONNREFUSED, firstFailure)
	tracker.RecordFlushFailure(fakeStatusError{code: http.StatusServiceUnavailable}, secondFailure)

	// Unacked snapshot leaves all counters intact for retry.
	snap1, _ := tracker.Snapshot()
	if snap1 == nil {
		t.Fatal("expected non-nil snapshot")
	}
	if snap1.CompactionFailOpens != 2 || snap1.CompactionTimeouts != 1 ||
		snap1.PolicyPollFailures != 1 || snap1.ConfigPollFailures != 1 ||
		snap1.PendingBatches != 2 || snap1.LastError != HealthErrHTTP5xx {
		t.Fatalf("unexpected snap1: %+v", snap1)
	}
	if snap1.OldestPendingAt == nil || *snap1.OldestPendingAt != firstFailure.Format(time.RFC3339Nano) {
		t.Fatalf("OldestPendingAt = %v, want %s", snap1.OldestPendingAt, firstFailure.Format(time.RFC3339Nano))
	}

	// Simulate a new failure arriving while snap2 is in flight.
	snap2, ack2 := tracker.Snapshot()
	if snap2 == nil || ack2 == nil {
		t.Fatal("expected retry snapshot to preserve unacked deltas")
	}
	tracker.RecordCompactionFailOpen(context.DeadlineExceeded)

	// Acking snap2 subtracts only snap2's deltas and preserves the concurrent failure.
	ack2()
	ack2() // Idempotent second call must not underflow.

	snap3, ack3 := tracker.Snapshot()
	if snap3 == nil {
		t.Fatal("expected concurrent failure to remain pending after prior ack")
	}
	if snap3.CompactionFailOpens != 1 || snap3.CompactionTimeouts != 1 ||
		snap3.PolicyPollFailures != 0 || snap3.ConfigPollFailures != 0 ||
		snap3.PendingBatches != 0 || snap3.OldestPendingAt != nil ||
		snap3.LastError != HealthErrTimeout {
		t.Fatalf("unexpected snap3 after concurrent failure: %+v", snap3)
	}

	ack3()
	if snap4, ack4 := tracker.Snapshot(); snap4 != nil || ack4 != nil {
		t.Fatalf("expected clean tracker after final ack, got (%+v, ack=%t)", snap4, ack4 != nil)
	}
}

func TestHealthTrackerConcurrency(t *testing.T) {
	tracker := NewHealthTracker()
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				tracker.RecordCompactionFailOpen(context.DeadlineExceeded)
				tracker.RecordPolicyPollFailure(fakeStatusError{code: http.StatusServiceUnavailable})
				if _, ack := tracker.Snapshot(); ack != nil && j%5 == 0 {
					ack()
				}
			}
		}()
	}
	wg.Wait()
	if _, ack := tracker.Snapshot(); ack != nil {
		ack()
	}
	if snap, _ := tracker.Snapshot(); snap != nil {
		t.Fatalf("expected clean tracker after draining, got %+v", snap)
	}
}

func TestEndpointHealthRidesOnHeartbeatUntilAccepted(t *testing.T) {
	_, dbPath := testStore(t)
	status := http.StatusServiceUnavailable
	var devices []map[string]json.RawMessage
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]json.RawMessage
		_ = json.NewDecoder(r.Body).Decode(&body)
		var device map[string]json.RawMessage
		if len(body["device"]) > 0 {
			_ = json.Unmarshal(body["device"], &device)
		}
		devices = append(devices, device)
		w.WriteHeader(status)
		if status < 300 {
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	t.Cleanup(server.Close)

	tracker := NewHealthTracker()
	opts := func() Options {
		return Options{
			DBPath:         dbPath,
			StatePath:      filepath.Join(t.TempDir(), "stream-state.json"),
			CloudURL:       server.URL,
			InstallationID: "ins_0123456789abcdefghijklmnopqrstuv",
			InstallToken:   "test-install-token",
			HTTPClient:     server.Client(),
			HealthFact:     tracker.Snapshot,
		}
	}

	// Clean endpoint sends no device.health block.
	status = http.StatusCreated
	if err := Flush(context.Background(), opts()); err != nil {
		t.Fatal(err)
	}
	if len(devices) != 1 || devices[0]["health"] != nil {
		t.Fatalf("clean heartbeat carried unexpected health: %v", devices)
	}

	// Record local failures and fail the first delivery: counters stay pending.
	failedAt := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	tracker.RecordCompactionFailOpen(context.DeadlineExceeded)
	tracker.RecordPolicyPollFailure(fakeStatusError{code: http.StatusBadGateway})
	tracker.RecordConfigPollFailure(fakeStatusError{code: http.StatusUnauthorized})
	tracker.RecordFlushFailure(syscall.ECONNREFUSED, failedAt)

	status = http.StatusServiceUnavailable
	if err := Flush(context.Background(), opts()); err == nil {
		t.Fatal("expected refused post to fail")
	}

	// Next delivery succeeds and transmits the exact wire JSON keys.
	status = http.StatusCreated
	if err := Flush(context.Background(), opts()); err != nil {
		t.Fatal(err)
	}
	if len(devices) != 3 || devices[2]["health"] == nil {
		t.Fatalf("accepted heartbeat missing health block: %v", devices)
	}
	var got EndpointHealth
	if err := json.Unmarshal(devices[2]["health"], &got); err != nil {
		t.Fatalf("decode device.health: %v", err)
	}
	if got.CompactionFailOpens != 1 || got.CompactionTimeouts != 1 ||
		got.PolicyPollFailures != 1 || got.ConfigPollFailures != 1 ||
		got.PendingBatches != 1 || got.LastError != HealthErrConnectionRefused ||
		got.OldestPendingAt == nil || *got.OldestPendingAt != failedAt.Format(time.RFC3339Nano) {
		t.Fatalf("unexpected delivered health: %+v", got)
	}

	// Once accepted, the following heartbeat is clean again.
	if err := Flush(context.Background(), opts()); err != nil {
		t.Fatal(err)
	}
	if len(devices) != 4 || devices[3]["health"] != nil {
		t.Fatalf("acked health was sent again: %s", devices[3]["health"])
	}
}

func TestDroppingHealthKeepsCountersPending(t *testing.T) {
	tracker := NewHealthTracker()
	tracker.RecordCompactionFailOpen(context.DeadlineExceeded)
	payload := Payload{}
	addHealth(&payload, Options{HealthFact: tracker.Snapshot})
	dropAuthority(&payload)
	if payload.Device == nil || payload.Device.Health == nil {
		t.Fatal("dropping authority also dropped device.health")
	}
	dropHealth(&payload)
	ackHealth(payload)
	if payload.Device.Health != nil {
		t.Fatal("dropHealth did not remove device.health")
	}
	snap, _ := tracker.Snapshot()
	if snap == nil || snap.CompactionFailOpens != 1 || snap.CompactionTimeouts != 1 {
		t.Fatalf("dropped health was acknowledged instead of staying pending: %+v", snap)
	}
}
