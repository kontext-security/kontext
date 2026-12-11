package cedarpolicy

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestRefresherOnFailureReportsHTTPStatus(t *testing.T) {
	status := http.StatusServiceUnavailable
	body := `{"responseVersion":2,"requestContractVersion":2,"state":"unavailable","retryable":true}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)

	client, err := NewClient(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	var seen []error
	refresher := Refresher{
		Client:         client,
		Cache:          NewCache(filepath.Join(t.TempDir(), "cedar.json"), 0),
		TokenSource:    func(context.Context) (string, error) { return "test-token", nil },
		InstallationID: "ins_0123456789abcdefghijklmnopqrstuv",
		OnFailure:      func(err error) { seen = append(seen, err) },
	}

	if err := refresher.Refresh(context.Background()); err == nil {
		t.Fatal("expected unavailable refresh to fail")
	}

	status = http.StatusInternalServerError
	body = `internal error`
	if err := refresher.Refresh(context.Background()); err == nil {
		t.Fatal("expected 500 refresh to fail")
	}

	if len(seen) != 2 {
		t.Fatalf("expected 2 OnFailure callbacks, got %d", len(seen))
	}
	for i, want := range []int{http.StatusServiceUnavailable, http.StatusInternalServerError} {
		var statusErr interface{ HTTPStatusCode() int }
		if !errors.As(seen[i], &statusErr) || statusErr.HTTPStatusCode() != want {
			t.Fatalf("callback[%d] = %v, want HTTPStatusCode %d", i, seen[i], want)
		}
	}

	// Held 401 keeps both errUnauthorizedHeld unwrap and HTTPStatusCode 401.
	heldErr := refresher.holdUnauthorized()
	if !errors.Is(heldErr, errUnauthorizedHeld) {
		t.Fatalf("holdUnauthorized() = %v, want errUnauthorizedHeld", heldErr)
	}
	var status401 interface{ HTTPStatusCode() int }
	if !errors.As(heldErr, &status401) || status401.HTTPStatusCode() != http.StatusUnauthorized {
		t.Fatalf("holdUnauthorized() = %v, want HTTPStatusCode 401", heldErr)
	}
}
