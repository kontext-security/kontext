package endpointconfig

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestRefresherOnFailureReportsHTTPStatusAndPreservesAuthorityError(t *testing.T) {
	status := http.StatusUnauthorized
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
	}))
	t.Cleanup(server.Close)

	client, err := NewClient(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	var seen []error
	refresher := Refresher{
		Client:         client,
		Cache:          NewCache(filepath.Join(t.TempDir(), "config.json")),
		TokenSource:    func(context.Context) (string, error) { return "test-token", nil },
		InstallationID: "ins_0123456789abcdefghijklmnopqrstuv",
		OnFailure:      func(err error) { seen = append(seen, err) },
	}

	if err := refresher.Refresh(context.Background()); !errors.Is(err, ErrAuthorityRejected) {
		t.Fatalf("expected ErrAuthorityRejected on 401, got %v", err)
	}

	status = http.StatusBadGateway
	if err := refresher.Refresh(context.Background()); err == nil {
		t.Fatal("expected 502 refresh to fail")
	}

	if len(seen) != 2 {
		t.Fatalf("expected 2 OnFailure callbacks, got %d", len(seen))
	}
	if !errors.Is(seen[0], ErrAuthorityRejected) {
		t.Fatalf("callback[0] lost ErrAuthorityRejected unwrap: %v", seen[0])
	}
	for i, want := range []int{http.StatusUnauthorized, http.StatusBadGateway} {
		var statusErr interface{ HTTPStatusCode() int }
		if !errors.As(seen[i], &statusErr) || statusErr.HTTPStatusCode() != want {
			t.Fatalf("callback[%d] = %v, want HTTPStatusCode %d", i, seen[i], want)
		}
	}
}
