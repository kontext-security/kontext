package cedarpolicy

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kontext-security/kontext/internal/cedareval"
)

func TestReportAfterActivation(t *testing.T) {
	d := testDeployment(t, cedareval.RolloutModeEnforce)
	id := d.EvaluationPrincipal.EntityID
	path := filepath.Join(t.TempDir(), "policy.json")
	cache := NewCache(path, 0)
	var events []string
	rev := "35"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("Authorization") != "Bearer personal" {
			t.Error("wrong credential")
		}
		if q.Method == "GET" {
			w.Header().Set("ETag", `"`+d.DeploymentIdentity+`"`)
			w.Header().Set("X-Kontext-Policy-Revision", rev)
			w.Header().Set("X-Kontext-Policy-Artifact-Digest", d.PolicySet.SourceHash)
			if q.Header.Get("If-None-Match") != "" {
				w.WriteHeader(304)
				return
			}
			_ = json.NewEncoder(w).Encode(d)
			return
		}
		if q.Method != "POST" || q.URL.Path != "/api/v1/installations/"+id+"/policy/acknowledgements" || q.Header.Get("Content-Type") != "application/json" {
			t.Error("wrong destination")
		}
		disk := NewCache(path, 0)
		if err := disk.Load(); err != nil || disk.ConditionalIdentity() != d.DeploymentIdentity || cache.ConditionalIdentity() != d.DeploymentIdentity {
			t.Error("report before activation")
		}
		data, _ := io.ReadAll(q.Body)
		events = append(events, string(data))
		if len(events) == 1 {
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(204)
	}))
	defer server.Close()
	client, err := NewClient(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	r := Refresher{ClaimsAuthority: DeploymentClaimsEnforce, Client: client, Cache: cache, TokenSource: func(context.Context) (string, error) { return "personal", nil }, InstallationID: id, Now: func() time.Time { return now }}
	refresh := func() {
		t.Helper()
		if err := r.Refresh(t.Context()); err != nil || cache.Current().Status.Stale {
			t.Fatalf("refresh: %v", err)
		}
	}
	refresh()
	if len(events) != 1 || r.reportFailure == "" {
		t.Fatal("failed report did not surface independently")
	}
	now = now.Add(time.Minute)
	refresh()
	refresh()
	if len(events) != 2 || events[0] != events[1] || r.reportFailure != "" {
		t.Fatal("304 must retry the exact event once")
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(events[0]), &obj); err != nil || len(obj) != 6 || obj["revision"] != float64(35) || obj["artifactDigest"] != d.PolicySet.SourceHash || obj["effectiveMode"] != "enforce" || obj["contract"] != float64(2) || obj["eventId"] == nil || obj["appliedAt"] != now.Add(-time.Minute).Format(time.RFC3339Nano) {
		t.Fatalf("wrong event: %v", obj)
	}
	rev = "36"
	refresh()
	now = now.Add(24 * time.Hour)
	refresh()
	if len(events) != 4 || events[2] == events[3] || !strings.Contains(events[2], `"revision":36`) {
		t.Fatal("missing fresh evidence")
	}
}

func TestReportUsesLocalAuthorityOnActivationAndRevalidation(t *testing.T) {
	d := testDeployment(t, cedareval.RolloutModeEnforce)
	var events []applicationReport
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.Method == http.MethodGet {
			w.Header().Set("ETag", `"`+d.DeploymentIdentity+`"`)
			w.Header().Set("X-Kontext-Policy-Revision", "7")
			w.Header().Set("X-Kontext-Policy-Artifact-Digest", d.PolicySet.SourceHash)
			if q.Header.Get("If-None-Match") != "" {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			_ = json.NewEncoder(w).Encode(d)
			return
		}
		var event applicationReport
		if err := json.NewDecoder(q.Body).Decode(&event); err != nil {
			t.Error(err)
		}
		events = append(events, event)
		if event.EffectiveMode != d.RolloutMode {
			w.WriteHeader(http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	client, err := NewClient(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	r := Refresher{Client: client, Cache: NewCache("", 0), InstallationID: d.EvaluationPrincipal.EntityID,
		TokenSource: func(context.Context) (string, error) { return "personal", nil }}
	observe := func(Snapshot) bool { return false }
	for _, authority := range []func(Snapshot) bool{observe, observe, DeploymentClaimsEnforce, observe} {
		r.ClaimsAuthority = authority
		if err := r.Refresh(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if len(events) != 3 || events[0].EffectiveMode != cedareval.RolloutModeObserve ||
		events[1].EffectiveMode != cedareval.RolloutModeEnforce || events[2].EffectiveMode != cedareval.RolloutModeObserve ||
		events[1].EventID == events[2].EventID || r.reportFailure == "" {
		t.Fatalf("unexpected local authority reports: %+v, failure %q", events, r.reportFailure)
	}
}

func TestNoReportWithoutVerifiedActivation(t *testing.T) {
	for _, fault := range []string{"no revision", "negative", "overflow", "duplicate", "digest", "principal", "parse", "persistence", "redirect", "disabled"} {
		t.Run(fault, func(t *testing.T) {
			d := testDeployment(t, cedareval.RolloutModeObserve)
			id := d.EvaluationPrincipal.EntityID
			path := filepath.Join(t.TempDir(), "policy")
			switch fault {
			case "persistence":
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			case "principal":
				id = testInstallationID
			case "parse":
				d.PolicySet.Source = "invalid"
				d.PolicySet.SourceHash = cedareval.ComputePolicyHash(d.PolicySet.Source)
				d.DeploymentIdentity = testDeploymentIdentity(t, d)
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
				if q.Method != "GET" || q.URL.Path == "/redirect" {
					t.Error("unverified report or followed redirect")
					w.WriteHeader(400)
					return
				}
				rev := "1"
				switch fault {
				case "no revision":
					rev = ""
				case "negative":
					rev = "-1"
				case "overflow":
					rev = "2147483648"
				case "duplicate":
					w.Header().Add("X-Kontext-Policy-Revision", "2")
				case "redirect":
					http.Redirect(w, q, "/redirect", 307)
					return
				case "disabled":
					_, _ = io.WriteString(w, `{"state":"disabled","rolloutMode":"disabled","responseVersion":2,"requestContractVersion":2}`)
					return
				}
				w.Header().Add("X-Kontext-Policy-Revision", rev)
				digest := d.PolicySet.SourceHash
				if fault == "digest" {
					digest = strings.Repeat("a", 64)
				}
				w.Header().Set("X-Kontext-Policy-Artifact-Digest", digest)
				w.Header().Set("ETag", `"`+d.DeploymentIdentity+`"`)
				_ = json.NewEncoder(w).Encode(d)
			}))
			defer server.Close()
			client, err := NewClient(server.URL, server.Client())
			if err != nil {
				t.Fatal(err)
			}
			r := Refresher{Client: client, Cache: NewCache(path, 0), TokenSource: func(context.Context) (string, error) { return "personal", nil }, InstallationID: id}
			err = r.Refresh(t.Context())
			if fault == "persistence" || fault == "redirect" {
				if err == nil {
					t.Fatal("expected failure")
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if r.report != nil {
				t.Fatal("unexpected report")
			}
		})
	}
}

func TestIneligibleKeyAndReenrolment(t *testing.T) {
	d := testDeployment(t, cedareval.RolloutModeObserve)
	id := d.EvaluationPrincipal.EntityID
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.Method == "GET" {
			w.Header().Set("ETag", `"`+d.DeploymentIdentity+`"`)
			w.Header().Set("X-Kontext-Policy-Revision", "7")
			w.Header().Set("X-Kontext-Policy-Artifact-Digest", d.PolicySet.SourceHash)
			if q.Header.Get("If-None-Match") != "" {
				w.WriteHeader(304)
				return
			}
			_ = json.NewEncoder(w).Encode(d)
			return
		}
		calls++
		if q.Header.Get("Authorization") == "Bearer workspace" {
			w.WriteHeader(404)
			return
		}
		w.WriteHeader(204)
	}))
	defer server.Close()
	client, err := NewClient(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	key := "workspace"
	r := Refresher{Client: client, Cache: NewCache("", 0), InstallationID: id,
		TokenSource: func(context.Context) (string, error) { return key, nil }}
	for _, token := range []string{"workspace", "workspace", "personal"} {
		key = token
		if err := r.Refresh(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 2 || r.report == nil || !r.report.delivered || r.reportFailure != "" {
		t.Fatalf("reports after re-enrolment: %d", calls)
	}
}
