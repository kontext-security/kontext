package managedstream

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/kontext-security/kontext/internal/agentinventory"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kontext-security/kontext/internal/guard/risk"
	"github.com/kontext-security/kontext/internal/guard/riskclassifier"
	"github.com/kontext-security/kontext/internal/guard/stepsafety"
	"github.com/kontext-security/kontext/internal/guard/store/sqlite"
)

func TestDefaultTimeoutFromEnv(t *testing.T) {
	t.Setenv(envTimeout, "")
	if got := DefaultTimeoutFromEnv(); got != 30*time.Second {
		t.Fatalf("DefaultTimeoutFromEnv() = %s, want 30s", got)
	}

	t.Setenv(envTimeout, "45s")
	if got := DefaultTimeoutFromEnv(); got != 45*time.Second {
		t.Fatalf("DefaultTimeoutFromEnv(valid) = %s, want 45s", got)
	}

	t.Setenv(envTimeout, "garbage")
	if got := DefaultTimeoutFromEnv(); got != DefaultTimeout {
		t.Fatalf("DefaultTimeoutFromEnv(invalid) = %s, want %s", got, DefaultTimeout)
	}
}

func TestFlushPostsLedgerBatchWithInstallationIdentity(t *testing.T) {
	store, dbPath := testStore(t)
	saveTestDecision(t, store, "session-1", "toolu_1")

	var got Payload
	server := capturePayloadServer(t, &got)
	t.Cleanup(server.Close)

	statePath := filepath.Join(t.TempDir(), "stream-state.json")
	if err := Flush(context.Background(), Options{
		DBPath:         dbPath,
		StatePath:      statePath,
		CloudURL:       server.URL,
		InstallationID: "ins_0123456789abcdefghijklmnopqrstuv",
		InstallToken:   "test-install-token",
		DeviceLabel:    "test-mac",
		UserEmail:      " user@example.com ",
		HTTPClient:     server.Client(),
	}); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}

	if got.SchemaVersion != SchemaVersion {
		t.Fatalf("schema_version = %q, want %q", got.SchemaVersion, SchemaVersion)
	}
	if got.InstallationID != "ins_0123456789abcdefghijklmnopqrstuv" {
		t.Fatalf("installation_id = %q", got.InstallationID)
	}
	if got.Device == nil || got.Device.Label != "test-mac" {
		t.Fatalf("device = %+v", got.Device)
	}
	if got.Device.UserEmail != "user@example.com" {
		t.Fatalf("device user_email = %q, want trimmed user@example.com", got.Device.UserEmail)
	}
	if len(got.Sessions) != 1 || len(got.Actions) != 2 || len(got.Receipts) != 2 {
		t.Fatalf("batch counts = sessions %d actions %d receipts %d", len(got.Sessions), len(got.Actions), len(got.Receipts))
	}
	// Actions come ordered by update time, then id; both events of one
	// decision can share a clock tick, so they are looked up by type.
	byType := map[any]map[string]any{}
	for _, action := range got.Actions {
		byType[action["canonical_event_type"]] = action
	}
	if byType["request.proposed"] == nil || byType["request.decided"] == nil ||
		byType["request.decided"]["decision_result"] != "allow" {
		t.Fatalf("actions = %+v, want proposed and decided ledger events", got.Actions)
	}

	state, err := LoadState(statePath)
	if err != nil {
		t.Fatalf("LoadState() error = %v", err)
	}
	if state.UpdatedAfter == nil {
		t.Fatal("updated_after was not persisted")
	}
	if state.LastHeartbeatAttemptAt == "" || state.LastHeartbeatAt == "" {
		t.Fatalf("heartbeat state = %+v, want ledger success to count as heartbeat", state)
	}
}

func TestFlushUploadsAppendOnlyRiskTypeAnnotations(t *testing.T) {
	store, dbPath := testStore(t)
	saveTestDecision(t, store, "session-1", "toolu_types")
	var actionID string
	actions, err := store.AuthorizationActions(context.Background(), sqlite.LedgerExportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range actions {
		if action["tool_use_id"] == "toolu_types" && action["canonical_event_type"] == "request.decided" {
			actionID, _ = action["id"].(string)
		}
	}
	if actionID == "" {
		t.Fatal("decided action not found")
	}
	ageTestActionCursor(t, dbPath, actionID)
	model, err := riskclassifier.LoadRiskTypeSVM()
	if err != nil {
		t.Fatal(err)
	}
	if _, inserted, err := store.SaveRiskTypeAnnotation(context.Background(), riskclassifier.RiskTypeRecord{
		ActionID:    actionID,
		SessionID:   "session-1",
		ToolUseID:   "toolu_types",
		CommandHash: "redacted-command-hash",
		InputKind:   riskclassifier.RiskTypeInputStoredRedactedCommand,
		Verdict:     model.Classify("launchctl load ~/Library/LaunchAgents/example.plist"),
	}); err != nil || !inserted {
		t.Fatalf("save risk type = inserted %v, err %v", inserted, err)
	}
	assertRiskTypeEligibleBeforeFlush(t, store, actionID)

	var got Payload
	server := capturePayloadServer(t, &got)
	t.Cleanup(server.Close)
	statePath := filepath.Join(t.TempDir(), "stream-state.json")
	if err := Flush(context.Background(), Options{
		DBPath:         dbPath,
		StatePath:      statePath,
		CloudURL:       server.URL,
		InstallationID: "ins_0123456789abcdefghijklmnopqrstuv",
		InstallToken:   "test-install-token",
		HTTPClient:     server.Client(),
	}); err != nil {
		t.Fatal(err)
	}
	state, err := LoadState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.RiskTypeAnnotations) != 1 {
		t.Fatalf("uploaded risk-type annotations = %d; state = %+v", len(got.RiskTypeAnnotations), state)
	}
	annotation := got.RiskTypeAnnotations[0]
	if annotation.ActionID != actionID || annotation.Verdict.SchemaVersion != riskclassifier.RiskTypeAnnotationSchema {
		t.Fatalf("uploaded annotation = %+v", annotation)
	}
	if state.RiskTypeCreatedAfter == nil {
		t.Fatal("risk-type upload cursor was not persisted")
	}
}

func TestFlushUploadsRiskTypeAnnotationAfterReferencedAction(t *testing.T) {
	store, dbPath := testStore(t)
	saveTestDecision(t, store, "session-1", "toolu_ordered_types")
	actions, err := store.AuthorizationActions(context.Background(), sqlite.LedgerExportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var actionID string
	for _, action := range actions {
		if action["tool_use_id"] == "toolu_ordered_types" && action["canonical_event_type"] == "request.decided" {
			actionID, _ = action["id"].(string)
		}
	}
	if actionID == "" {
		t.Fatal("decided action not found")
	}
	ageTestActionCursor(t, dbPath, actionID)
	model, err := riskclassifier.LoadRiskTypeSVM()
	if err != nil {
		t.Fatal(err)
	}
	if _, inserted, err := store.SaveRiskTypeAnnotation(context.Background(), riskclassifier.RiskTypeRecord{
		ActionID:    actionID,
		SessionID:   "session-1",
		ToolUseID:   "toolu_ordered_types",
		CommandHash: "redacted-command-hash",
		InputKind:   riskclassifier.RiskTypeInputStoredRedactedCommand,
		Verdict:     model.Classify("launchctl load ~/Library/LaunchAgents/example.plist"),
	}); err != nil || !inserted {
		t.Fatalf("save risk type = inserted %v, err %v", inserted, err)
	}
	assertRiskTypeEligibleBeforeFlush(t, store, actionID)

	knownActions := map[string]bool{}
	var actionPost, annotationPost int
	posts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		posts++
		var payload Payload
		if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
			t.Errorf("decode payload: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		for _, action := range payload.Actions {
			id, _ := action["id"].(string)
			knownActions[id] = true
			if id == actionID {
				actionPost = posts
			}
		}
		for _, annotation := range payload.RiskTypeAnnotations {
			if !knownActions[annotation.ActionID] {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if annotation.ActionID == actionID {
				annotationPost = posts
			}
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(server.Close)

	if err := Flush(context.Background(), Options{
		DBPath:         dbPath,
		StatePath:      filepath.Join(t.TempDir(), "stream-state.json"),
		CloudURL:       server.URL,
		InstallationID: "ins_0123456789abcdefghijklmnopqrstuv",
		InstallToken:   "test-install-token",
		BatchLimit:     1,
		HTTPClient:     server.Client(),
	}); err != nil {
		t.Fatal(err)
	}
	if actionPost == 0 || annotationPost <= actionPost {
		t.Fatalf("action/annotation posts = %d/%d, want annotation after its accepted action", actionPost, annotationPost)
	}
}

// Annotations become eligible as the lagged action cursor passes their
// actions, which need not follow created_at order. Call a stamps its
// annotations on a whole second and b half a second later, but b's action
// commits after the first flush's lag boundary, so b uploads one flush after
// a. RFC3339Nano trims trailing zeros, which puts "…:20.5Z" before "…:20Z" as
// text.
func TestFlushUploadsSameSecondAnnotationsThatBecomeEligibleLater(t *testing.T) {
	store, dbPath := testStore(t)
	ctx := context.Background()
	model, err := riskclassifier.LoadRiskTypeSVM()
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	second := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	for _, call := range []struct {
		toolUseID          string
		committed, stamped time.Duration
	}{
		{"toolu_a", -100 * time.Millisecond, 0},
		{"toolu_b", 200 * time.Millisecond, 500 * time.Millisecond},
	} {
		saveTestDecision(t, store, "session-1", call.toolUseID)
		committed := second.Add(call.committed)
		if _, err := db.Exec(`update authorization_actions set updated_at = ?, updated_at_cursor_key = ? where tool_use_id = ?`,
			committed.Format(time.RFC3339Nano), committed.Format("2006-01-02T15:04:05.000000000Z07:00"), call.toolUseID); err != nil {
			t.Fatal(err)
		}
		actions, err := store.AuthorizationActions(ctx, sqlite.LedgerExportOptions{})
		if err != nil {
			t.Fatal(err)
		}
		var actionID string
		for _, action := range actions {
			if action["tool_use_id"] == call.toolUseID && action["canonical_event_type"] == "request.decided" {
				actionID, _ = action["id"].(string)
			}
		}
		stamped := second.Add(call.stamped)
		if _, err := store.SaveStepSafetyVerdict(ctx, sqlite.StepSafetyRecord{
			ActionID:       actionID,
			SessionID:      "session-1",
			ToolUseID:      call.toolUseID,
			ToolName:       "Read",
			ShadowDecision: stepsafety.DecisionSafe,
			ModelVersion:   stepsafety.ModelVersion,
			CreatedAt:      stamped,
		}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := store.SaveRiskTypeAnnotation(ctx, riskclassifier.RiskTypeRecord{
			ActionID:    actionID,
			SessionID:   "session-1",
			ToolUseID:   call.toolUseID,
			CommandHash: "redacted-command-hash",
			InputKind:   riskclassifier.RiskTypeInputStoredRedactedCommand,
			Verdict:     model.Classify("launchctl load ~/Library/LaunchAgents/example.plist"),
			CreatedAt:   stamped,
		}); err != nil {
			t.Fatal(err)
		}
	}

	uploaded := map[string]bool{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		var payload Payload
		if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
			t.Errorf("decode payload: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		for _, annotation := range payload.MerlinAnnotations {
			uploaded["merlin "+annotation.ToolUseID] = true
		}
		for _, annotation := range payload.RiskTypeAnnotations {
			uploaded["risk type "+annotation.ToolUseID] = true
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(server.Close)
	opts := Options{
		DBPath:         dbPath,
		StatePath:      filepath.Join(t.TempDir(), "stream-state.json"),
		CloudURL:       server.URL,
		InstallationID: "ins_0123456789abcdefghijklmnopqrstuv",
		InstallToken:   "test-install-token",
		HTTPClient:     server.Client(),
	}
	// The lag boundary falls between the two actions: only a is eligible.
	opts.Now = func() time.Time { return second.Add(cursorSafetyLag + 100*time.Millisecond) }
	if err := Flush(ctx, opts); err != nil {
		t.Fatal(err)
	}
	if want := map[string]bool{"merlin toolu_a": true, "risk type toolu_a": true}; !maps.Equal(uploaded, want) {
		t.Fatalf("first flush uploaded %v, want %v", uploaded, want)
	}
	opts.Now = func() time.Time { return second.Add(cursorSafetyLag + 10*time.Second) }
	if err := Flush(ctx, opts); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"merlin toolu_b", "risk type toolu_b"} {
		if !uploaded[key] {
			t.Errorf("%s annotation never uploaded; uploaded %v", key, uploaded)
		}
	}
}

func ageTestActionCursor(t *testing.T, dbPath, actionID string) {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	old := time.Now().Add(-time.Minute).UTC()
	oldCursor := old.Format("2006-01-02T15:04:05.000000000Z07:00")
	if _, err := db.Exec(`update authorization_actions set updated_at = ?, updated_at_cursor_key = ? where id = ?`, old.Format(time.RFC3339Nano), oldCursor, actionID); err != nil {
		t.Fatal(err)
	}
}

func assertRiskTypeEligibleBeforeFlush(t *testing.T, store *sqlite.Store, actionID string) {
	t.Helper()
	through := time.Now().Add(-cursorSafetyLag)
	annotations, _, err := store.RiskTypeAnnotations(context.Background(), sqlite.RiskTypeAnnotationExportOptions{
		ActionUpdatedThrough: &through,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(annotations) != 1 || annotations[0].ActionID != actionID {
		t.Fatalf("eligible pre-flush annotations = %+v", annotations)
	}
}

func TestFlushOmitsBlankDeviceLabel(t *testing.T) {
	store, dbPath := testStore(t)
	saveTestDecision(t, store, "session-1", "toolu_1")

	var got Payload
	server := capturePayloadServer(t, &got)
	t.Cleanup(server.Close)

	if err := Flush(context.Background(), Options{
		DBPath:         dbPath,
		StatePath:      filepath.Join(t.TempDir(), "stream-state.json"),
		CloudURL:       server.URL,
		InstallationID: "ins_0123456789abcdefghijklmnopqrstuv",
		InstallToken:   "test-install-token",
		DeviceLabel:    " \t\n ",
		UserEmail:      " \t\n ",
		HTTPClient:     server.Client(),
	}); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}

	if got.Device != nil {
		t.Fatalf("device = %+v, want omitted", got.Device)
	}
}

func TestFlushEmitsDeviceForUserEmailAlone(t *testing.T) {
	store, dbPath := testStore(t)
	saveTestDecision(t, store, "session-1", "toolu_1")

	var got Payload
	server := capturePayloadServer(t, &got)
	t.Cleanup(server.Close)

	if err := Flush(context.Background(), Options{
		DBPath:         dbPath,
		StatePath:      filepath.Join(t.TempDir(), "stream-state.json"),
		CloudURL:       server.URL,
		InstallationID: "ins_0123456789abcdefghijklmnopqrstuv",
		InstallToken:   "test-install-token",
		UserEmail:      "user@example.com",
		HTTPClient:     server.Client(),
	}); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}

	if got.Device == nil || got.Device.UserEmail != "user@example.com" || got.Device.Label != "" {
		t.Fatalf("device = %+v, want user_email only", got.Device)
	}
}

func TestFlushResolvesDeploymentVersionPerFlush(t *testing.T) {
	store, dbPath := testStore(t)
	saveTestDecision(t, store, "session-1", "toolu_1")

	var got Payload
	server := capturePayloadServer(t, &got)
	t.Cleanup(server.Close)

	version := "  0.2.0  "
	flushOpts := func() Options {
		return Options{
			DBPath:            dbPath,
			StatePath:         filepath.Join(t.TempDir(), "stream-state.json"),
			CloudURL:          server.URL,
			InstallationID:    "ins_0123456789abcdefghijklmnopqrstuv",
			InstallToken:      "test-install-token",
			DeploymentVersion: func() string { return version },
			CLIVersion:        "1.5.2",
			HTTPClient:        server.Client(),
		}
	}

	if err := Flush(context.Background(), flushOpts()); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}
	if got.Device == nil || got.Device.DeploymentVersion != "0.2.0" {
		t.Fatalf("device = %+v, want deployment_version 0.2.0", got.Device)
	}
	if got.Device.CLIVersion != "1.5.2" {
		t.Fatalf("cli_version = %q, want running binary 1.5.2", got.Device.CLIVersion)
	}

	// A later flush reflects a marker change (e.g. in-place upgrade) without
	// rebuilding the daemon's options. Fresh state path re-posts the decision.
	version = "0.3.0"
	if err := Flush(context.Background(), flushOpts()); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}
	if got.Device == nil || got.Device.DeploymentVersion != "0.3.0" {
		t.Fatalf("device = %+v, want deployment_version 0.3.0", got.Device)
	}
	if got.Device.CLIVersion != "1.5.2" {
		t.Fatalf("cli_version = %q, marker change must not change the running binary version", got.Device.CLIVersion)
	}
}

func TestFlushReportsHooksFactPerFlush(t *testing.T) {
	store, dbPath := testStore(t)
	saveTestDecision(t, store, "session-1", "toolu_1")

	var got Payload
	server := capturePayloadServer(t, &got)
	t.Cleanup(server.Close)

	fact := HooksFact{Present: true}
	known := true
	flushOpts := func() Options {
		return Options{
			DBPath:         dbPath,
			StatePath:      filepath.Join(t.TempDir(), "stream-state.json"),
			CloudURL:       server.URL,
			InstallationID: "ins_0123456789abcdefghijklmnopqrstuv",
			InstallToken:   "test-install-token",
			HooksFact:      func() (HooksFact, bool) { return fact, known },
			HTTPClient:     server.Client(),
		}
	}

	if err := Flush(context.Background(), flushOpts()); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}
	if got.Device == nil || got.Device.HooksPresent == nil || !*got.Device.HooksPresent {
		t.Fatalf("device = %+v, want hooks_present true", got.Device)
	}
	if got.Device.DisabledAllHooks == nil || *got.Device.DisabledAllHooks {
		t.Fatalf("device = %+v, want disabled_all_hooks false", got.Device)
	}

	// A drop-in deleted under the running daemon flips the fact on the next
	// flush, without rebuilding the daemon's options.
	fact = HooksFact{Present: false}
	if err := Flush(context.Background(), flushOpts()); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}
	if got.Device == nil || got.Device.HooksPresent == nil || *got.Device.HooksPresent {
		t.Fatalf("device = %+v, want hooks_present false", got.Device)
	}

	// An undetermined state omits the fields entirely: the hosted side must
	// read "unknown", never "missing". Reset the capture first — decoding a
	// payload without a device key would otherwise keep the previous one.
	known = false
	got = Payload{}
	if err := Flush(context.Background(), flushOpts()); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}
	if got.Device != nil {
		t.Fatalf("device = %+v, want omitted when hooks state is unknown", got.Device)
	}
}

func TestFlushReportsDeviceKeyPerFlush(t *testing.T) {
	_, dbPath := testStore(t)

	var got Payload
	server := capturePayloadServer(t, &got)
	t.Cleanup(server.Close)

	// Starts unresolved, as it does on a real boot when the workspace ping
	// races login-time networking; a later flush picks the key up without
	// rebuilding the daemon's options.
	deviceKey := ""
	flushOpts := func() Options {
		return Options{
			DBPath:         dbPath,
			StatePath:      filepath.Join(t.TempDir(), "stream-state.json"),
			CloudURL:       server.URL,
			InstallationID: "ins_0123456789abcdefghijklmnopqrstuv",
			InstallToken:   "test-install-token",
			DeviceKey:      func() string { return deviceKey },
			HTTPClient:     server.Client(),
		}
	}

	// Empty ledger: this flush is a heartbeat, which must omit the whole
	// device envelope while the key is still unknown and nothing else is set.
	if err := Flush(context.Background(), flushOpts()); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}
	if got.Device != nil {
		t.Fatalf("device = %+v, want omitted while the key is unresolved", got.Device)
	}

	deviceKey = " dk_r9NpM1vh94fxqPIcsnx6DalBNVfubPTNYHUBLGUoUcc "
	got = Payload{}
	if err := Flush(context.Background(), flushOpts()); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}
	if got.Device == nil || got.Device.DeviceKey != "dk_r9NpM1vh94fxqPIcsnx6DalBNVfubPTNYHUBLGUoUcc" {
		t.Fatalf("device = %+v, want trimmed device_key on the heartbeat", got.Device)
	}
}

func TestFlushReportsClaudeAccountPerFlush(t *testing.T) {
	_, dbPath := testStore(t)

	var got Payload
	server := capturePayloadServer(t, &got)
	t.Cleanup(server.Close)

	// Starts unknown, as on a laptop whose user has not signed in to Claude
	// yet. A later flush picks the account up without a daemon restart.
	account := ""
	flushOpts := func() Options {
		return Options{
			DBPath:          dbPath,
			StatePath:       filepath.Join(t.TempDir(), "stream-state.json"),
			CloudURL:        server.URL,
			InstallationID:  "ins_0123456789abcdefghijklmnopqrstuv",
			InstallToken:    "test-install-token",
			ClaudeAccountID: func() string { return account },
			HTTPClient:      server.Client(),
		}
	}

	if err := Flush(context.Background(), flushOpts()); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}
	if got.Device != nil {
		t.Fatalf("device = %+v, want omitted while the account is unknown", got.Device)
	}

	account = " 0f8fad5b-d9cb-469f-a165-70867728950e "
	got = Payload{}
	if err := Flush(context.Background(), flushOpts()); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}
	if got.Device == nil || got.Device.ClaudeAccountID != "0f8fad5b-d9cb-469f-a165-70867728950e" {
		t.Fatalf("device = %+v, want the trimmed claude_account_id on the heartbeat", got.Device)
	}
}

func TestFlushDoesNotAdvanceCursorWhenHostedBackendFails(t *testing.T) {
	store, dbPath := testStore(t)
	saveTestDecision(t, store, "session-1", "toolu_1")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(server.Close)

	statePath := filepath.Join(t.TempDir(), "stream-state.json")
	if err := Flush(context.Background(), Options{
		DBPath:         dbPath,
		StatePath:      statePath,
		CloudURL:       server.URL,
		InstallationID: "ins_0123456789abcdefghijklmnopqrstuv",
		InstallToken:   "test-install-token",
		HTTPClient:     server.Client(),
	}); err == nil {
		t.Fatal("Flush() error = nil, want hosted failure")
	}

	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatalf("state file error = %v, want not exist", err)
	}
}

func TestFlushCapsBatchLimitBeforePosting(t *testing.T) {
	store, dbPath := testStore(t)
	for i := 0; i < 80; i++ {
		saveTestDecision(t, store, fmt.Sprintf("session-%03d", i), fmt.Sprintf("toolu_%03d", i))
	}

	var got Payload
	server := capturePayloadServer(t, &got)
	t.Cleanup(server.Close)

	if err := Flush(context.Background(), Options{
		DBPath:         dbPath,
		StatePath:      filepath.Join(t.TempDir(), "stream-state.json"),
		CloudURL:       server.URL,
		InstallationID: "ins_0123456789abcdefghijklmnopqrstuv",
		InstallToken:   "test-install-token",
		BatchLimit:     1000,
		HTTPClient:     server.Client(),
	}); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}

	if len(got.Actions) > DefaultBatchLimit {
		t.Fatalf("posted %d actions, want at most %d", len(got.Actions), DefaultBatchLimit)
	}
}

func TestFlushDrainsBacklogInOneCall(t *testing.T) {
	store, dbPath := testStore(t)
	// 5 decisions -> 10 action rows; with a batch limit of 4 the backlog
	// needs 3 posts. One Flush call must ship all of them, not one per tick.
	for i := 0; i < 5; i++ {
		saveTestDecision(t, store, fmt.Sprintf("session-%03d", i), fmt.Sprintf("toolu_%03d", i))
	}

	var mu sync.Mutex
	var posts int
	shipped := map[string]bool{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload Payload
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode payload: %v", err)
		}
		mu.Lock()
		posts++
		for _, action := range payload.Actions {
			if id, ok := action["id"].(string); ok {
				shipped[id] = true
			}
		}
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(server.Close)

	if err := Flush(context.Background(), Options{
		DBPath:         dbPath,
		StatePath:      filepath.Join(t.TempDir(), "stream-state.json"),
		CloudURL:       server.URL,
		InstallationID: "ins_0123456789abcdefghijklmnopqrstuv",
		InstallToken:   "test-install-token",
		BatchLimit:     4,
		HTTPClient:     server.Client(),
	}); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	// Batches may overlap (receipt-chain continuity pulls referenced actions
	// into a page), so assert distinct coverage rather than summed counts.
	if len(shipped) != 10 {
		t.Fatalf("shipped %d distinct actions in one Flush, want the whole backlog (10)", len(shipped))
	}
	if posts != 3 {
		t.Fatalf("posts = %d, want 3 cursor pages of at most 4 actions", posts)
	}
}

func TestFlushReexportsRowsThatCommitAfterCursorAdvance(t *testing.T) {
	store, dbPath := testStore(t)
	saveTestDecision(t, store, "session-1", "toolu_1")

	var mu sync.Mutex
	shippedToolUseIDs := map[string]bool{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload Payload
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode payload: %v", err)
		}
		mu.Lock()
		for _, action := range payload.Actions {
			if id, ok := action["tool_use_id"].(string); ok {
				shippedToolUseIDs[id] = true
			}
		}
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(server.Close)

	statePath := filepath.Join(t.TempDir(), "stream-state.json")
	flush := func() {
		t.Helper()
		if err := Flush(context.Background(), Options{
			DBPath:         dbPath,
			StatePath:      statePath,
			CloudURL:       server.URL,
			InstallationID: "ins_0123456789abcdefghijklmnopqrstuv",
			InstallToken:   "test-install-token",
			HTTPClient:     server.Client(),
		}); err != nil {
			t.Fatalf("Flush() error = %v", err)
		}
	}

	flush()

	// Simulate the concurrency race: a hook write captures its timestamp
	// before the flush above reads the queue, but only COMMITs afterwards.
	// Its cursor key then sorts BEFORE the cursor the flush persisted.
	saveTestDecision(t, store, "session-1", "toolu_late")
	backdated := time.Now().UTC().Add(-5 * time.Second).Format("2006-01-02T15:04:05.000000000Z07:00")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	if _, err := db.Exec(
		`update authorization_actions set updated_at_cursor_key = ? where tool_use_id = 'toolu_late'`,
		backdated,
	); err != nil {
		t.Fatalf("backdate cursor key: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close db: %v", err)
	}

	flush()

	mu.Lock()
	defer mu.Unlock()
	if !shippedToolUseIDs["toolu_late"] {
		t.Fatal("late-committed row was never exported: strict cursor skipped it")
	}
}

func TestCursorAdvancesIsMonotonic(t *testing.T) {
	base := time.Date(2026, 7, 3, 12, 0, 0, 0, time.UTC)
	persisted := State{UpdatedAfter: &base, ActionID: "act_b"}

	if cursorAdvances(persisted, base.Add(-time.Second), "act_z") {
		t.Fatal("cursor must not regress behind the persisted timestamp (poison-row skip would be undone)")
	}
	if cursorAdvances(persisted, base, "act_a") {
		t.Fatal("cursor must not regress behind the persisted id tiebreak")
	}
	if !cursorAdvances(persisted, base, "act_c") {
		t.Fatal("same timestamp with a later id must advance")
	}
	if !cursorAdvances(persisted, base.Add(time.Second), "") {
		t.Fatal("later timestamp must advance")
	}
	if !cursorAdvances(State{}, base, "act_a") {
		t.Fatal("empty state must always advance")
	}
}

// An annotation uploads once the persisted action cursor passes its action,
// and that cursor is clamped to now-lag when the actions page posts, one post
// before the annotation pages. z's action falls inside the first flush's lag
// window, so z must wait, while y, stamped later for an older action (as an
// enrich run or a slow deferred record worker stamps it), is eligible at once.
// The annotation cursor must not move past z on y's account.
func TestFlushUploadsAnnotationsThatWaitedForTheirAction(t *testing.T) {
	store, dbPath := testStore(t)
	ctx := context.Background()
	model, err := riskclassifier.LoadRiskTypeSVM()
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	t0 := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	for _, call := range []struct {
		toolUseID          string
		committed, stamped time.Duration
	}{
		{"toolu_y", -40 * time.Second, -20 * time.Second},
		{"toolu_z", -29800 * time.Millisecond, -29500 * time.Millisecond},
	} {
		saveTestDecision(t, store, "session-1", call.toolUseID)
		committed := t0.Add(call.committed)
		if _, err := db.Exec(`update authorization_actions set updated_at = ?, updated_at_cursor_key = ? where tool_use_id = ?`,
			committed.Format(time.RFC3339Nano), committed.Format("2006-01-02T15:04:05.000000000Z07:00"), call.toolUseID); err != nil {
			t.Fatal(err)
		}
		actions, err := store.AuthorizationActions(ctx, sqlite.LedgerExportOptions{})
		if err != nil {
			t.Fatal(err)
		}
		var actionID string
		for _, action := range actions {
			if action["tool_use_id"] == call.toolUseID && action["canonical_event_type"] == "request.decided" {
				actionID, _ = action["id"].(string)
			}
		}
		stamped := t0.Add(call.stamped)
		if _, err := store.SaveStepSafetyVerdict(ctx, sqlite.StepSafetyRecord{
			ActionID:       actionID,
			SessionID:      "session-1",
			ToolUseID:      call.toolUseID,
			ToolName:       "Read",
			ShadowDecision: stepsafety.DecisionSafe,
			ModelVersion:   stepsafety.ModelVersion,
			CreatedAt:      stamped,
		}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := store.SaveRiskTypeAnnotation(ctx, riskclassifier.RiskTypeRecord{
			ActionID:    actionID,
			SessionID:   "session-1",
			ToolUseID:   call.toolUseID,
			CommandHash: "redacted-command-hash",
			InputKind:   riskclassifier.RiskTypeInputStoredRedactedCommand,
			Verdict:     model.Classify("launchctl load ~/Library/LaunchAgents/example.plist"),
			CreatedAt:   stamped,
		}); err != nil {
			t.Fatal(err)
		}
	}

	uploaded := map[string]bool{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		var payload Payload
		if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
			t.Errorf("decode payload: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		for _, annotation := range payload.MerlinAnnotations {
			uploaded["merlin "+annotation.ToolUseID] = true
		}
		for _, annotation := range payload.RiskTypeAnnotations {
			uploaded["risk type "+annotation.ToolUseID] = true
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(server.Close)
	opts := Options{
		DBPath:         dbPath,
		StatePath:      filepath.Join(t.TempDir(), "stream-state.json"),
		CloudURL:       server.URL,
		InstallationID: "ins_0123456789abcdefghijklmnopqrstuv",
		InstallToken:   "test-install-token",
		HTTPClient:     server.Client(),
	}
	// The actions page posts at t0, clamping the action cursor to t0-30s, and
	// the annotation pages post a second later.
	pages := 0
	opts.Now = func() time.Time {
		pages++
		if pages == 1 {
			return t0
		}
		return t0.Add(time.Second)
	}
	if err := Flush(ctx, opts); err != nil {
		t.Fatal(err)
	}
	opts.Now = func() time.Time { return t0.Add(20 * time.Second) }
	if err := Flush(ctx, opts); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"merlin toolu_y", "merlin toolu_z", "risk type toolu_y", "risk type toolu_z"} {
		if !uploaded[key] {
			t.Errorf("%s annotation never uploaded; uploaded %v", key, uploaded)
		}
	}
}

func TestFlushRetriesWithSmallerBatchWhenHostedBackendRejectsSize(t *testing.T) {
	store, dbPath := testStore(t)
	for i := 0; i < 4; i++ {
		saveTestDecision(t, store, fmt.Sprintf("session-%03d", i), fmt.Sprintf("toolu_%03d", i))
	}
	// The page sizes asserted below hold only while the export follows write order.
	sequenceTestActionCursors(t, dbPath)

	var actionCounts []int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var got Payload
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Fatalf("Decode() error = %v", err)
		}
		actionCounts = append(actionCounts, len(got.Actions))
		if len(actionCounts) == 1 {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			_, _ = w.Write([]byte(`{"message":"payload too large"}`))
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(server.Close)

	statePath := filepath.Join(t.TempDir(), "stream-state.json")
	if err := Flush(context.Background(), Options{
		DBPath:         dbPath,
		StatePath:      statePath,
		CloudURL:       server.URL,
		InstallationID: "ins_0123456789abcdefghijklmnopqrstuv",
		InstallToken:   "test-install-token",
		BatchLimit:     4,
		HTTPClient:     server.Client(),
	}); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}

	// The first post is rejected (413) and retried at half size; after an
	// accepted retry, later batches grow again while draining the full backlog.
	if len(actionCounts) < 3 {
		t.Fatalf("action counts = %v, want rejected post, smaller retry, and recovered batch", actionCounts)
	}
	if actionCounts[0] <= actionCounts[1] {
		t.Fatalf("action counts = %v, want retry with a smaller batch", actionCounts)
	}
	accepted := 0
	recovered := false
	for _, count := range actionCounts[1:] {
		accepted += count
		if count > actionCounts[1] {
			recovered = true
		}
	}
	// Pages can overlap via receipt-chain continuity, so require at least
	// full coverage of the 8-action backlog.
	if accepted < 8 {
		t.Fatalf("accepted %d actions, want at least the whole backlog (8)", accepted)
	}
	if !recovered {
		t.Fatalf("action counts = %v, want batch limit to recover after smaller retry", actionCounts)
	}
	state, err := LoadState(statePath)
	if err != nil {
		t.Fatalf("LoadState() error = %v", err)
	}
	if state.UpdatedAfter == nil {
		t.Fatal("updated_after was not persisted after smaller retry")
	}
}

// sequenceTestActionCursors gives every action its own cursor key, in write
// order, as a fine-grained clock does. Windows' clock is coarse enough for rows
// written together to share a key, and the export breaks those ties by random
// action ID. A page's receipts can then straddle rows it did not select, and
// LedgerBatch widens the page to keep the receipt range contiguous, so a
// smaller batch limit need not send fewer actions.
func sequenceTestActionCursors(t *testing.T, dbPath string) {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// rowid is write order; it becomes the nanoseconds of the store's fixed-width key.
	base := time.Now().Add(-time.Minute).UTC().Format("2006-01-02T15:04:05")
	if _, err := db.Exec(`update authorization_actions set updated_at_cursor_key = printf('%s.%09dZ', ?, rowid)`, base); err != nil {
		t.Fatal(err)
	}
}

func TestFlushDoesNotRetrySmallerBatchForHostedValidation(t *testing.T) {
	store, dbPath := testStore(t)
	for i := 0; i < 4; i++ {
		saveTestDecision(t, store, fmt.Sprintf("session-%03d", i), fmt.Sprintf("toolu_%03d", i))
	}

	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"message":"organization_id does not match installation"}`))
	}))
	t.Cleanup(server.Close)

	statePath := filepath.Join(t.TempDir(), "stream-state.json")
	err := Flush(context.Background(), Options{
		DBPath:         dbPath,
		StatePath:      statePath,
		CloudURL:       server.URL,
		InstallationID: "ins_0123456789abcdefghijklmnopqrstuv",
		InstallToken:   "test-install-token",
		BatchLimit:     4,
		HTTPClient:     server.Client(),
	})
	if err == nil {
		t.Fatal("Flush() error = nil, want hosted validation failure")
	}
	if requests != 1 {
		t.Fatalf("request count = %d, want 1 terminal attempt", requests)
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatalf("state file error = %v, want not exist", err)
	}
}

func TestFlushReportsHostedValidationBody(t *testing.T) {
	store, dbPath := testStore(t)
	saveTestDecision(t, store, "session-1", "toolu_1")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"message":"authorization_actions must contain no more than 1000 records"}`))
	}))
	t.Cleanup(server.Close)

	err := Flush(context.Background(), Options{
		DBPath:         dbPath,
		StatePath:      filepath.Join(t.TempDir(), "stream-state.json"),
		CloudURL:       server.URL,
		InstallationID: "ins_0123456789abcdefghijklmnopqrstuv",
		InstallToken:   "test-install-token",
		BatchLimit:     1,
		HTTPClient:     server.Client(),
	})
	if err == nil {
		t.Fatal("Flush() error = nil, want hosted validation failure")
	}
	if !strings.Contains(err.Error(), "status 400") ||
		!strings.Contains(err.Error(), "authorization_actions must contain no more than 1000 records") {
		t.Fatalf("Flush() error = %q, want status and response body", err.Error())
	}
}

func TestFlushRedactsHostedValidationBody(t *testing.T) {
	store, dbPath := testStore(t)
	saveTestDecision(t, store, "session-1", "toolu_1")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"api_key":"raw-api-key","client_secret":"raw-client-secret","install_token":"raw-install-token","password":"raw-password","secret":"raw-secret","token":"raw-token","message":"Bearer raw-bearer"}`))
	}))
	t.Cleanup(server.Close)

	err := Flush(context.Background(), Options{
		DBPath:         dbPath,
		StatePath:      filepath.Join(t.TempDir(), "stream-state.json"),
		CloudURL:       server.URL,
		InstallationID: "ins_0123456789abcdefghijklmnopqrstuv",
		InstallToken:   "test-install-token",
		BatchLimit:     1,
		HTTPClient:     server.Client(),
	})
	if err == nil {
		t.Fatal("Flush() error = nil, want hosted validation failure")
	}
	for _, secret := range []string{
		"raw-api-key",
		"raw-client-secret",
		"raw-install-token",
		"raw-password",
		"raw-secret",
		"raw-token",
		"raw-bearer",
	} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("Flush() error = %q, want %q redacted", err.Error(), secret)
		}
	}
	if !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("Flush() error = %q, want hosted body secrets redacted", err.Error())
	}
}

func TestFlushDoesNotAdvanceCursorPastHostedRejectedMinimumBatch(t *testing.T) {
	store, dbPath := testStore(t)
	saveTestDecision(t, store, "session-1", "toolu_1")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"message":"schema validation failed"}`))
	}))
	t.Cleanup(server.Close)

	statePath := filepath.Join(t.TempDir(), "stream-state.json")
	err := Flush(context.Background(), Options{
		DBPath:         dbPath,
		StatePath:      statePath,
		CloudURL:       server.URL,
		InstallationID: "ins_0123456789abcdefghijklmnopqrstuv",
		InstallToken:   "test-install-token",
		BatchLimit:     1,
		HTTPClient:     server.Client(),
	})
	if err == nil {
		t.Fatal("Flush() error = nil, want hosted validation failure")
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatalf("state file error = %v, want not exist", err)
	}
}

func TestFlushDoesNotAdvanceCursorPastHostedTooLargeMinimumBatch(t *testing.T) {
	store, dbPath := testStore(t)
	saveTestDecision(t, store, "session-1", "toolu_1")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		_, _ = w.Write([]byte(`{"message":"payload too large"}`))
	}))
	t.Cleanup(server.Close)

	statePath := filepath.Join(t.TempDir(), "stream-state.json")
	err := Flush(context.Background(), Options{
		DBPath:         dbPath,
		StatePath:      statePath,
		CloudURL:       server.URL,
		InstallationID: "ins_0123456789abcdefghijklmnopqrstuv",
		InstallToken:   "test-install-token",
		BatchLimit:     1,
		HTTPClient:     server.Client(),
	})
	if err == nil {
		t.Fatal("Flush() error = nil, want hosted size failure")
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatalf("state file error = %v, want not exist", err)
	}
}

func TestFlushAdvancesCursorPastOversizedMinimumBatch(t *testing.T) {
	store, dbPath := testStore(t)
	saveLargeTestDecision(t, store, "session-1", "toolu_1")

	called := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(server.Close)

	statePath := filepath.Join(t.TempDir(), "stream-state.json")
	err := Flush(context.Background(), Options{
		DBPath:         dbPath,
		StatePath:      statePath,
		CloudURL:       server.URL,
		InstallationID: "ins_0123456789abcdefghijklmnopqrstuv",
		InstallToken:   "test-install-token",
		BatchLimit:     1,
		HTTPClient:     server.Client(),
	})
	if err == nil {
		t.Fatal("Flush() error = nil, want oversized minimum batch diagnostic")
	}
	if !strings.Contains(err.Error(), "advanced cursor past oversized minimum batch") {
		t.Fatalf("Flush() error = %q, want oversized skip diagnostic", err.Error())
	}
	if called {
		t.Fatal("server was called despite oversized local minimum batch")
	}
	state, err := LoadState(statePath)
	if err != nil {
		t.Fatalf("LoadState() error = %v", err)
	}
	if state.UpdatedAfter == nil || state.ActionID == "" {
		t.Fatalf("state = %+v, want cursor advanced", state)
	}
	// Retention must never mistake the skipped row for an exported one.
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var skipped int
	if err := db.QueryRow(`select count(*) from ledger_export_skips where action_id = ?`, state.ActionID).Scan(&skipped); err != nil || skipped != 1 {
		t.Fatalf("skipped action %s recorded %d times, err %v", state.ActionID, skipped, err)
	}
}

func TestFlushAdvancesCursorPastMinimumBatchWithWideReceiptRange(t *testing.T) {
	store, dbPath := testStore(t)
	saveTestDecision(t, store, "session-1", "toolu_1")

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	var poisonActionID string
	if err := db.QueryRow(`
select id
from authorization_actions
order by updated_at_cursor_key, id
limit 1
	`).Scan(&poisonActionID); err != nil {
		t.Fatal(err)
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxPayloadReceipts; i++ {
		if _, err := tx.Exec(`
insert into authorization_receipts(
  id, action_id, session_id, receipt_type, receipt_payload_json, receipt_hash, created_at
) values(?, 'act_foreign', 'session-foreign', 'observed', '{}', ?, ?)
		`, fmt.Sprintf("rcpt_foreign_%04d", i), fmt.Sprintf("hash_%04d", i), time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tx.Exec(`
insert into authorization_receipts(
  id, action_id, session_id, receipt_type, receipt_payload_json, receipt_hash, created_at
) values('rcpt_poison_tail', ?, 'session-1', 'observed', '{}', 'hash_poison_tail', ?)
	`, poisonActionID, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	called := false
	client := &http.Client{Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		called = true
		return &http.Response{StatusCode: http.StatusAccepted, Body: io.NopCloser(strings.NewReader(""))}, nil
	})}

	statePath := filepath.Join(t.TempDir(), "stream-state.json")
	err = Flush(context.Background(), Options{
		DBPath:         dbPath,
		StatePath:      statePath,
		CloudURL:       "https://example.test",
		InstallationID: "ins_0123456789abcdefghijklmnopqrstuv",
		InstallToken:   "test-install-token",
		BatchLimit:     8,
		HTTPClient:     client,
	})
	if err == nil || !strings.Contains(err.Error(), "receipt range too large") {
		t.Fatalf("Flush() error = %v, want receipt range diagnostic", err)
	}
	if !errors.Is(err, sqlite.ErrLedgerReceiptRangeTooLarge) {
		t.Fatalf("Flush() error = %v, want ErrLedgerReceiptRangeTooLarge", err)
	}
	if called {
		t.Fatal("server was called despite wide receipt range")
	}
	state, err := LoadState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if state.UpdatedAfter == nil || state.ActionID != poisonActionID {
		t.Fatalf("state = %+v, want cursor advanced past %s", state, poisonActionID)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestFlushPreservesHeartbeatStatePastOversizedMinimumBatch(t *testing.T) {
	store, dbPath := testStore(t)
	saveLargeTestDecision(t, store, "session-1", "toolu_1")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(server.Close)

	statePath := filepath.Join(t.TempDir(), "stream-state.json")
	lastAttempt := time.Now().Add(-30 * time.Second).UTC().Format(time.RFC3339Nano)
	lastSuccess := time.Now().Add(-90 * time.Second).UTC().Format(time.RFC3339Nano)
	if err := SaveState(statePath, State{
		LastHeartbeatAttemptAt: lastAttempt,
		LastHeartbeatAt:        lastSuccess,
	}); err != nil {
		t.Fatalf("SaveState() error = %v", err)
	}

	err := Flush(context.Background(), Options{
		DBPath:         dbPath,
		StatePath:      statePath,
		CloudURL:       server.URL,
		InstallationID: "ins_0123456789abcdefghijklmnopqrstuv",
		InstallToken:   "test-install-token",
		BatchLimit:     1,
		HTTPClient:     server.Client(),
	})
	if err == nil {
		t.Fatal("Flush() error = nil, want oversized minimum batch diagnostic")
	}

	state, err := LoadState(statePath)
	if err != nil {
		t.Fatalf("LoadState() error = %v", err)
	}
	if state.UpdatedAfter == nil || state.ActionID == "" {
		t.Fatalf("state = %+v, want cursor advanced", state)
	}
	if state.LastHeartbeatAttemptAt != lastAttempt || state.LastHeartbeatAt != lastSuccess {
		t.Fatalf("heartbeat state = %+v, want attempt %q success %q", state, lastAttempt, lastSuccess)
	}
}

func TestFlushDefaultsStatePathBesideLedgerDB(t *testing.T) {
	t.Setenv(envStatePath, "")
	store, dbPath := testStore(t)
	saveTestDecision(t, store, "session-1", "toolu_1")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(server.Close)

	if err := Flush(context.Background(), Options{
		DBPath:         dbPath,
		CloudURL:       server.URL,
		InstallationID: "ins_0123456789abcdefghijklmnopqrstuv",
		InstallToken:   "test-install-token",
		HTTPClient:     server.Client(),
	}); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}

	statePath := filepath.Join(filepath.Dir(dbPath), "stream-state.json")
	state, err := LoadState(statePath)
	if err != nil {
		t.Fatalf("LoadState() error = %v", err)
	}
	if state.UpdatedAfter == nil {
		t.Fatal("updated_after was not persisted")
	}
}

func TestFlushUsesUpdatedAfterCursor(t *testing.T) {
	store, dbPath := testStore(t)
	saveTestDecision(t, store, "session-1", "toolu_1")

	statePath := filepath.Join(t.TempDir(), "stream-state.json")
	updatedAfter := time.Now().Add(time.Hour).UTC()
	if err := SaveState(statePath, State{
		UpdatedAfter:           &updatedAfter,
		LastHeartbeatAttemptAt: time.Now().UTC().Format(time.RFC3339Nano),
	}); err != nil {
		t.Fatalf("SaveState() error = %v", err)
	}

	called := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(server.Close)

	if err := Flush(context.Background(), Options{
		DBPath:         dbPath,
		StatePath:      statePath,
		CloudURL:       server.URL,
		InstallationID: "ins_0123456789abcdefghijklmnopqrstuv",
		InstallToken:   "test-install-token",
		HTTPClient:     server.Client(),
	}); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}
	if called {
		t.Fatal("server was called despite cursor being newer than action")
	}
}

func TestFlushPostsHeartbeatWhenNoActionsArePending(t *testing.T) {
	_, dbPath := testStore(t)

	var got Payload
	server := capturePayloadServer(t, &got)
	t.Cleanup(server.Close)

	onFlushSuccessCalled := false
	statePath := filepath.Join(t.TempDir(), "stream-state.json")
	if err := Flush(context.Background(), Options{
		DBPath:            dbPath,
		StatePath:         statePath,
		CloudURL:          server.URL,
		InstallationID:    "ins_0123456789abcdefghijklmnopqrstuv",
		InstallToken:      "test-install-token",
		DeviceLabel:       "test-mac",
		HeartbeatInterval: time.Minute,
		HTTPClient:        server.Client(),
		OnFlushSuccess:    func() { onFlushSuccessCalled = true },
	}); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}

	if got.SchemaVersion != SchemaVersion {
		t.Fatalf("schema_version = %q, want %q", got.SchemaVersion, SchemaVersion)
	}
	if got.InstallationID != "ins_0123456789abcdefghijklmnopqrstuv" {
		t.Fatalf("installation_id = %q", got.InstallationID)
	}
	if got.Device == nil || got.Device.Label != "test-mac" {
		t.Fatalf("device = %+v", got.Device)
	}
	if len(got.Sessions) != 0 || len(got.Actions) != 0 || len(got.Receipts) != 0 {
		t.Fatalf("heartbeat counts = sessions %d actions %d receipts %d, want all zero", len(got.Sessions), len(got.Actions), len(got.Receipts))
	}
	if !onFlushSuccessCalled {
		t.Fatal("OnFlushSuccess was not called for accepted heartbeat")
	}

	state, err := LoadState(statePath)
	if err != nil {
		t.Fatalf("LoadState() error = %v", err)
	}
	if state.UpdatedAfter != nil || state.ActionID != "" {
		t.Fatalf("state = %+v, want heartbeat not to advance ledger cursor", state)
	}
	if state.LastHeartbeatAttemptAt == "" || state.LastHeartbeatAt == "" {
		t.Fatalf("heartbeat state = %+v, want attempt and success persisted", state)
	}
}

func TestFlushSkipsHeartbeatBeforeInterval(t *testing.T) {
	_, dbPath := testStore(t)
	statePath := filepath.Join(t.TempDir(), "stream-state.json")
	if err := SaveState(statePath, State{
		LastHeartbeatAttemptAt: time.Now().UTC().Format(time.RFC3339Nano),
	}); err != nil {
		t.Fatalf("SaveState() error = %v", err)
	}

	called := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(server.Close)

	if err := Flush(context.Background(), Options{
		DBPath:            dbPath,
		StatePath:         statePath,
		CloudURL:          server.URL,
		InstallationID:    "ins_0123456789abcdefghijklmnopqrstuv",
		InstallToken:      "test-install-token",
		HeartbeatInterval: time.Minute,
		HTTPClient:        server.Client(),
	}); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}
	if called {
		t.Fatal("server was called before heartbeat interval elapsed")
	}
}

func TestFlushPersistsHeartbeatAttemptWhenHostedBackendFails(t *testing.T) {
	_, dbPath := testStore(t)

	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(server.Close)

	statePath := filepath.Join(t.TempDir(), "stream-state.json")
	opts := Options{
		DBPath:            dbPath,
		StatePath:         statePath,
		CloudURL:          server.URL,
		InstallationID:    "ins_0123456789abcdefghijklmnopqrstuv",
		InstallToken:      "test-install-token",
		HeartbeatInterval: time.Minute,
		HTTPClient:        server.Client(),
	}
	if err := Flush(context.Background(), opts); err == nil {
		t.Fatal("Flush() error = nil, want hosted failure")
	}
	state, err := LoadState(statePath)
	if err != nil {
		t.Fatalf("LoadState() error = %v", err)
	}
	if state.LastHeartbeatAttemptAt == "" {
		t.Fatalf("state = %+v, want failed attempt persisted", state)
	}
	if state.LastHeartbeatAt != "" {
		t.Fatalf("state = %+v, want no successful heartbeat", state)
	}

	if err := Flush(context.Background(), opts); err != nil {
		t.Fatalf("second Flush() error = %v, want throttled no-op", err)
	}
	if requests != 1 {
		t.Fatalf("requests = %d, want failed heartbeat throttled", requests)
	}
}

func TestStatePersistsUpdatedAfterAsRFC3339String(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "stream-state.json")
	updatedAfter := time.Date(2026, 6, 8, 12, 20, 7, 853885000, time.UTC)
	if err := SaveState(statePath, State{UpdatedAfter: &updatedAfter, ActionID: "act_123"}); err != nil {
		t.Fatalf("SaveState() error = %v", err)
	}

	raw, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	if got := string(raw); !strings.Contains(got, `"updated_after": "2026-06-08T12:20:07.853885Z"`) {
		t.Fatalf("state json = %s, want RFC3339 updated_after string", got)
	}

	state, err := LoadState(statePath)
	if err != nil {
		t.Fatalf("LoadState() error = %v", err)
	}
	if state.UpdatedAfter == nil || !state.UpdatedAfter.Equal(updatedAfter) || state.ActionID != "act_123" {
		t.Fatalf("LoadState() = %+v, want typed cursor", state)
	}
}

func TestParseStateUpdatedAfterAcceptsLegacyTimestampFormats(t *testing.T) {
	for _, value := range []string{
		"2026-06-08T12:20:07.853885",
		"2026-06-08 12:20:07.853885",
	} {
		parsed, err := parseStateUpdatedAfter(value)
		if err != nil {
			t.Fatalf("parseStateUpdatedAfter(%q) error = %v", value, err)
		}
		if got := parsed.UTC().Format(time.RFC3339Nano); got != "2026-06-08T12:20:07.853885Z" {
			t.Fatalf("parseStateUpdatedAfter(%q) = %q", value, got)
		}
	}
}

func testStore(t *testing.T) (*sqlite.Store, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "guard.db")
	store, err := sqlite.OpenStore(dbPath)
	if err != nil {
		t.Fatalf("OpenStore() error = %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store, dbPath
}

func capturePayloadServer(t *testing.T, got *Payload) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != DefaultEndpoint {
			t.Fatalf("path = %q, want %q", r.URL.Path, DefaultEndpoint)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer test-install-token" {
			t.Fatalf("Authorization = %q, want bearer install token", got)
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("ReadAll() error = %v", err)
		}
		// New agents must not send the legacy organization_id claim — the
		// install token alone binds the batch to its org.
		if strings.Contains(string(raw), `"organization_id"`) {
			t.Fatalf("payload contains organization_id claim: %s", raw)
		}
		if err := json.Unmarshal(raw, got); err != nil {
			t.Fatalf("Unmarshal() error = %v", err)
		}
		w.WriteHeader(http.StatusAccepted)
	}))
}

func saveTestDecision(t *testing.T, store *sqlite.Store, sessionID, toolUseID string) {
	t.Helper()
	_, err := store.SaveDecision(context.Background(), risk.HookEvent{
		SessionID:     sessionID,
		Agent:         "claude",
		CWD:           "/tmp/project",
		HookEventName: "PreToolUse",
		ToolName:      "Read",
		ToolUseID:     toolUseID,
	}, risk.RiskDecision{
		Decision:   risk.DecisionAllow,
		ReasonCode: "OBSERVE_MODE",
		Reason:     "Allowed in observe mode",
		RiskEvent: risk.RiskEvent{
			Operation:      "read",
			OperationClass: "read",
			ResourceClass:  "file",
		},
	})
	if err != nil {
		t.Fatalf("SaveDecision() error = %v", err)
	}
}

func saveLargeTestDecision(t *testing.T, store *sqlite.Store, sessionID, toolUseID string) {
	t.Helper()
	_, err := store.SaveDecision(context.Background(), risk.HookEvent{
		SessionID:     sessionID,
		Agent:         "claude",
		CWD:           "/tmp/project",
		HookEventName: "PreToolUse",
		ToolName:      "Write",
		ToolUseID:     toolUseID,
	}, risk.RiskDecision{
		Decision:   risk.DecisionAllow,
		ReasonCode: "OBSERVE_MODE",
		Reason:     "Allowed in observe mode",
		RiskEvent: risk.RiskEvent{
			Operation:      "write",
			OperationClass: "write",
			ResourceClass:  "file",
			CommandSummary: strings.Repeat("x", MaxPayloadBytes),
		},
	})
	if err != nil {
		t.Fatalf("SaveDecision() error = %v", err)
	}
}

func TestFlushRestoresBatchLimitAfterReduction(t *testing.T) {
	store, dbPath := testStore(t)
	for i := 0; i < 25; i++ {
		saveTestDecision(t, store, "session-1", fmt.Sprintf("toolu_%02d", i))
	}
	// Out of write order, pages above the minimum can widen past
	// MaxPayloadBytes, shrinking the limit to 1 before the first post, where
	// the one 413 below would end the flush.
	sequenceTestActionCursors(t, dbPath)

	var batchSizes []int
	requests := 0
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		requests++
		body, err := io.ReadAll(req.Body)
		if err != nil {
			t.Fatal(err)
		}
		var payload Payload
		if err := json.Unmarshal(body, &payload); err != nil {
			t.Fatal(err)
		}
		if requests == 1 {
			return &http.Response{StatusCode: http.StatusRequestEntityTooLarge, Body: io.NopCloser(strings.NewReader(""))}, nil
		}
		batchSizes = append(batchSizes, len(payload.Actions))
		return &http.Response{StatusCode: http.StatusAccepted, Body: io.NopCloser(strings.NewReader(""))}, nil
	})}

	statePath := filepath.Join(t.TempDir(), "stream-state.json")
	if err := Flush(context.Background(), Options{
		DBPath:         dbPath,
		StatePath:      statePath,
		CloudURL:       "https://example.test",
		InstallationID: "ins_0123456789abcdefghijklmnopqrstuv",
		InstallToken:   "test-install-token",
		BatchLimit:     8,
		HTTPClient:     client,
	}); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}

	// The first post is rejected with 413 → the page limit halves to 4; each
	// accepted post then increments it by one toward the cap. Assert recovery
	// via the essential property: without it every remaining page stays at 4
	// and no accepted payload ever reaches the original cap.
	maxSize := 0
	for _, size := range batchSizes {
		maxSize = max(maxSize, size)
	}
	if maxSize < 8 {
		t.Fatalf("accepted batch sizes = %v, want at least one >= 8 (limit recovered)", batchSizes)
	}
}

func TestPayloadDiscoveryAtomicPair(t *testing.T) {
	for _, name := range []string{"no callback", "no scan", "missing timestamp", "empty", "nil list", "agents"} {
		t.Run(name, func(t *testing.T) {
			opts := Options{}
			inv := agentinventory.Inventory{Agents: []agentinventory.Agent{}, ReportedAt: "2026-09-09T08:20:00Z", Incomplete: true}
			if name == "nil list" {
				inv.Agents = nil
			}
			if name == "agents" {
				inv.Agents = []agentinventory.Agent{{ID: "cursor", ConfigPath: "~/.cursor", Wired: agentinventory.WiredUnsupported, Installed: agentinventory.InstalledNo, Configured: true}}
			}
			if name == "missing timestamp" {
				inv.ReportedAt = ""
			}
			if name != "no callback" {
				opts.AgentsFact = func() (agentinventory.Inventory, bool) { return inv, name != "no scan" }
			}
			body, err := json.Marshal(newPayload(opts, nil, nil, nil, nil, nil, time.Now()))
			if err != nil {
				t.Fatal(err)
			}
			var payload map[string]json.RawMessage
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatal(err)
			}
			present := name == "empty" || name == "nil list" || name == "agents"
			if !present {
				if payload["device"] != nil {
					t.Fatalf("unexpected device: %s", body)
				}
				return
			}
			var device map[string]json.RawMessage
			if err := json.Unmarshal(payload["device"], &device); err != nil {
				t.Fatal(err)
			}
			if len(device) != 2 || string(device["agents_reported_at"]) != `"2026-09-09T08:20:00Z"` {
				t.Fatalf("atomic pair: %s", body)
			}
			if name != "agents" && string(device["agents"]) != "[]" {
				t.Fatalf("empty scan: %s", body)
			}
			if name == "agents" && string(device["agents"]) != `[{"id":"cursor","config_path":"~/.cursor","wired":"unsupported","last_activity_at":null,"installed":"no","configured":true}]` {
				t.Fatalf("wire contract: %s", body)
			}
		})
	}
}

func ledgerExportSkips(t *testing.T, dbPath string) map[string]string {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`select action_id, reason from ledger_export_skips`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	skips := map[string]string{}
	for rows.Next() {
		var id, reason string
		if err := rows.Scan(&id, &reason); err != nil {
			t.Fatal(err)
		}
		skips[id] = reason
	}
	return skips
}

func ingestServer(t *testing.T, respond func(Payload) string) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload Payload
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode payload: %v", err)
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(respond(payload)))
	}))
	t.Cleanup(server.Close)
	return server
}

func TestFlushKeepsRowsTheHostedLedgerDidNotStoreAsSent(t *testing.T) {
	store, dbPath := testStore(t)
	saveTestDecision(t, store, "session-1", "toolu_1")
	saveTestDecision(t, store, "session-1", "toolu_2")
	var quarantined, altered string
	server := ingestServer(t, func(payload Payload) string {
		if len(payload.Actions) == 0 {
			return `{"quarantined":[],"altered":[]}`
		}
		// An altered receipt keeps the action it belongs to; the other action
		// is quarantined. Actions come ordered by update time, then id, so
		// when both were saved in the same clock tick either can come first.
		receipt := payload.Receipts[len(payload.Receipts)-1]
		altered, _ = receipt["action_id"].(string)
		for _, action := range payload.Actions {
			if id, _ := action["id"].(string); id != altered {
				quarantined = id
				break
			}
		}
		return fmt.Sprintf(`{"quarantined":[{"kind":"authorization_action","id":%q}],"altered":[{"kind":"authorization_receipt","id":%q,"reason":"redacted"}]}`, quarantined, receipt["id"])
	})
	statePath := filepath.Join(t.TempDir(), "stream-state.json")
	if err := Flush(context.Background(), Options{
		DBPath: dbPath, StatePath: statePath, CloudURL: server.URL,
		InstallationID: "ins_0123456789abcdefghijklmnopqrstuv", InstallToken: "test-install-token",
		HTTPClient: server.Client(),
	}); err != nil {
		t.Fatal(err)
	}
	skips := ledgerExportSkips(t, dbPath)
	if quarantined == altered || skips[quarantined] != "hosted_quarantined" || skips[altered] != "hosted_altered" || len(skips) != 2 {
		t.Fatalf("skips = %v, want %s quarantined and %s altered", skips, quarantined, altered)
	}
	state, err := LoadState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if state.VerifiedAfter == nil {
		t.Fatal("a server reporting alterations must start the verified range")
	}
}

func TestFlushVerifiesNothingWithoutAnAlterationReport(t *testing.T) {
	store, dbPath := testStore(t)
	saveTestDecision(t, store, "session-1", "toolu_1")
	server := ingestServer(t, func(Payload) string { return `{"quarantined":[]}` })
	statePath := filepath.Join(t.TempDir(), "stream-state.json")
	opts := Options{
		DBPath: dbPath, StatePath: statePath, CloudURL: server.URL,
		InstallationID: "ins_0123456789abcdefghijklmnopqrstuv", InstallToken: "test-install-token",
		HTTPClient: server.Client(),
	}
	if err := Flush(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	state, err := LoadState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if state.VerifiedAfter != nil || len(ledgerExportSkips(t, dbPath)) != 0 {
		t.Fatalf("an older server verified rows: %+v %v", state.VerifiedAfter, ledgerExportSkips(t, dbPath))
	}
	// Once reports have begun, a batch answered without one is kept whole,
	// for example after the hosted ledger is rolled back.
	verifiedAfter := time.Unix(0, 0).UTC()
	state.VerifiedAfter = &verifiedAfter
	if err := SaveState(statePath, state); err != nil {
		t.Fatal(err)
	}
	saveTestDecision(t, store, "session-1", "toolu_2")
	if err := Flush(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	skips := ledgerExportSkips(t, dbPath)
	if len(skips) == 0 {
		t.Fatal("unverified batch was not kept")
	}
	for id, reason := range skips {
		if reason != "hosted_unverified" {
			t.Fatalf("skip %s reason %q", id, reason)
		}
	}
}

// A daemon in a VM the agent's vendor hosts marks the sessions it uploads, so
// the dashboard can tell them from sessions on someone's own machine.
func TestFlushMarksSessionsWithTheRuntimeKind(t *testing.T) {
	store, dbPath := testStore(t)
	ctx := context.Background()

	var got Payload
	server := capturePayloadServer(t, &got)
	t.Cleanup(server.Close)
	statePath := filepath.Join(t.TempDir(), "stream-state.json")
	calls := 0
	// A tool call before each flush moves the session, so it uploads again.
	flush := func(kind string) {
		t.Helper()
		calls++
		saveTestDecision(t, store, "ses-runtime-kind", fmt.Sprintf("toolu_%d", calls))
		got = Payload{}
		if err := Flush(ctx, Options{
			DBPath:             dbPath,
			StatePath:          statePath,
			CloudURL:           server.URL,
			InstallationID:     "ins_0123456789abcdefghijklmnopqrstuv",
			InstallToken:       "test-install-token",
			SessionRuntimeKind: kind,
			HTTPClient:         server.Client(),
		}); err != nil {
			t.Fatalf("Flush() error = %v", err)
		}
		if len(got.Sessions) != 1 {
			t.Fatalf("uploaded %d sessions, want 1", len(got.Sessions))
		}
	}

	flush(" cloud ")
	if kind := got.Sessions[0]["runtime_kind"]; kind != "cloud" {
		t.Fatalf("runtime_kind = %v, want the daemon's kind, trimmed", kind)
	}
	flush("")
	if kind := got.Sessions[0]["runtime_kind"]; kind != nil {
		t.Fatalf("runtime_kind = %v, want none from a daemon on someone's own machine", kind)
	}
}

// A kind a session row already carries is the session's own and stays.
func TestMarkRuntimeKindKeepsASessionsOwnKind(t *testing.T) {
	sessions := []sqlite.LedgerRecord{
		{"id": "own", "runtime_kind": "coding_agent"},
		{"id": "blank", "runtime_kind": "  "},
		{"id": "none", "runtime_kind": nil},
	}
	markRuntimeKind(sessions, "cloud")
	for i, want := range []any{"coding_agent", "cloud", "cloud"} {
		if got := sessions[i]["runtime_kind"]; got != want {
			t.Errorf("%v: runtime_kind = %v, want %v", sessions[i]["id"], got, want)
		}
	}
}
