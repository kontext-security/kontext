package managedstream

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/kontext-security/kontext/internal/busyfile"
	"github.com/kontext-security/kontext/internal/payloadcapture"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/kontext-security/kontext/internal/cloudhttp"

	"github.com/google/uuid"

	"github.com/kontext-security/kontext/internal/agentinventory"
	"github.com/kontext-security/kontext/internal/diagnostic"
	"github.com/kontext-security/kontext/internal/guard/store/sqlite"
	"github.com/kontext-security/kontext/pkg/agentauthority"
)

const (
	SchemaVersion   = "authorization-ledger-v1"
	DefaultEndpoint = "/api/v1/authorization-ledger/batches"

	DefaultBatchLimit        = 100
	MaxPayloadBytes          = 192 * 1024
	DefaultInterval          = 10 * time.Second
	DefaultTimeout           = 30 * time.Second
	DefaultHeartbeatInterval = 60 * time.Second

	// cursorSafetyLag holds the persisted export cursor this far behind the
	// newest exported row. Rows are stamped with a timestamp captured before
	// their write queues on the store's single serialized connection, so
	// under concurrent hook load a row can COMMIT after a flush has already
	// advanced the cursor past its stamp — a strict cursor would then skip it
	// forever. Re-reading the lag window re-sends recent rows instead; the
	// hosted upsert is idempotent per action id, so duplicates are harmless.
	cursorSafetyLag = 30 * time.Second

	maxPayloadSessions            = 100
	maxPayloadActions             = 1000
	maxPayloadReceipts            = 2000
	maxPayloadRiskTypeAnnotations = 1000

	maxErrorBodyBytes = 4096

	envStatePath = "KONTEXT_MANAGED_STREAM_STATE"
	envInterval  = "KONTEXT_MANAGED_STREAM_INTERVAL"
	envTimeout   = "KONTEXT_MANAGED_STREAM_TIMEOUT"
)

var hostedErrorSecretPattern = regexp.MustCompile(`(?i)("(?:[^"]*(?:api[_-]?key|authorization|client[_-]?secret|credential|install[_-]?token|password|secret|token)[^"]*)"\s*:\s*")([^"]*)(")`)

type Options struct {
	AllowHistoricalTurnRecovery bool
	EndpointConfigCachePath     string
	CaptureConfiguration        func() payloadcapture.RuntimeConfiguration
	DBPath                      string
	StatePath                   string
	CloudURL                    string
	InstallationID              string
	InstallToken                string
	DeviceLabel                 string
	UserEmail                   string
	DeploymentVersion           func() string
	// CLIVersion identifies the running binary, independently of the deployment
	// marker, which can change while this process is still running.
	CLIVersion string
	// HooksFact resolves the endpoint's Claude Code hook health per flush, so a
	// drop-in deleted under a running daemon is reported on the next batch. A
	// false second return means the state could not be determined (e.g. the
	// settings file is unreadable) — the fact is then omitted entirely, which
	// the hosted side reads as "unknown", never as "missing".
	HooksFact func() (HooksFact, bool)
	// AgentsFact reads the cached discovery scan. False means no scan yet;
	// omit both fields so older or unavailable discovery stays unknown.
	AgentsFact    func() (agentinventory.Inventory, bool)
	AuthorityFact func() (agentauthority.Report, bool)
	// HookInventoryEnabled is the endpoint config switch for hook inventory.
	// Nil or false sends no hook block and no hook source.
	HookInventoryEnabled func() bool
	// HookKeyTag names the current K_dev. A pending hook result recorded
	// under another key is not sent, and none is while this is nil or empty.
	HookKeyTag func() string
	// AuthorityScanKnown reports whether the server has ever answered the
	// authority-scan flag. A server that never did (an older release) has a
	// strict device schema without authority fields, so the local opt-out
	// marker is only sent once the server is known to understand it.
	AuthorityScanKnown func() bool
	// AuthorityAvailable invalidates the resend cadence after the org switch returns.
	AuthorityAvailable <-chan struct{}
	Now                func() time.Time
	// ClaudeAccountID resolves the claude.ai account of the endpoint's user
	// per flush, because the user can sign in after the daemon starts. Empty
	// means unknown and the field is omitted.
	ClaudeAccountID func() string
	// SessionRuntimeKind is the runtime_kind of the sessions this daemon
	// observes, set when the daemon runs somewhere worth telling apart, such
	// as a VM the agent's vendor hosts. It is put on each uploaded session
	// that carries none of its own. Empty leaves sessions as they are.
	SessionRuntimeKind string
	// DeviceKey resolves the endpoint's stable reconciliation key per flush.
	// Empty means unknown — the field is omitted, and the hosted side must
	// read absence as "no key reported", never as "a different device":
	// every CLI that predates the field omits it forever.
	DeviceKey         func() string
	Interval          time.Duration
	HeartbeatInterval time.Duration
	BatchLimit        int
	HTTPClient        *http.Client
	Diagnostic        diagnostic.Logger
	// OnFlushSuccess fires (nil-safe) after every ACCEPTED hosted post, so
	// callers can clear "token rejected" breadcrumbs. It deliberately does
	// not depend on this process's failure counter (a breadcrumb can outlive
	// a daemon restart) and deliberately does NOT fire on empty flushes that
	// never contacted the server — an idle machine with a revoked token must
	// keep its breadcrumb.
	OnFlushSuccess func()
	// Inventory holds per-source results until the cloud acknowledges them.
	Inventory *InventoryStore
	// HookActions returns the reconciler's report waiting to go, or nil,
	// and a func that marks it sent once a post carrying it is accepted.
	HookActions func() (*HookActions, func())
	// HealthFact returns pending local endpoint health deltas (compaction
	// fail-opens/timeouts, poll failures, flush backlog, and a closed error
	// code), or nil when clean, plus an ack func invoked after post acceptance.
	HealthFact func() (*EndpointHealth, func())
}

const (
	// authFailureThreshold avoids alerting on a transient 401 during a
	// server-side deploy; three consecutive rejections (~30s at the default
	// interval) means the credential itself is the problem.
	authFailureThreshold = 3
	// authFailureRefire re-surfaces the condition roughly every 8 minutes at
	// the default interval.
	authFailureRefire = 50
)

type Payload struct {
	SchemaVersion       string                            `json:"schema_version"`
	InstallationID      string                            `json:"installation_id"`
	BatchID             string                            `json:"batch_id"`
	SentAt              string                            `json:"sent_at"`
	Device              *Device                           `json:"device,omitempty"`
	Sessions            []sqlite.LedgerRecord             `json:"agent_sessions"`
	Actions             []sqlite.LedgerRecord             `json:"authorization_actions"`
	Receipts            []sqlite.LedgerRecord             `json:"authorization_receipts"`
	MerlinAnnotations   []sqlite.MerlinAnnotationRecord   `json:"merlin_annotations,omitempty"`
	RiskTypeAnnotations []sqlite.RiskTypeAnnotationRecord `json:"risk_type_annotations,omitempty"`
	ReceiptChainAnchor  *sqlite.LedgerReceiptChainAnchor  `json:"receipt_chain_anchor,omitempty"`
	ToolUsage           []sqlite.ToolUsageRecord          `json:"tool_usage,omitempty"`
	Turns               []sqlite.TurnRecord               `json:"turns,omitempty"`
	// hookActionsSent marks the hook report this payload carries as sent.
	hookActionsSent func()
	// healthSent clears the endpoint health deltas this payload carries once accepted.
	healthSent func()
}

type Device struct {
	AuthorityScan     *bool                  `json:"authority_scan,omitempty"`
	Authority         *agentauthority.Report `json:"authority,omitempty"`
	Label             string                 `json:"label,omitempty"`
	DeploymentVersion string                 `json:"deployment_version,omitempty"`
	CLIVersion        string                 `json:"cli_version,omitempty"`
	UserEmail         string                 `json:"user_email,omitempty"`
	// Hook health, pointers so an endpoint that cannot determine the state
	// omits the fields instead of asserting false. Without this fact a device
	// whose managed hooks were deleted is indistinguishable server-side from
	// one where the agent simply isn't used: heartbeats keep flowing and the
	// ledger stays empty either way.
	HooksPresent     *bool `json:"hooks_present,omitempty"`
	DisabledAllHooks *bool `json:"disabled_all_hooks,omitempty"`
	// ClaudeAccountID is the claude.ai account the endpoint's user is signed
	// in to. A laptop reads it from Claude's own config, and a session Claude
	// hosts reads it from its environment, where no email is on offer. The
	// hosted side uses a match between the two to name the user of a hosted
	// session. Self-reported, like UserEmail: it says who, and proves nothing.
	// The hosted device schema is strict, so an API that predates the field
	// refuses every batch that carries it: the API ships first.
	ClaudeAccountID string `json:"claude_account_id,omitempty"`
	// DeviceKey is HMAC-SHA256 over the Mac's IOPlatformUUID, keyed with the
	// organization id (internal/deviceid) — stable when the same Mac
	// re-enrolls in the same workspace, unlinkable across workspaces, never
	// the raw hardware identifier. The hosted side uses it to reconcile a
	// fresh installation_id with the stale instance it replaces. It is
	// self-reported: a reconciliation hint, never an authentication input.
	DeviceKey        string                  `json:"device_key,omitempty"`
	Agents           *[]agentinventory.Agent `json:"agents,omitempty"`
	AgentsReportedAt string                  `json:"agents_reported_at,omitempty"`
	Inventory        *Inventory              `json:"inventory,omitempty"`
	// HookInventory is the ADR-0011 block, sent only while the deployment's
	// endpoint config turns it on, beside its sources in Inventory.
	HookInventory *agentauthority.HookInventory `json:"hook_inventory,omitempty"`
	// HookActions is the hook reconciler's last report (ADR-0012), sent only
	// after an admin acted on this device through a v7 config: a server that
	// serves none has a strict schema without it.
	HookActions *HookActions `json:"hook_actions,omitempty"`
	// Health carries endpoint-local failure deltas since the previous accepted
	// flush. Omitted when all counters are zero and no error is pending.
	Health *EndpointHealth `json:"health,omitempty"`
}

// HooksFact is the per-flush answer to "are the Claude Code managed hooks for
// Kontext actually in effect on this device". Present means the managed
// settings (drop-in or file) carry the full Kontext hook set AND no settings
// file disables all hooks; DisabledAllHooks distinguishes "hooks removed" from
// "hooks present but switched off via disableAllHooks".
type HooksFact struct {
	Present          bool
	DisabledAllHooks bool
}

// Report is the discovery and authority payload most recently accepted by the
// cloud. An omitted authority field on later heartbeats retains the prior value.
type Report struct {
	Agents           *[]agentinventory.Agent `json:"agents,omitempty"`
	AgentsReportedAt string                  `json:"agents_reported_at,omitempty"`
	Authority        *agentauthority.Report  `json:"authority,omitempty"`
}

type State struct {
	LastReport             Report
	LastAuthorityAt        string
	UpdatedAfter           *time.Time
	ActionID               string
	MerlinCreatedAfter     *time.Time
	MerlinAnnotationID     string
	RiskTypeCreatedAfter   *time.Time
	RiskTypeAnnotationID   string
	LastHeartbeatAttemptAt string
	LastHeartbeatAt        string
	// VerifiedAfter is where the hosted ledger began reporting which accepted
	// rows it stores differently from what was sent. Only actions after it,
	// in export order, are known to be held by the cloud exactly as sent.
	VerifiedAfter   *time.Time
	VerifiedAfterID string
}

type persistedState struct {
	LastReport             Report `json:"last_report"`
	LastAuthorityAt        string `json:"last_authority_at,omitempty"`
	UpdatedAfter           string `json:"updated_after,omitempty"`
	ActionID               string `json:"action_id,omitempty"`
	MerlinCreatedAfter     string `json:"merlin_created_after,omitempty"`
	MerlinAnnotationID     string `json:"merlin_annotation_id,omitempty"`
	RiskTypeCreatedAfter   string `json:"risk_type_created_after,omitempty"`
	RiskTypeAnnotationID   string `json:"risk_type_annotation_id,omitempty"`
	LastHeartbeatAttemptAt string `json:"last_heartbeat_attempt_at,omitempty"`
	LastHeartbeatAt        string `json:"last_heartbeat_at,omitempty"`
	VerifiedAfter          string `json:"verified_after,omitempty"`
	VerifiedAfterID        string `json:"verified_after_id,omitempty"`
}

func isAuthStatus(status int) bool {
	return status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusConflict
}

func AuthFailureStatus(err error) (int, bool) {
	var hostedErr *hostedIngestError
	if !errors.As(err, &hostedErr) || !isAuthStatus(hostedErr.StatusCode) {
		return 0, false
	}
	return hostedErr.StatusCode, true
}

// ShouldReportFailure reports whether a consecutive-failure counter of any kind
// is worth surfacing: the 3rd in a row (skips transient blips), then every 50th
// (~8 minutes at the default interval).
func ShouldReportFailure(consecutiveFailures int) bool {
	if consecutiveFailures <= 0 {
		return false
	}
	return consecutiveFailures == authFailureThreshold ||
		consecutiveFailures%authFailureRefire == 0
}

// ShouldReportAuthFailure shares the generic failure-reporting cadence.
func ShouldReportAuthFailure(consecutiveFailures int) bool {
	return ShouldReportFailure(consecutiveFailures)
}

func Flush(ctx context.Context, opts Options) error {
	// Capture locally before network I/O so an outage cannot prevent durable
	// collection while the agent's transcript is still available.
	if err := reconcileToolUsage(ctx, opts); err != nil {
		return err
	}
	if err := flushLedger(ctx, opts); err != nil {
		return err
	}
	// Turns go before the usage that references them. The hosted side joins
	// them at read time either way; the order only keeps ingest quiet, so a
	// failed turn upload does not hold usage back.
	turnsErr := flushTurns(ctx, opts)
	return errors.Join(turnsErr, flushToolUsage(ctx, opts))
}

func flushLedger(ctx context.Context, opts Options) error {
	if err := validateOptions(opts); err != nil {
		return err
	}
	store, err := sqlite.OpenStore(opts.DBPath)
	if err != nil {
		return err
	}
	defer store.Close()

	statePath := opts.StatePath
	if statePath == "" {
		statePath = DefaultStatePathForDB(opts.DBPath)
	}
	state, err := LoadState(statePath)
	if err != nil {
		return err
	}

	// Only the stream writer mutates persisted state; policy refresh may run concurrently.
	select {
	case <-opts.AuthorityAvailable:
		state.LastReport.Authority = nil
		state.LastAuthorityAt = ""
		if err := SaveState(statePath, state); err != nil {
			return err
		}
	default:
	}

	limit := batchLimit(opts.BatchLimit)
	maxLimit := limit
	// Pagination within this call uses the true batch cursor so the drain
	// makes forward progress; only the PERSISTED cursor is held back by
	// cursorSafetyLag (see clampCursor).
	pageUpdatedAfter := state.UpdatedAfter
	pageActionID := state.ActionID
	pageMerlinCreatedAfter := state.MerlinCreatedAfter
	pageMerlinAnnotationID := state.MerlinAnnotationID
	pageRiskTypeCreatedAfter := state.RiskTypeCreatedAfter
	pageRiskTypeAnnotationID := state.RiskTypeAnnotationID
	for {
		// Stamped per page: a full drain can run for minutes, and sent_at /
		// heartbeat marks should reflect when each batch actually shipped.
		now := time.Now().UTC()
		if opts.Now != nil {
			now = opts.Now().UTC()
		}
		batch, err := store.LedgerBatch(ctx, sqlite.LedgerExportOptions{
			UpdatedAfter:   pageUpdatedAfter,
			UpdatedAfterID: pageActionID,
			Limit:          limit,
			ReceiptLimit:   maxPayloadReceipts,
		})
		if err != nil {
			if errors.Is(err, sqlite.ErrLedgerReceiptRangeTooLarge) {
				if limit == 1 {
					return advancePastMinimumBatch(ctx, store, statePath, batch, state, "receipt range too large", err)
				}
				nextLimit := reducedBatchLimit(limit)
				opts.Diagnostic.Printf(
					"managed stream receipt range exceeds hosted limit; reducing batch limit from %d to %d\n",
					limit,
					nextLimit,
				)
				limit = nextLimit
				continue
			}
			return err
		}
		// Drain actions before derived annotations. The hosted ingest accepts an
		// annotation only after its referenced action is present either in the
		// same batch or in an earlier accepted batch. Independent cursors can put
		// a recent annotation beside an unrelated old action during backlog
		// recovery, so co-paging the two streams can permanently stall on an
		// unknown-action rejection. An annotation page ends at the first
		// annotation whose action is past the persisted action cursor, so the
		// annotation cursors below never pass one still waiting for its action.
		var riskTypeAnnotations []sqlite.RiskTypeAnnotationRecord
		var riskTypeCursor *sqlite.RiskTypeAnnotationCursor
		if len(batch.Actions) == 0 && state.UpdatedAfter != nil {
			riskTypeAnnotations, riskTypeCursor, err = store.RiskTypeAnnotations(ctx, sqlite.RiskTypeAnnotationExportOptions{
				CreatedAfter:           pageRiskTypeCreatedAfter,
				CreatedAfterID:         pageRiskTypeAnnotationID,
				ActionUpdatedThrough:   state.UpdatedAfter,
				ActionUpdatedThroughID: state.ActionID,
				Limit:                  limit,
			})
			if err != nil {
				return err
			}
		}
		var merlinAnnotations []sqlite.MerlinAnnotationRecord
		var merlinCursor *sqlite.MerlinAnnotationCursor
		if len(batch.Actions) == 0 && len(riskTypeAnnotations) == 0 && state.UpdatedAfter != nil {
			// Read the directive again per batch: a move off the top step
			// during this flush keeps later review contexts on the laptop.
			applyCaptureConfiguration(store, opts)
			merlinAnnotations, merlinCursor, err = store.MerlinAnnotations(ctx, sqlite.MerlinAnnotationExportOptions{
				CreatedAfter: pageMerlinCreatedAfter, CreatedAfterID: pageMerlinAnnotationID,
				ActionUpdatedThrough: state.UpdatedAfter, ActionUpdatedThroughID: state.ActionID, Limit: limit,
			})
			if err != nil {
				return err
			}
		}
		if len(batch.Actions) == 0 && len(riskTypeAnnotations) == 0 && len(merlinAnnotations) == 0 {
			return postHeartbeatIfDue(ctx, opts, statePath, state, now)
		}

		payload := newPayload(opts, batch.Sessions, batch.Actions, batch.Receipts, riskTypeAnnotations, batch.ReceiptChainAnchor, now)
		payload.MerlinAnnotations = merlinAnnotations
		addAuthority(&payload, opts, state, now)
		addInventory(&payload, opts)
		addHookActions(&payload, opts)
		addHealth(&payload, opts)

		body, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		// Authority is independently retryable. Do not skip an otherwise valid
		// minimum ledger batch just because the optional report filled it up.
		if limit == 1 && len(body) > MaxPayloadBytes && payload.Device != nil && (payload.Device.Authority != nil || payload.Device.HookInventory != nil || payload.Device.HookActions != nil || payload.Device.Health != nil) {
			// The small hook and health reports go if they fit once the larger
			// blocks are off; otherwise they wait for the next post too.
			dropAuthority(&payload)
			body, err = json.Marshal(payload)
			if err != nil {
				return err
			}
			if len(body) > MaxPayloadBytes && payload.Device.HookActions != nil {
				dropHookActions(&payload)
				body, err = json.Marshal(payload)
				if err != nil {
					return err
				}
			}
			if len(body) > MaxPayloadBytes && payload.Device.Health != nil {
				dropHealth(&payload)
				body, err = json.Marshal(payload)
				if err != nil {
					return err
				}
			}
		}
		if reason := payloadLimitViolation(payload, len(body)); reason != "" {
			if limit == 1 {
				return advancePastMinimumBatch(ctx, store, statePath, batch, state, reason, nil)
			}
			nextLimit := reducedBatchLimit(limit)
			opts.Diagnostic.Printf(
				"managed stream payload exceeds hosted limits (%s); reducing batch limit from %d to %d\n",
				reason,
				limit,
				nextLimit,
			)
			limit = nextLimit
			continue
		}

		result, err := post(ctx, opts, body)
		if err != nil {
			var hostedErr *hostedIngestError
			if errors.As(err, &hostedErr) && shouldRetryWithSmallerBatch(hostedErr.StatusCode) {
				if limit == 1 {
					return err
				}
				nextLimit := reducedBatchLimit(limit)
				opts.Diagnostic.Printf(
					"managed stream hosted ingest returned status %d; reducing batch limit from %d to %d\n",
					hostedErr.StatusCode,
					limit,
					nextLimit,
				)
				limit = nextLimit
				continue
			}
			return err
		}
		ackInventory(opts, payload, result, now)
		ackHookActions(payload)
		ackHealth(payload)
		// Before the cursor moves past this batch, so a crash re-sends it.
		if err := recordStoredAsSent(ctx, store, &state, batch, result, pageUpdatedAfter, pageActionID); err != nil {
			return err
		}

		// The hosted ledger accepted a post with this token — proof the
		// credential works, which is what breadcrumb-clearing needs.
		if opts.OnFlushSuccess != nil {
			opts.OnFlushSuccess()
		}

		// Reductions are multiplicative and per-region; recovery is additive
		// (AIMD, like TCP), so a drain neither stays pinned at tiny batches nor
		// oscillates against the same wide receipt range it just backed off from.
		if limit < maxLimit {
			limit++
		}

		state.LastHeartbeatAttemptAt = now.Format(time.RFC3339Nano)
		state.LastHeartbeatAt = now.Format(time.RFC3339Nano)
		recordReport(&state, payload, now)
		if batch.Cursor != nil {
			cursorAt := batch.Cursor.UpdatedAt.UTC()
			safeAt, safeID := clampCursor(cursorAt, batch.Cursor.ActionID, now)
			// Never regress the persisted cursor: advancePastMinimumBatch may have
			// deliberately advanced it past a poison row, and clamping back behind
			// that row would re-fetch it (and re-fail) until it ages out of the
			// lag window.
			if cursorAdvances(state, safeAt, safeID) {
				state.UpdatedAfter = &safeAt
				state.ActionID = safeID
			}
			pageUpdatedAfter = &cursorAt
			pageActionID = batch.Cursor.ActionID
		}
		if riskTypeCursor != nil {
			cursorAt := riskTypeCursor.CreatedAt.UTC()
			safeAt, safeID := clampCursor(cursorAt, riskTypeCursor.AnnotationID, now)
			if riskTypeCursorAdvances(state, safeAt, safeID) {
				state.RiskTypeCreatedAfter = &safeAt
				state.RiskTypeAnnotationID = safeID
			}
			pageRiskTypeCreatedAfter = &cursorAt
			pageRiskTypeAnnotationID = riskTypeCursor.AnnotationID
		}
		if merlinCursor != nil {
			cursorAt := merlinCursor.CreatedAt.UTC()
			safeAt, safeID := clampCursor(cursorAt, merlinCursor.AnnotationID, now)
			if state.MerlinCreatedAfter == nil || safeAt.After(*state.MerlinCreatedAfter) || (safeAt.Equal(*state.MerlinCreatedAfter) && safeID > state.MerlinAnnotationID) {
				state.MerlinCreatedAfter, state.MerlinAnnotationID = &safeAt, safeID
			}
			pageMerlinCreatedAfter, pageMerlinAnnotationID = &cursorAt, merlinCursor.AnnotationID
		}
		if err := SaveState(statePath, state); err != nil {
			return err
		}
		// Keep draining: one call empties the queue instead of shipping a
		// single batch per tick. A 40-subagent burst generates events ~20x
		// faster than one capped batch per 10s interval can ship them, which
		// left the hosted dashboard reading a partial session for ~45 minutes
		// (ENG-474). The cursor is persisted per batch, so an interrupted
		// drain resumes where it stopped.
	}
}

func postHeartbeatIfDue(ctx context.Context, opts Options, statePath string, state State, now time.Time) error {
	if !heartbeatDue(state.LastHeartbeatAttemptAt, heartbeatInterval(opts.HeartbeatInterval), now) {
		return nil
	}

	state.LastHeartbeatAttemptAt = now.Format(time.RFC3339Nano)
	if err := SaveState(statePath, state); err != nil {
		return err
	}

	payload := newPayload(opts, nil, nil, nil, nil, nil, now)
	addAuthority(&payload, opts, state, now)
	addInventory(&payload, opts)
	addHookActions(&payload, opts)
	addHealth(&payload, opts)
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	result, err := post(ctx, opts, body)
	if err != nil {
		return err
	}
	ackInventory(opts, payload, result, now)
	ackHookActions(payload)
	ackHealth(payload)

	if opts.OnFlushSuccess != nil {
		opts.OnFlushSuccess()
	}
	state.LastHeartbeatAt = now.Format(time.RFC3339Nano)
	recordReport(&state, payload, now)
	return SaveState(statePath, state)
}

func newPayload(
	opts Options,
	sessions []sqlite.LedgerRecord,
	actions []sqlite.LedgerRecord,
	receipts []sqlite.LedgerRecord,
	riskTypeAnnotations []sqlite.RiskTypeAnnotationRecord,
	receiptChainAnchor *sqlite.LedgerReceiptChainAnchor,
	now time.Time,
) Payload {
	payload := Payload{
		SchemaVersion:       SchemaVersion,
		InstallationID:      opts.InstallationID,
		BatchID:             "batch_" + uuid.NewString(),
		SentAt:              now.Format(time.RFC3339Nano),
		Sessions:            markRuntimeKind(nonNilRecords(sessions), opts.SessionRuntimeKind),
		Actions:             nonNilRecords(actions),
		Receipts:            nonNilRecords(receipts),
		RiskTypeAnnotations: riskTypeAnnotations,
		ReceiptChainAnchor:  receiptChainAnchor,
	}
	// Resolve the deployment version per flush so an in-place package upgrade
	// is reflected without restarting the daemon.
	label := strings.TrimSpace(opts.DeviceLabel)
	userEmail := strings.TrimSpace(opts.UserEmail)
	cliVersion := strings.TrimSpace(opts.CLIVersion)
	deploymentVersion := ""
	if opts.DeploymentVersion != nil {
		deploymentVersion = strings.TrimSpace(opts.DeploymentVersion())
	}
	// Hook health resolves per flush too: it is exactly the fact that must not
	// go stale when someone deletes the drop-in under a running daemon.
	var hooksPresent, disabledAllHooks *bool
	if opts.HooksFact != nil {
		if fact, ok := opts.HooksFact(); ok {
			hooksPresent = &fact.Present
			disabledAllHooks = &fact.DisabledAllHooks
		}
	}
	// The device key resolves per flush as well, because its ingredients
	// arrive late: the first flushes after login can race networking, and the
	// resolver reports empty until the workspace answers.
	deviceKey := ""
	if opts.DeviceKey != nil {
		deviceKey = strings.TrimSpace(opts.DeviceKey())
	}
	claudeAccountID := ""
	if opts.ClaudeAccountID != nil {
		claudeAccountID = strings.TrimSpace(opts.ClaudeAccountID())
	}
	var agents *[]agentinventory.Agent
	var agentsReportedAt string
	if opts.AgentsFact != nil {
		if fact, ok := opts.AgentsFact(); ok && fact.ReportedAt != "" {
			list := fact.Agents
			if list == nil {
				list = []agentinventory.Agent{}
			}
			agents, agentsReportedAt = &list, fact.ReportedAt
		}
	}
	if agents != nil || label != "" || deploymentVersion != "" || cliVersion != "" || userEmail != "" || hooksPresent != nil || deviceKey != "" || claudeAccountID != "" {
		payload.Device = &Device{
			Label:             label,
			DeploymentVersion: deploymentVersion,
			CLIVersion:        cliVersion,
			UserEmail:         userEmail,
			HooksPresent:      hooksPresent,
			DisabledAllHooks:  disabledAllHooks,
			DeviceKey:         deviceKey,
			ClaudeAccountID:   claudeAccountID,
			Agents:            agents,
			AgentsReportedAt:  agentsReportedAt,
		}
	}
	return payload
}

func nonNilRecords(records []sqlite.LedgerRecord) []sqlite.LedgerRecord {
	if records != nil {
		return records
	}
	return []sqlite.LedgerRecord{}
}

// markRuntimeKind puts kind on each session that has no runtime_kind of its
// own. The store never writes that column, so today every session takes it.
// The hosted ingest has accepted the field since before any CLI sent it, so
// an older API stores it too.
func markRuntimeKind(sessions []sqlite.LedgerRecord, kind string) []sqlite.LedgerRecord {
	kind = strings.TrimSpace(kind)
	if kind == "" {
		return sessions
	}
	for _, session := range sessions {
		if own, _ := session["runtime_kind"].(string); strings.TrimSpace(own) == "" {
			session["runtime_kind"] = kind
		}
	}
	return sessions
}

// ingestResult is what a hosted ingest response says about the accepted
// rows. Altered is nil when the server does not report alterations at all.
type ingestResult struct {
	TurnRecoveryBefore *string      `json:"turn_recovery_before"`
	Quarantined        []ingestRow  `json:"quarantined"`
	Altered            *[]ingestRow `json:"altered"`
	// InventorySources is apart from the row verdicts above; absent means no
	// source was acknowledged.
	InventorySources []InventoryAck `json:"inventory_sources"`
}

type ingestRow struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

const maxIngestResponseBytes = 1 << 20

func post(ctx context.Context, opts Options, body []byte) (ingestResult, error) {
	endpoint, err := endpointURL(opts.CloudURL)
	if err != nil {
		return ingestResult{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return ingestResult{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Kontext-Turn-Recovery", "v1")
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(opts.InstallToken))

	client := opts.HTTPClient
	if client == nil {
		client = cloudhttp.NewClient(DefaultTimeoutFromEnv())
	}
	resp, err := client.Do(req)
	if err != nil {
		return ingestResult{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ingestResult{}, &hostedIngestError{
			StatusCode: resp.StatusCode,
			Body:       responseBodySummary(resp.Body),
		}
	}
	// The post succeeded either way. A body this client cannot read only
	// means the batch is not known to be stored as sent.
	var result ingestResult
	if data, err := io.ReadAll(io.LimitReader(resp.Body, maxIngestResponseBytes)); err == nil {
		if err := json.Unmarshal(data, &result); err != nil {
			result = ingestResult{}
		}
	}
	if result.TurnRecoveryBefore != nil {
		value := *result.TurnRecoveryBefore
		before := time.Time{}
		valid := value == ""
		if value != "" {
			parsed, err := time.Parse(time.RFC3339Nano, value)
			if err == nil && !parsed.After(time.Now().Add(5*time.Minute)) {
				before = parsed
				valid = true
			}
		}
		if valid {
			store, err := sqlite.OpenStore(opts.DBPath)
			if err == nil {
				err = store.SetHistoricalTurnRecoveryBefore(ctx, before)
				store.Close()
			}
			if err != nil {
				diagnostic.LogAlways(opts.Diagnostic, "turn recovery directive persistence failed: %v\n", err)
			}
		}
	}
	return result, nil
}

// recordStoredAsSent marks the actions of an accepted batch that the hosted
// ledger does not hold exactly as sent, so ledger retention never deletes
// the only full copy: quarantined rows, rows it altered (a receipt counts
// for its action), and every action of a batch answered without an
// alteration report once reports have begun. The first report starts the
// verified range at this page's position; nothing exported before it is
// known to be stored as sent.
func recordStoredAsSent(ctx context.Context, store *sqlite.Store, state *State, batch sqlite.LedgerBatch, result ingestResult, pageAfter *time.Time, pageAfterID string) error {
	receiptActions := map[string]string{}
	for _, receipt := range batch.Receipts {
		id, _ := receipt["id"].(string)
		actionID, _ := receipt["action_id"].(string)
		receiptActions[id] = actionID
	}
	actionIDs := func(rows []ingestRow) []string {
		var ids []string
		for _, row := range rows {
			switch row.Kind {
			case "authorization_action":
				ids = append(ids, row.ID)
			case "authorization_receipt":
				if actionID := receiptActions[row.ID]; actionID != "" {
					ids = append(ids, actionID)
				}
			}
		}
		return ids
	}
	if err := store.RecordLedgerExportSkips(ctx, actionIDs(result.Quarantined), "hosted_quarantined"); err != nil {
		return err
	}
	if result.Altered != nil {
		if state.VerifiedAfter == nil {
			start := time.Unix(0, 0).UTC()
			if pageAfter != nil {
				start = pageAfter.UTC()
			}
			state.VerifiedAfter, state.VerifiedAfterID = &start, pageAfterID
		}
		return store.RecordLedgerExportSkips(ctx, actionIDs(*result.Altered), "hosted_altered")
	}
	if state.VerifiedAfter == nil {
		return nil
	}
	var all []string
	for _, action := range batch.Actions {
		if id, _ := action["id"].(string); id != "" {
			all = append(all, id)
		}
	}
	return store.RecordLedgerExportSkips(ctx, all, "hosted_unverified")
}

type hostedIngestError struct {
	StatusCode int
	Body       string
}

func (e *hostedIngestError) Error() string {
	body := redactHostedErrorBody(e.Body)
	if body == "" {
		return fmt.Sprintf("hosted ledger ingest failed: status %d", e.StatusCode)
	}
	return fmt.Sprintf("hosted ledger ingest failed: status %d: %s", e.StatusCode, body)
}

func redactHostedErrorBody(body string) string {
	redacted := hostedErrorSecretPattern.ReplaceAllString(strings.TrimSpace(body), `${1}[REDACTED]${3}`)
	return diagnostic.Redact(redacted)
}

func batchLimit(limit int) int {
	if limit <= 0 {
		return DefaultBatchLimit
	}
	if limit > DefaultBatchLimit {
		return DefaultBatchLimit
	}
	return limit
}

func reducedBatchLimit(limit int) int {
	next := limit / 2
	if next < 1 {
		return 1
	}
	return next
}

func shouldRetryWithSmallerBatch(statusCode int) bool {
	return statusCode == http.StatusRequestEntityTooLarge
}

func payloadLimitViolation(payload Payload, bodyBytes int) string {
	switch {
	case len(payload.Sessions) > maxPayloadSessions:
		return fmt.Sprintf("agent_sessions=%d exceeds max %d", len(payload.Sessions), maxPayloadSessions)
	case len(payload.Actions) > maxPayloadActions:
		return fmt.Sprintf("authorization_actions=%d exceeds max %d", len(payload.Actions), maxPayloadActions)
	case len(payload.Receipts) > maxPayloadReceipts:
		return fmt.Sprintf("authorization_receipts=%d exceeds max %d", len(payload.Receipts), maxPayloadReceipts)
	case len(payload.MerlinAnnotations) > maxPayloadRiskTypeAnnotations:
		return "merlin_annotations exceeds limit"
	case len(payload.RiskTypeAnnotations) > maxPayloadRiskTypeAnnotations:
		return fmt.Sprintf("risk_type_annotations=%d exceeds max %d", len(payload.RiskTypeAnnotations), maxPayloadRiskTypeAnnotations)
	case bodyBytes > MaxPayloadBytes:
		return fmt.Sprintf("body_bytes=%d exceeds max %d", bodyBytes, MaxPayloadBytes)
	default:
		return ""
	}
}

func advancePastMinimumBatch(ctx context.Context, store *sqlite.Store, statePath string, batch sqlite.LedgerBatch, state State, reason string, cause error) error {
	if batch.Cursor == nil {
		if cause != nil {
			return cause
		}
		return fmt.Errorf("managed stream minimum batch rejected: %s", reason)
	}
	// Record the skip before advancing past it, so retention never treats a
	// row the hosted ledger did not accept as exported. A crash in between
	// re-fetches the batch and records it again.
	var actionIDs []string
	for _, action := range batch.Actions {
		if id, _ := action["id"].(string); id != "" {
			actionIDs = append(actionIDs, id)
		}
	}
	if err := store.RecordLedgerExportSkips(ctx, actionIDs, reason); err != nil {
		return err
	}
	if err := saveCursor(statePath, batch, state); err != nil {
		return err
	}
	if cause != nil {
		return fmt.Errorf("managed stream advanced cursor past rejected minimum batch (%s): %w", reason, cause)
	}
	return fmt.Errorf("managed stream advanced cursor past oversized minimum batch: %s", reason)
}

// saveCursor persists the TRUE cursor, without the safety lag. It is only
// used to advance past a poison minimum batch — clamping there could pin the
// cursor before the rejected row and re-fetch it forever.
func saveCursor(statePath string, batch sqlite.LedgerBatch, state State) error {
	updatedAfter := batch.Cursor.UpdatedAt.UTC()
	state.UpdatedAfter = &updatedAfter
	state.ActionID = batch.Cursor.ActionID
	return SaveState(statePath, state)
}

// clampCursor holds the persisted cursor back to now-cursorSafetyLag so rows
// whose writes commit after the flush read (but with an earlier timestamp
// stamp) are re-scanned on the next flush instead of being skipped forever.
// A clamped cursor does not correspond to a stored row, so the id tiebreak
// is cleared.
func clampCursor(cursorAt time.Time, actionID string, now time.Time) (time.Time, string) {
	maxSafe := now.Add(-cursorSafetyLag)
	if cursorAt.After(maxSafe) {
		return maxSafe, ""
	}
	return cursorAt, actionID
}

// cursorAdvances reports whether (at, id) sorts strictly after the cursor
// already persisted in state, matching the (updated_at_cursor_key, id)
// export ordering.
func cursorAdvances(state State, at time.Time, id string) bool {
	if state.UpdatedAfter == nil {
		return true
	}
	if at.After(*state.UpdatedAfter) {
		return true
	}
	return at.Equal(*state.UpdatedAfter) && id > state.ActionID
}

func riskTypeCursorAdvances(state State, at time.Time, id string) bool {
	if state.RiskTypeCreatedAfter == nil {
		return true
	}
	if at.After(*state.RiskTypeCreatedAfter) {
		return true
	}
	return at.Equal(*state.RiskTypeCreatedAfter) && id > state.RiskTypeAnnotationID
}

func parseStateUpdatedAfter(value string) (time.Time, error) {
	if parsed, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return parsed, nil
	}
	for _, layout := range []string{
		"2006-01-02T15:04:05.999999999",
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05",
	} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed, nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid timestamp %q", value)
}

func responseBodySummary(body io.Reader) string {
	data, err := io.ReadAll(io.LimitReader(body, maxErrorBodyBytes+1))
	if err != nil {
		return ""
	}
	truncated := len(data) > maxErrorBodyBytes
	if truncated {
		data = data[:maxErrorBodyBytes]
	}
	summary := strings.Join(strings.Fields(string(data)), " ")
	if truncated {
		summary += "..."
	}
	return summary
}

func endpointURL(cloudURL string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(cloudURL))
	if err != nil {
		return "", err
	}
	parsed.Path = DefaultEndpoint
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return parsed.String(), nil
}

func DefaultStatePath() string {
	if path := strings.TrimSpace(os.Getenv(envStatePath)); path != "" {
		return path
	}
	if dir, err := os.UserConfigDir(); err == nil && dir != "" {
		return filepath.Join(dir, "Kontext", "managed-observe", "stream-state.json")
	}
	return filepath.Join("managed-observe", "stream-state.json")
}

func DefaultStatePathForDB(dbPath string) string {
	if path := strings.TrimSpace(os.Getenv(envStatePath)); path != "" {
		return path
	}
	if dbPath = strings.TrimSpace(dbPath); dbPath != "" {
		return filepath.Join(filepath.Dir(dbPath), "stream-state.json")
	}
	return DefaultStatePath()
}

func DefaultIntervalFromEnv() time.Duration {
	if value := strings.TrimSpace(os.Getenv(envInterval)); value != "" {
		if parsed, err := time.ParseDuration(value); err == nil && parsed > 0 {
			return parsed
		}
	}
	return DefaultInterval
}

func DefaultTimeoutFromEnv() time.Duration {
	if value := strings.TrimSpace(os.Getenv(envTimeout)); value != "" {
		if parsed, err := time.ParseDuration(value); err == nil && parsed > 0 {
			return parsed
		}
	}
	return DefaultTimeout
}

func heartbeatInterval(value time.Duration) time.Duration {
	if value > 0 {
		return value
	}
	return DefaultHeartbeatInterval
}

func heartbeatDue(lastAttemptAt string, interval time.Duration, now time.Time) bool {
	if strings.TrimSpace(lastAttemptAt) == "" {
		return true
	}
	parsed, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(lastAttemptAt))
	if err != nil {
		return true
	}
	return !parsed.Add(interval).After(now)
}

func LoadState(path string) (State, error) {
	data, err := busyfile.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return State{}, nil
		}
		return State{}, err
	}
	var state State
	var persisted persistedState
	if err := json.Unmarshal(data, &persisted); err != nil {
		return State{}, err
	}
	if updatedAfter := strings.TrimSpace(persisted.UpdatedAfter); updatedAfter != "" {
		parsed, err := parseStateUpdatedAfter(updatedAfter)
		if err != nil {
			return State{}, fmt.Errorf("parse managed stream state: %w", err)
		}
		state.UpdatedAfter = &parsed
	}
	state.LastReport, state.LastAuthorityAt = persisted.LastReport, persisted.LastAuthorityAt
	state.ActionID = strings.TrimSpace(persisted.ActionID)
	if createdAfter := strings.TrimSpace(persisted.RiskTypeCreatedAfter); createdAfter != "" {
		parsed, err := parseStateUpdatedAfter(createdAfter)
		if err != nil {
			return State{}, fmt.Errorf("parse managed stream risk-type state: %w", err)
		}
		state.RiskTypeCreatedAfter = &parsed
	}
	state.RiskTypeAnnotationID = strings.TrimSpace(persisted.RiskTypeAnnotationID)
	if value := strings.TrimSpace(persisted.MerlinCreatedAfter); value != "" {
		parsed, err := parseStateUpdatedAfter(value)
		if err != nil {
			return State{}, fmt.Errorf("parse managed stream Merlin state: %w", err)
		}
		state.MerlinCreatedAfter = &parsed
	}
	state.MerlinAnnotationID = strings.TrimSpace(persisted.MerlinAnnotationID)
	state.LastHeartbeatAttemptAt = strings.TrimSpace(persisted.LastHeartbeatAttemptAt)
	state.LastHeartbeatAt = strings.TrimSpace(persisted.LastHeartbeatAt)
	if value := strings.TrimSpace(persisted.VerifiedAfter); value != "" {
		parsed, err := parseStateUpdatedAfter(value)
		if err != nil {
			return State{}, fmt.Errorf("parse managed stream verified state: %w", err)
		}
		state.VerifiedAfter = &parsed
	}
	state.VerifiedAfterID = strings.TrimSpace(persisted.VerifiedAfterID)
	return state, nil
}

func SaveState(path string, state State) error {
	persisted := persistedState{
		LastReport: state.LastReport, LastAuthorityAt: state.LastAuthorityAt,
		MerlinAnnotationID:     strings.TrimSpace(state.MerlinAnnotationID),
		ActionID:               strings.TrimSpace(state.ActionID),
		RiskTypeAnnotationID:   strings.TrimSpace(state.RiskTypeAnnotationID),
		LastHeartbeatAttemptAt: strings.TrimSpace(state.LastHeartbeatAttemptAt),
		LastHeartbeatAt:        strings.TrimSpace(state.LastHeartbeatAt),
	}
	if state.UpdatedAfter != nil {
		persisted.UpdatedAfter = state.UpdatedAfter.UTC().Format(time.RFC3339Nano)
	}
	if state.RiskTypeCreatedAfter != nil {
		persisted.RiskTypeCreatedAfter = state.RiskTypeCreatedAfter.UTC().Format(time.RFC3339Nano)
	}
	if state.MerlinCreatedAfter != nil {
		persisted.MerlinCreatedAfter = state.MerlinCreatedAfter.UTC().Format(time.RFC3339Nano)
	}
	if state.VerifiedAfter != nil {
		persisted.VerifiedAfter = state.VerifiedAfter.UTC().Format(time.RFC3339Nano)
		persisted.VerifiedAfterID = strings.TrimSpace(state.VerifiedAfterID)
	}
	data, err := json.MarshalIndent(persisted, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeFileAtomic(path, data, ".stream-state-*.tmp")
}

func validateOptions(opts Options) error {
	if strings.TrimSpace(opts.DBPath) == "" {
		return errors.New("managed stream requires db path")
	}
	if strings.TrimSpace(opts.CloudURL) == "" {
		return errors.New("managed stream requires cloud url")
	}
	if strings.TrimSpace(opts.InstallationID) == "" {
		return errors.New("managed stream requires installation id")
	}
	if strings.TrimSpace(opts.InstallToken) == "" {
		return errors.New("managed stream requires install token")
	}
	return nil
}
