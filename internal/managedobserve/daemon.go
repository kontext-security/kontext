package managedobserve

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/kontext-security/kontext/internal/browserevents"
	"github.com/kontext-security/kontext/internal/cedarpolicy"
	"github.com/kontext-security/kontext/internal/claudeenv"
	"github.com/kontext-security/kontext/internal/claudemanaged"
	"github.com/kontext-security/kontext/internal/cloudhttp"
	"github.com/kontext-security/kontext/internal/configwatch"
	"github.com/kontext-security/kontext/internal/deviceid"
	"github.com/kontext-security/kontext/internal/diagnostic"
	"github.com/kontext-security/kontext/internal/endpointconfig"
	"github.com/kontext-security/kontext/internal/guard/app/server"
	guardhookruntime "github.com/kontext-security/kontext/internal/guard/hookruntime"
	"github.com/kontext-security/kontext/internal/guard/stepsafety"
	"github.com/kontext-security/kontext/internal/guard/store/sqlite"
	"github.com/kontext-security/kontext/internal/hook"
	"github.com/kontext-security/kontext/internal/installation"
	"github.com/kontext-security/kontext/internal/instancelock"
	"github.com/kontext-security/kontext/internal/ledgerping"
	"github.com/kontext-security/kontext/internal/managedconfig"
	"github.com/kontext-security/kontext/internal/managedstream"
	"github.com/kontext-security/kontext/internal/mcpconfig"
	"github.com/kontext-security/kontext/internal/payloadcapture"
	"github.com/kontext-security/kontext/internal/privacyfolder"
	"github.com/kontext-security/kontext/internal/runtimehost"
	"github.com/kontext-security/kontext/internal/tooloutput"
	"github.com/kontext-security/kontext/pkg/agentauthority"
)

type DaemonOptions struct {
	// streamCaptureConfiguration is the capture directive for a flush made
	// with the named enrolment's token.
	streamCaptureConfiguration func(owner string) payloadcapture.RuntimeConfiguration
	SocketPath                 string
	DBPath                     string
	// NoCodexRoute keeps the daemon from routing Codex through its proxy,
	// for a daemon run by hand next to a test that routes Codex itself.
	NoCodexRoute            bool
	IdleTimeout             time.Duration
	StreamStatePath         string
	StreamInterval          time.Duration
	StreamHTTPClient        *http.Client
	CedarPolicyCachePath    string
	EndpointConfigCachePath string
	// PolicyRefreshInterval and PolicyHTTPClient apply to the Cedar policy
	// refresh loop (test knobs; zero values use defaults).
	PolicyRefreshInterval         time.Duration
	PolicyHTTPClient              *http.Client
	EndpointConfigRefreshInterval time.Duration
	EndpointConfigHTTPClient      *http.Client
	ToolOutputHTTPClient          *http.Client
	AgentInventoryInterval        time.Duration
	Diagnostic                    diagnostic.Logger
	// BinaryVersion is this process's linked CLI version, used for startup
	// logging, daemon status, and the ledger's device.cli_version fact.
	BinaryVersion string
	// FallbackDeploymentVersion is reported to the ledger when no MDM
	// deployment-version marker exists (self-serve brew installs).
	FallbackDeploymentVersion string
	HomebrewUpdater           func(context.Context, managedconfig.LoadedConfig, diagnostic.Logger) <-chan struct{}
	BinaryWatchdog            func(context.Context, diagnostic.Logger) <-chan struct{}
	// annotationRewrite and ledgerPrune replace rewriteAnnotationTimes and
	// pruneExportedLedger in tests.
	annotationRewrite func(ctx context.Context, dbPath string) (int, error)
	ledgerPrune       func(ctx context.Context, opts DaemonOptions, dbPath string) error
	// stepSafety replaces the embedded model.
	stepSafety *stepsafety.Evaluator
}

var (
	managedSettingsDropInPath = claudemanaged.DefaultManagedSettingsDropInPath()
	managedSettingsFilePath   = claudemanaged.DefaultManagedSettingsPath()
	claudeUserSettingsPath    = func() (string, error) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return claudemanaged.UserSettingsPathNoCreate(home)
	}
)

// instanceLockWait covers a replacement that starts while the daemon it
// replaces is still on its way out.
var instanceLockWait = 5 * time.Second

// holdInstanceLock keeps one daemon on a socket: a live holder of the lock
// refuses the start, and so does anything still answering on the socket once the
// lock is held. A daemon that was leaving has gone by now, so what answers is
// staying, such as a daemon from a release that takes no lock.
func holdInstanceLock(socketPath string, log diagnostic.Logger) (func(), error) {
	release, err := takeInstanceLock(socketPath, log)
	if err != nil {
		return nil, err
	}
	if socketAnswers(socketPath, log) {
		release()
		return nil, fmt.Errorf("another process answers on %s", socketPath)
	}
	return release, nil
}

// socketAnswers reports whether something lives on the socket. A connect that
// is accepted says yes, and so does one that waits or finds the queue full,
// which is a busy daemon. Other failures read as no: a crash leaves the file
// behind with nothing listening, and that must not keep the next daemon out.
func socketAnswers(socketPath string, log diagnostic.Logger) bool {
	conn, err := net.DialTimeout("unix", socketPath, time.Second)
	if err != nil {
		log.Printf("managed-observe socket check: %v\n", err)
		return connectFailureMeansBusy(err)
	}
	_ = conn.Close()
	return true
}

// connectFailureMeansBusy is true for a full queue as well: Go counts EAGAIN, the
// answer on Linux, as a timeout.
func connectFailureMeansBusy(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// takeInstanceLock returns a no-op if the lock can't be taken at all, such as in
// a socket folder on a filesystem without file locks. The daemon then runs with
// only the socket check, because with no daemon every hook fails open.
func takeInstanceLock(socketPath string, log diagnostic.Logger) (func(), error) {
	lock, err := instancelock.Acquire(instancelock.PathForSocket(socketPath), instanceLockWait)
	if err == nil {
		return lock.Release, nil
	}
	var held *instancelock.HeldError
	if errors.As(err, &held) {
		return nil, fmt.Errorf("another daemon serves %s: %w", socketPath, err)
	}
	logAlways(log, "managed-observe daemon running without its instance lock: %v\n", err)
	return func() {}, nil
}

func RunDaemon(ctx context.Context, opts DaemonOptions) error {
	started := time.Now()
	binaryVersion := opts.BinaryVersion
	if binaryVersion == "" {
		binaryVersion = "dev"
	}
	opts.BinaryVersion = binaryVersion
	logAlways(opts.Diagnostic, "managed-observe daemon %s (pid %d) started\n", binaryVersion, os.Getpid())
	healLaunchAgentPriority(DefaultLabel(), opts.Diagnostic)

	loadedConfig, err := managedconfig.Load()
	if err != nil {
		if errors.Is(err, managedconfig.ErrNotManaged) {
			return err
		}
		return fmt.Errorf("load managed config: %w", err)
	}
	if expected := strings.TrimSpace(os.Getenv(EnvExpectedConfigScope)); expected != "" &&
		expected != string(loadedConfig.Scope) {
		// An MDM config appeared after this agent was installed (system scope
		// outranks user scope). Park instead of serving the wrong config —
		// exiting would just make launchd KeepAlive restart-loop us.
		fmt.Fprintf(os.Stderr,
			"managed config scope is %q but this agent was installed for %q — parking; run `kontext setup --uninstall` to remove this agent\n",
			loadedConfig.Scope, expected)
		<-ctx.Done()
		return nil
	}
	if err := requireManagedHooksForLegacyCowork(loadedConfig.Config, loadedConfig.Scope); err != nil {
		return err
	}
	// Trimmed as the host trims it before it binds: this path names the lock too.
	socketPath := strings.TrimSpace(opts.SocketPath)
	if socketPath == "" {
		socketPath = DefaultSocketPath()
	}
	if err := EnsureSocketDir(socketPath); err != nil {
		return fmt.Errorf("prepare managed observe socket dir: %w", err)
	}
	// Before anything else that changes state: a second daemon must not migrate
	// the config, open the store or take the socket over. The socket's folder
	// comes first because the lock lives there, under that folder's owner check.
	releaseInstance, err := holdInstanceLock(socketPath, opts.Diagnostic)
	if err != nil {
		return err
	}
	defer releaseInstance()
	loadedConfig = migrateSelfServeModeToRemote(loadedConfig, opts.Diagnostic)
	installationState, err := installation.EnsureFile(installationPathForScope(loadedConfig.Scope))
	if err != nil {
		return fmt.Errorf("ensure installation identity: %w", err)
	}

	dbPath := opts.DBPath
	if dbPath == "" {
		dbPath = DefaultDBPath()
	}

	startupToken, err := managedconfig.ResolveInstallToken(ctx, loadedConfig.Config.Credentials.InstallTokenRef)
	if err != nil {
		// Leave a breadcrumb: under launchd this exit is otherwise invisible
		// (doctor would only see "daemon: not running" with no cause). A
		// locked login keychain at boot is the typical trigger.
		if breadcrumbErr := WriteStartupError(dbPath, err.Error()); breadcrumbErr != nil {
			opts.Diagnostic.Printf("write startup-error breadcrumb: %v\n", breadcrumbErr)
		}
		return fmt.Errorf("resolve install token: %w", err)
	}
	// Token resolved — clear any stale startup breadcrumb from a prior boot.
	if previous := LoadAuthError(dbPath); previous != nil && previous.Kind == "startup" {
		if err := ClearAuthError(dbPath); err != nil {
			opts.Diagnostic.Printf("clear startup-error breadcrumb: %v\n", err)
		}
	}

	if err := cleanupStaleSessions(ctx, dbPath, idleTimeoutOrDefault(opts.IdleTimeout)); err != nil {
		opts.Diagnostic.Printf("managed observe cleanup: %v\n", err)
	}

	// A mode this build cannot name means the install is newer than the running
	// binary — a downgrade. The config loader already fell back to observe so
	// the daemon still boots and still reports; this is the only place that
	// says why, so it logs unconditionally rather than behind a diagnostic
	// flag.
	if unsupported := loadedConfig.Config.UnsupportedMode; unsupported != "" {
		logAlways(opts.Diagnostic,
			"managed config declares mode %q, which this build (%s) does not implement; running in %q — the installed binary is older than the install that wrote this config\n",
			unsupported, binaryVersion, loadedConfig.Config.Mode)
	}

	// The deployment-level mode from managed.json drives every hook edge:
	// observe records would-decisions, enforce returns real denies, remote
	// defers to the fetched policy deployment's rollout mode so the posture
	// can be flipped from the dashboard without touching the install.
	mode, err := guardhookruntime.ParseMode(loadedConfig.Config.Mode)
	if err != nil {
		return fmt.Errorf("parse managed mode: %w", err)
	}
	cedarEnforcement := server.CedarEnforcementOff
	switch mode {
	case guardhookruntime.ModeEnforce:
		cedarEnforcement = server.CedarEnforcementStatic
	case guardhookruntime.ModeRemote:
		cedarEnforcement = server.CedarEnforcementRemote
	}

	cedarCachePath := opts.CedarPolicyCachePath
	if cedarCachePath == "" {
		cedarCachePath = cedarpolicy.DefaultCachePathForDB(dbPath)
	}
	cedarCache := cedarpolicy.NewCache(cedarCachePath, 0)
	if err := cedarCache.Load(); err != nil {
		cedarCache.MarkInvalid(err)
		opts.Diagnostic.Printf("cedar policy cache load: %v\n", err)
	} else if status := cedarCache.Current().Status; status.CatalogMismatch {
		opts.Diagnostic.Printf("cedar policy cache load: %s\n", status.LastError)
	}
	cedarClient, err := cedarpolicy.NewClient(loadedConfig.Config.CloudURL, opts.PolicyHTTPClient)
	if err != nil {
		return fmt.Errorf("configure cedar policy client: %w", err)
	}
	cedarClient.Diagnostic = opts.Diagnostic
	endpointConfigCachePath := opts.EndpointConfigCachePath
	if endpointConfigCachePath == "" {
		endpointConfigCachePath = endpointconfig.DefaultCachePathForDB(dbPath)
	}
	endpointConfigCache := endpointconfig.NewCacheForDB(endpointConfigCachePath, dbPath)
	// A directive another enrolment or cloud confirmed never applies after
	// re-enrolment.
	endpointConfigCache.Bind(loadedConfig.Config.CloudURL, startupToken)
	if err := endpointConfigCache.Load(); err != nil {
		endpointConfigCache.MarkInvalid(err)
		opts.Diagnostic.Printf("endpoint configuration cache load: %v\n", err)
	}
	endpointConfigClient, err := endpointconfig.NewClient(loadedConfig.Config.CloudURL, opts.EndpointConfigHTTPClient)
	if err != nil {
		return fmt.Errorf("configure endpoint configuration client: %w", err)
	}
	startupCloudURL := loadedConfig.Config.CloudURL
	// liveOwner follows the install token the config names now: a
	// re-enrolment on the same cloud (MDM rewrites the config under a
	// running daemon) changes it without a restart.
	liveOwner := &liveEnrolment{owner: endpointconfig.Owner(startupToken)}
	installTokenSource := func(refreshCtx context.Context) (string, error) {
		loaded, err := managedconfig.Load()
		if err != nil {
			return "", err
		}
		// Every client here talks to the startup URL. A token from an
		// enrolment at another cloud never goes to it: that cloud's answer
		// couldn't confirm the new workspace, and the old one would receive
		// the new credential. A restart picks up the new URL.
		if !sameCloudURL(loaded.Config.CloudURL, startupCloudURL) {
			// No enrolment here owns the running directive any more: prompts
			// are held as opted out from now, not from the restart.
			liveOwner.set(ownerAtAnotherCloud)
			return "", errCloudURLChanged
		}
		token, err := managedconfig.ResolveInstallToken(refreshCtx, loaded.Config.Credentials.InstallTokenRef)
		if err == nil {
			liveOwner.set(endpointconfig.Owner(token))
		}
		return token, err
	}
	// Tool output compaction stays off until a confirmed configuration turns
	// it on: an unreachable, invalid or older configuration reads as off.
	compactionClient, err := tooloutput.NewClient(loadedConfig.Config.CloudURL, installationState.InstallationID, installTokenSource, opts.ToolOutputHTTPClient)
	if err != nil {
		return fmt.Errorf("configure tool output compaction client: %w", err)
	}
	codexReportClient, err := newCodexReportClient(loadedConfig.Config.CloudURL, installationState.InstallationID, installTokenSource, nil)
	if err != nil {
		return fmt.Errorf("configure codex route reports: %w", err)
	}
	endpointHealth := managedstream.NewHealthTracker()
	compactor := tooloutput.New(tooloutput.Options{
		Client:     compactionClient,
		Enabled:    func() bool { return endpointConfigCache.Current().Config.ToolOutputCompactionEnabled() },
		Dir:        tooloutput.DefaultDirForDB(dbPath),
		Diagnostic: opts.Diagnostic,
		OnFailOpen: func(err error) {
			if ctx.Err() == nil && !errors.Is(err, context.Canceled) {
				endpointHealth.RecordCompactionFailOpen(err)
			}
		},
	})

	// The browser extension's records wait here until the cloud has them.
	// A store that cannot be read leaves the browser extension unanswered
	// ("unavailable"), never the rest of the daemon: hooks and policy run on.
	browserStore, err := browserevents.OpenStore(browserevents.DefaultStorePath(dbPath))
	if err != nil {
		diagnostic.LogAlways(opts.Diagnostic, "browser activity: store unavailable, the browser extension is not recorded: %v\n", err)
		browserStore = nil
	}
	// Bound to the enrollment before it takes any record, so no record can
	// later leave under another workspace's token. If the token cannot be read
	// now, the store takes nothing until the sender binds it.
	browserTokens := sameCloudTokenSource(loadedConfig.Config.CloudURL)
	if browserStore != nil {
		// With the token read above: a second Keychain read would delay
		// the socket, and if it failed a reopened store would take records
		// under its old binding until the sender found out.
		bindBrowserStore(browserStore, startupToken, loadedConfig.Config.CloudURL, installationState.InstallationID, opts.Diagnostic)
	}
	browserChanged := make(chan struct{}, 1)
	browserLogf := func(format string, args ...any) { opts.Diagnostic.Printf(format+"\n", args...) }
	browserSender := &browserevents.Sender{
		Store:          browserStore,
		BaseURL:        loadedConfig.Config.CloudURL,
		InstallationID: installationState.InstallationID,
		Tokens:         browserTokens,
		HTTP:           cloudhttp.NewClient(30 * time.Second),
		Logf:           browserLogf,
		Warnf:          func(format string, args ...any) { diagnostic.LogAlways(opts.Diagnostic, format+"\n", args...) },
	}
	browserHandler := &browserevents.Handler{
		Store: browserStore,
		// A new connection sees an enrollment change at once, not only when
		// the sender next has rows to upload.
		Refresh: func(ctx context.Context) error {
			// Within the browser host's own deadline: a slow Keychain read
			// must not hold the connection.
			ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
			defer cancel()
			_, err := browserSender.Rebind(ctx)
			return err
		},
		CaptureMode: func() string { return browserCaptureMode(endpointConfigCache.Current(), liveOwner.get()) },
		Changed: func() {
			select {
			case browserChanged <- struct{}{}:
			default:
			}
		},
		Logf: browserLogf,
	}

	// Runtime evidence of Kontext's own hooks, for the hook inventory.
	hookEvidence := newHookRuntime()
	// Under a static observe posture the hook turns every deny into an
	// allow, the probe's too, so nothing is verified.
	hookEvidence.honoursDeny = mode != guardhookruntime.ModeObserve
	hookEvidence.policyRevision = func() string { return policyRevision(cedarCache.Current()) }
	// Evidence is kept only while the current enrolment's own settings turn
	// the hook inventory on, and is dropped with the hook results.
	hookEvidence.enabled = func() bool {
		snapshot := endpointConfigCache.Current()
		return snapshot.HookInventoryEnabled() && snapshot.Confirmed
	}
	turn := newTurnEnd()
	observeEvent := func(ctx context.Context, event hook.Event) {
		compactor.Observe(ctx, event)
		turn.observe(event)
	}
	host, err := runtimehost.Start(ctx, runtimehost.Options{
		AgentName:          managedconfig.Agent,
		DBPath:             dbPath,
		SocketPath:         socketPath,
		CedarPolicies:      cedarCache,
		CedarEnforcement:   cedarEnforcement,
		Mode:               mode,
		Diagnostic:         opts.Diagnostic,
		SkipInitialSession: true,
		StepSafety:         opts.stepSafety,
		// Async ingest: non-blocking hooks (PostToolUse, session lifecycle)
		// are acked immediately and written in the background. Synchronous
		// writes queue on the store's single SQLite connection, and under a
		// concurrent subagent burst that queueing blew the hook connection
		// deadline — Claude Code timed the hook out and the event was lost
		// (ENG-474). Decision-gating hooks (PreToolUse, UserPromptSubmit)
		// stay synchronous, and Shutdown drains pending writes.
		//
		// Decision recording is deferred the same way: the hook still waits
		// for the policy verdict (Cedar is in-memory and fast), but not for
		// classifier inference or the guard.db write. On a long-running
		// install the first write after idle drags cold pages of a large
		// database back from disk for seconds, which the hook client reads
		// as a dead daemon, so the call fails open without a policy check.
		// Close drains pending writes before the store shuts.
		AsyncDecisionRecording: true,
		CompactToolOutput:      compactor.Compact,
		OffersCompaction:       compactor.Offers,
		CodexProxy:             codexProxyAnswer(compactor),
		Browser:                browserHandler.Answer,
		ObserveEvent:           observeEvent,
		HoldFor:                enrolmentHold(started, enrolmentWait(opts.Diagnostic), cedarEnforcement, cedarCache),
		InterceptEvent:         hookEvidence.intercept,
		InterceptMarker:        HookVerifyMarker,
		EvaluatedEvent:         hookEvidence.evaluated,
	})
	if err != nil {
		return err
	}
	turn.pending = host.PendingRecords
	stopDeadline := &stopClock{}
	defer func() {
		closeCtx, cancel := stopDeadline.context()
		defer cancel()
		err := host.Close(closeCtx)
		if left := host.PendingRecords(); left > 0 {
			logAlways(opts.Diagnostic, "managed-observe daemon stopping with %d records not written: %v\n", left, err)
		} else if err != nil {
			logAlways(opts.Diagnostic, "managed-observe daemon stop: %v\n", err)
		}
	}()
	if err := WriteDaemonStatus(dbPath, binaryVersion); err != nil {
		opts.Diagnostic.Printf("write daemon-status breadcrumb: %v\n", err)
	}

	// Persisted endpoint configuration is conditional state only. Capture stays
	// at the privacy-safe default until this process receives a confirming 200
	// or matching 304 from the independent configuration endpoint.
	opts.EndpointConfigCachePath = endpointConfigCachePath
	opts.streamCaptureConfiguration = func(owner string) payloadcapture.RuntimeConfiguration {
		return captureConfiguration(endpointConfigCache.Current(), owner)
	}
	host.SetPayloadCaptureConfiguration(captureConfiguration(endpointConfigCache.Current(), liveOwner.get()))

	policyCtx, stopPolicyRefresh := context.WithCancel(ctx)
	var background sync.WaitGroup
	policyReady := make(chan struct{})
	authorityAvailable := make(chan struct{}, 1)
	authorityResend := make(chan struct{}, 1)
	hookAvailable := make(chan struct{}, 1)
	wakeHooks := func() {
		select {
		case hookAvailable <- struct{}{}:
		default:
		}
	}
	hookKeys := newHookKeyBox()
	hookKeys.wake = wakeHooks
	hookEvidence.mu.Lock()
	hookEvidence.verified = wakeHooks
	hookEvidence.mu.Unlock()
	// A re-enrolment on the same cloud holds prompts until the new
	// enrolment's own settings are confirmed, and moves the hook scan.
	liveOwner.mu.Lock()
	liveOwner.onChange = func() {
		host.SetPayloadCaptureConfiguration(captureConfiguration(endpointConfigCache.Current(), liveOwner.get()))
		wakeHooks()
	}
	liveOwner.mu.Unlock()
	var hookWatch hookSwitchWatch
	policyRefreshNow := make(chan struct{}, 1)
	endpointConfigRefreshNow := make(chan struct{}, 1)
	enrolment := &enrolmentRefresh{
		cache: cedarCache, now: policyRefreshNow, left: maxEnrolmentRefreshes,
		settings: endpointConfigCache, settingsNow: endpointConfigRefreshNow, settingsLeft: maxEnrolmentRefreshes,
	}
	cedarRefresher := cedarpolicy.Refresher{
		ClaimsAuthority:    cedarEnforcement.ClaimsAuthority,
		InitialRefreshDone: policyReady,
		RefreshNow:         policyRefreshNow,
		OnAuthorityScanAvailable: func() {
			select {
			case authorityResend <- struct{}{}:
			default:
			}
			select {
			case authorityAvailable <- struct{}{}:
			default:
			}
		},
		Client:     cedarClient,
		Cache:      cedarCache,
		Diagnostic: opts.Diagnostic,
		OnFailure: func(err error) {
			if policyCtx.Err() == nil && !errors.Is(err, context.Canceled) && !errors.Is(err, errCloudURLChanged) {
				endpointHealth.RecordPolicyPollFailure(err)
			}
		},
		TokenSource:    installTokenSource,
		InstallationID: installationState.InstallationID,
		Interval:       opts.PolicyRefreshInterval,
	}
	background.Add(1)
	go func() {
		defer background.Done()
		cedarRefresher.Run(policyCtx)
	}()
	var codexRouting *codexRouting
	if !opts.NoCodexRoute {
		codexRouting = newCodexRouting(dbPath, socketPath, opts.Diagnostic, codexReportClient.send)
	}
	streamStatePath := opts.StreamStatePath
	if streamStatePath == "" {
		streamStatePath = managedstream.DefaultStatePathForDB(dbPath)
	}
	inventoryStore := managedstream.OpenInventoryStore(managedstream.InventoryStatePath(streamStatePath), installationState.InstallationID)
	inventoryStore.HookChanged = func(changes []agentauthority.HookChange) {
		for _, change := range changes {
			// Unconditional: an admin follows hook changes in the log
			// without turning debug output on.
			logAlways(opts.Diagnostic, "hook inventory: %s\n", describeHookChange(change))
		}
	}
	// A decided opt-out drops pending hook results when it is seen, not
	// when the hook worker next runs: a restart in between could otherwise
	// confirm an opt-in first and upload results from before the opt-out.
	// Only the refresher's goroutine touches it after this first purge.
	hookPurge := hookOptOutPurge{discard: func() error {
		hookEvidence.reset()
		err := inventoryStore.DiscardHooks()
		if err != nil {
			opts.Diagnostic.Printf("hook inventory: discard pending results: %v\n", err)
		}
		return err
	}}
	startup := endpointConfigCache.Current()
	hookPurge.purge(startup.HookInventoryDecided(), startup.HookInventoryEnabled())
	// An admin's desired state for Kontext's hooks (ADR-0012), only from a
	// config the current enrolment confirmed: after a re-enrolment the cache
	// can still hold the previous workspace's.
	hookReconciler := newHookReconciler(func() (endpointconfig.HookState, string) {
		snapshot := endpointConfigCache.Current()
		owner := liveOwner.get()
		if owner == "" || snapshot.Owner != owner {
			return endpointconfig.UnmanagedHookState, ""
		}
		return snapshot.HookState(), owner
	})
	// A changed desired state, generation, nonce or enrolment runs a pass
	// at once.
	hookKick := make(chan struct{}, 1)
	lastHookState, lastHookOwner := hookReconciler.state()
	kickHooks := func() {
		if state, owner := hookReconciler.state(); !state.Equal(lastHookState) || owner != lastHookOwner {
			lastHookState, lastHookOwner = state, owner
			select {
			case hookKick <- struct{}{}:
			default:
			}
		}
	}
	endpointConfigRefresher := endpointconfig.Refresher{
		Client:     endpointConfigClient,
		Cache:      endpointConfigCache,
		Diagnostic: opts.Diagnostic,
		OnFailure: func(err error) {
			if policyCtx.Err() == nil && !errors.Is(err, context.Canceled) && !errors.Is(err, errCloudURLChanged) {
				endpointHealth.RecordConfigPollFailure(err)
			}
		},
		TokenSource:    installTokenSource,
		InstallationID: installationState.InstallationID,
		Interval:       opts.EndpointConfigRefreshInterval,
		RefreshNow:     endpointConfigRefreshNow,
		OnChanged: func(snapshot endpointconfig.Snapshot) {
			host.SetPayloadCaptureConfiguration(captureConfiguration(snapshot, liveOwner.get()))
			codexRouting.follow(snapshot)
			kickHooks()
			// The hook scan follows the switch now, not at the next hour.
			enabled, decided := snapshot.HookInventoryEnabled(), snapshot.HookInventoryDecided()
			changed := hookWatch.config(enabled, decided)
			hookPurge.follow(changed, decided, enabled)
			if changed {
				wakeHooks()
			}
		},
		OnApplied: func(token string) {
			if hookWatch.enrolment(token) {
				wakeHooks()
			}
			kickHooks()
		},
	}
	background.Add(1)
	go func() {
		defer background.Done()
		endpointConfigRefresher.Run(policyCtx)
	}()
	background.Add(1)
	go func() {
		defer background.Done()
		compactor.Run(policyCtx)
	}()
	if browserStore != nil {
		background.Add(1)
		go func() {
			defer background.Done()
			browserSender.Run(policyCtx, browserChanged)
		}()
	}
	background.Add(1)
	go func() {
		defer background.Done()
		codexRouting.run(policyCtx)
	}()

	// A rescan after hook changes refreshes the authority report too, so a
	// newly hooked agent does not wait for the hourly authority scan.
	inventoryHolder := &agentInventoryHolder{scope: loadedConfig.Scope, store: inventoryStore, rescan: make(chan struct{}, 1), afterRescan: func() {
		for _, signal := range []chan struct{}{authorityAvailable, hookAvailable} {
			select {
			case signal <- struct{}{}:
			default:
			}
		}
	}}
	inventoryReady := make(chan struct{})
	background.Add(1)
	go func() {
		defer background.Done()
		inventoryHolder.run(policyCtx, opts, dbPath, inventoryReady)
	}()

	authorityHolder := &authorityHolder{available: authorityAvailable, resend: authorityResend, enabled: func() bool { return cedarCache.Current().AuthorityScan }, known: func() bool { return cedarCache.Current().AuthorityScanKnown }}
	authorityHolder.scanner.BeginRead = authorityIOPolicy(opts.Diagnostic)
	authorityHolder.discard = func() {
		if err := inventoryStore.DiscardAuthority(); err != nil {
			opts.Diagnostic.Printf("authority scan: discard pending results: %v\n", err)
		}
	}
	authorityHolder.record = func(report agentauthority.Report) {
		if err := inventoryStore.RecordAuthority(report); err != nil {
			opts.Diagnostic.Printf("authority scan: record scan: %v\n", err)
		}
	}
	server.SetConnectorScan(authorityHolder.Fact)
	hookHolder := &hookHolder{
		keys:     hookKeys,
		evidence: hookEvidence,
		actions:  hookReconciler,
		switches: func() (bool, bool) {
			snapshot := endpointConfigCache.Current()
			return snapshot.HookInventoryEnabled(), snapshot.HookInventoryDecided()
		},
		// One snapshot says both that the switch is on and that the current
		// enrolment's own refresh confirmed it: after a re-enrolment the cache
		// can still hold the previous workspace's opt-in.
		// While uploads are held for a cloud change, no scan runs either: a
		// scan now would record the new enrolment's hooks under the old
		// workspace's key and opt-in.
		// The enrolment is read from the config now, not from the last
		// client to fetch a token: MDM can move the Mac to another
		// workspace on the same cloud between two token reads.
		authorized: func() bool {
			tokenCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			token, err := installTokenSource(tokenCtx)
			if err != nil || token != hookKeys.enrolment() {
				return false
			}
			return hookAuthorized(endpointConfigCache.Current(), token)
		},
		available:  hookAvailable,
		beginRead:  authorityHolder.scanner.BeginRead,
		ownBinary:  ownBinaryCheck(),
		generation: inventoryStore.HookGeneration,
		record: func(agent agentauthority.HookAgent, result agentauthority.SourceResult, keyTag string, generation uint64) {
			if err := inventoryStore.RecordHooks(agent, result, keyTag, generation); err != nil && !errors.Is(err, managedstream.ErrHooksDiscarded) {
				opts.Diagnostic.Printf("hook inventory: record scan: %v\n", err)
			}
		},
		discard: func() error {
			hookEvidence.reset()
			err := inventoryStore.DiscardHooks()
			if err != nil {
				opts.Diagnostic.Printf("hook inventory: discard pending results: %v\n", err)
			}
			return err
		},
	}
	hookHolder.keys.changed = func() { _ = hookHolder.discard() }
	if home, err := os.UserHomeDir(); err == nil {
		// A changed hook file wakes the scan within seconds; the hourly
		// scan stays the fallback (ENG-1105).
		watcher := configwatch.New(wakeHooks, configwatch.Options{Home: home})
		hookHolder.watch = watcher.Set
		defer watcher.Close()
	}
	background.Add(1)
	go func() {
		defer background.Done()
		select {
		case <-inventoryReady:
		case <-policyCtx.Done():
			return
		}
		hookHolder.run(policyCtx, inventoryHolder)
	}()
	authorityReady := make(chan struct{})
	background.Add(1)
	go func() {
		defer background.Done()
		for _, ready := range []chan struct{}{inventoryReady, policyReady} {
			select {
			case <-ready:
			case <-policyCtx.Done():
				return
			}
		}
		authorityHolder.run(policyCtx, inventoryHolder, authorityReady)
	}()
	streamCtx, stopStream := context.WithCancel(ctx)
	// The hook socket is serving by now. On the first start after an upgrade
	// this pass takes seconds to minutes on a large store, more than a hook
	// waits for the socket, which is why it isn't part of opening the store.
	annotationsRewritten := make(chan struct{})
	background.Add(1)
	go func() {
		defer background.Done()
		if rewriteAnnotationsUntilDone(streamCtx, opts, dbPath, annotationRewriteRetry) {
			close(annotationsRewritten)
		}
	}()
	streamErr := make(chan error, 1)
	background.Add(1)
	go func() {
		defer background.Done()
		// Keep the first heartbeat from racing the initial scan, and the first
		// export from reading annotations the pass hasn't rewritten yet.
		for _, ready := range []chan struct{}{authorityReady, annotationsRewritten} {
			select {
			case <-ready:
			case <-streamCtx.Done():
				return
			}
		}
		streamErr <- runManagedStream(streamCtx, opts, dbPath, startupCloudURL, installationState.InstallationID, inventoryHolder, authorityHolder, hookHolder, endpointHealth, enrolment.afterAcceptedPost, turn)
	}()
	defer func() {
		stopPolicyRefresh()
		stopStream()
		stopDeadline.start()
		// Past this point the queued records need the time more than a shadow
		// score does.
		time.AfterFunc(daemonStopBudget/2, host.StopScoring)
		waitForBackgroundWork(&background, opts.Diagnostic)
	}()
	background.Add(1)
	go func() {
		defer background.Done()
		runHookWatch(policyCtx, loadedConfig, opts.Diagnostic, inventoryHolder.requestRescan, hookWatchOptions{reconciler: hookReconciler, kick: hookKick})
	}()

	startUpdater := opts.HomebrewUpdater
	if startUpdater == nil {
		startUpdater = startHomebrewUpdater
	}
	upgraded := startUpdater(ctx, loadedConfig, opts.Diagnostic)

	startWatchdog := opts.BinaryWatchdog
	if startWatchdog == nil {
		startWatchdog = startBinaryWatchdog
	}
	binaryReplaced := startWatchdog(ctx, opts.Diagnostic)

	idleTimeout := opts.IdleTimeout
	if idleTimeout == 0 {
		idleTimeout = DefaultIdleTimeout()
	}
	prune := opts.ledgerPrune
	if prune == nil {
		prune = pruneExportedLedger
	}
	background.Add(1)
	go func() {
		defer background.Done()
		runCleanup(streamCtx, opts, dbPath, idleTimeout, prune, annotationsRewritten)
	}()

	for {
		select {
		case <-ctx.Done():
			return nil
		case _, ok := <-upgraded:
			if ok {
				return nil
			}
			upgraded = nil
		case _, ok := <-binaryReplaced:
			if ok {
				return nil
			}
			binaryReplaced = nil
		case err := <-streamErr:
			if err != nil {
				logAlways(opts.Diagnostic, "managed stream exited: %v\n", err)
				return fmt.Errorf("managed stream failed: %w", err)
			}
			return nil
		}
	}
}

// runCleanup closes idle sessions and prunes the ledger on a timer. It runs beside
// the daemon's main loop: on a busy store a tick can outlast the whole stop budget,
// and a stop has to start without waiting for it.
func runCleanup(ctx context.Context, opts DaemonOptions, dbPath string, idleTimeout time.Duration, prune func(context.Context, DaemonOptions, string) error, annotationsRewritten <-chan struct{}) {
	cleanup := time.NewTicker(cleanupInterval(idleTimeout))
	defer cleanup.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-cleanup.C:
			if err := cleanupStaleSessions(ctx, dbPath, idleTimeout); err != nil {
				opts.Diagnostic.Printf("managed observe cleanup: %v\n", err)
			}
			// The prune mirrors the export's reading of annotations, so it waits
			// for the same pass: a trimmed stamp could read as already uploaded.
			select {
			case <-annotationsRewritten:
				if err := prune(ctx, opts, dbPath); err != nil {
					opts.Diagnostic.Printf("managed observe ledger prune: %v\n", err)
				}
			default:
			}
		}
	}
}

// annotationRewriteRetry is how long a failed annotation rewrite waits before
// it tries again.
const annotationRewriteRetry = 30 * time.Second

// rewriteAnnotationsUntilDone reports whether the rewrite finished; it returns
// false only when ctx ended first. A failure is retried and not skipped: the
// export can't read these tables safely before the rewrite has finished, and
// whatever stops the rewrite, such as a locked or full disk, would stop the
// export's own open as well.
func rewriteAnnotationsUntilDone(ctx context.Context, opts DaemonOptions, dbPath string, retry time.Duration) bool {
	rewrite := opts.annotationRewrite
	if rewrite == nil {
		rewrite = rewriteAnnotationTimes
	}
	lastErr := ""
	for {
		started := time.Now()
		rewritten, err := rewrite(ctx, dbPath)
		if rewritten > 0 {
			logAlways(opts.Diagnostic, "rewrote %d annotation timestamps in %s\n", rewritten, time.Since(started).Round(time.Millisecond))
		}
		if err == nil {
			return true
		}
		if ctx.Err() != nil {
			return false
		}
		if msg := err.Error(); msg != lastErr {
			logAlways(opts.Diagnostic, "annotation timestamp rewrite: %v; export waits and it tries again\n", err)
			lastErr = msg
		}
		select {
		case <-time.After(retry):
		case <-ctx.Done():
			return false
		}
	}
}

// rewriteAnnotationTimes uses a store of its own: the hook path's store has one
// connection, and pages queued on it would hold up decisions.
func rewriteAnnotationTimes(ctx context.Context, dbPath string) (int, error) {
	store, err := sqlite.OpenStore(dbPath)
	if err != nil {
		return 0, err
	}
	defer store.Close()
	return store.RewriteAnnotationCreatedAt(ctx)
}

// errCloudURLChanged: the installation was enrolled at another cloud since
// the daemon started.
// ownerAtAnotherCloud names no enrolment at the startup cloud: the config
// moved to another cloud, so no confirmed directive here is its answer.
const ownerAtAnotherCloud = "another-cloud"

var errCloudURLChanged = errors.New("the Kontext cloud URL changed since the daemon started; it uses the new one after a restart")

// enrolledAtStartupCloud reports whether the managed config still names the
// cloud the daemon started with. A config that can't be read is no answer.
func enrolledAtStartupCloud(startupCloudURL string) bool {
	loaded, err := managedconfig.Load()
	return err == nil && sameCloudURL(loaded.Config.CloudURL, startupCloudURL)
}

func sameCloudURL(a, b string) bool {
	return strings.TrimRight(strings.TrimSpace(a), "/") == strings.TrimRight(strings.TrimSpace(b), "/")
}

// captureConfiguration is the snapshot's directive for the enrolment named
// by owner. Another enrolment's confirmed directive, the previous
// workspace's after a re-enrolment, is not this one's answer: until its own
// refresh confirms one, prompts are held as opted out.
func captureConfiguration(snapshot endpointconfig.Snapshot, owner string) payloadcapture.RuntimeConfiguration {
	if snapshot.Confirmed && owner != "" && snapshot.Owner != owner {
		fallback := payloadcapture.DefaultRuntimeConfiguration()
		fallback.PromptVeto = true
		return payloadcapture.SafeRuntimeConfiguration(fallback)
	}
	return payloadcapture.SafeRuntimeConfiguration(payloadcapture.RuntimeConfiguration{
		ConfiguredMode: snapshot.Configured.PayloadCaptureMode,
		EffectiveMode:  snapshot.Config.PayloadCaptureMode,
		ConfigIdentity: snapshot.ConfigIdentity,
		Confirmed:      snapshot.Confirmed,
		FallbackReason: snapshot.FallbackReason,
		// Off until a directive is confirmed: SafeRuntimeConfiguration also
		// clears it for an unconfirmed snapshot.
		WorkTypeClassification: snapshot.Config.WorkTypeClassificationEnabled(),
		PromptVeto:             snapshot.Status.PromptVeto,
	})
}

func requireManagedHooksForLegacyCowork(cfg managedconfig.Config, scope managedconfig.Scope) error {
	if !cfg.LegacyCoworkEnabled {
		return nil
	}
	foundHooks := false
	for _, path := range []string{managedSettingsDropInPath, managedSettingsFilePath} {
		state, err := managedObserveHooksState(path)
		if err != nil {
			return fmt.Errorf("check Claude Code managed hooks for cowork_enabled: %w", err)
		}
		if state.disabled {
			return fmt.Errorf("cowork_enabled is set but Claude Code hooks are disabled at %s; remove disableAllHooks before starting managed observe", path)
		}
		if state.hasHooks {
			foundHooks = true
		}
		// Older self-serve installs may still carry cowork_enabled and the
		// original five hooks. Keep those working while the async migration
		// requests approval for the two new completion observers. Health still
		// requires the complete current hook set.
		if scope == managedconfig.ScopeUser && path == managedSettingsDropInPath && !state.hasHooks {
			data, err := os.ReadFile(path)
			if err == nil && claudemanaged.IsManagedSettingsDropIn(data) {
				foundHooks = true
			}
		}
	}
	if foundHooks {
		return nil
	}
	return fmt.Errorf("cowork_enabled is set but Claude Code managed hooks are missing at %s or %s; run `kontext setup` or install the managed-settings drop-in before starting managed observe", managedSettingsDropInPath, managedSettingsFilePath)
}

// managedObserveHooksFact reduces the two managed-settings locations to the
// device fact reported with every heartbeat batch. Present requires the full
// Kontext hook set in at least one location and no disableAllHooks anywhere:
// Claude Code merges drop-ins into the managed settings, so a disable in
// either file switches off hooks the other file declares. A read error yields
// ok=false — the fact is omitted from the batch rather than reported as
// missing, so a daemon that cannot read the folder (sandboxing, permissions)
// never files a false "hooks deleted" alarm. Self-serve installs keep their
// hooks in the user's Claude settings, which count for the user scope only.
func managedObserveHooksFact(scope managedconfig.Scope) (managedstream.HooksFact, bool) {
	user := ""
	if scope == managedconfig.ScopeUser {
		path, err := claudeUserSettingsPath()
		// The daemon lacks the terminal's folder access: reading settings that
		// resolve into ~/Documents or iCloud would prompt in the background.
		if err != nil || privacyfolder.Guarded("", path) {
			return managedstream.HooksFact{}, false
		}
		user = path
	}
	return claudeHooksFact(user)
}

// machineClaudeHooksFact covers Claude's machine-wide managed settings, the
// only Claude configuration Cowork sessions read.
func machineClaudeHooksFact() (managedstream.HooksFact, bool) {
	return claudeHooksFact("")
}

// claudeHooksFact merges the events each source covers, as Claude merges hooks
// across its settings. disableAllHooks in managed settings, as the last
// machine-wide value leaves it, switches off every source; in the user's
// settings it switches off only the user's hooks.
func claudeHooksFact(userSettings string) (managedstream.HooksFact, bool) {
	covered := map[string]bool{}
	var machine [][]byte
	userDisabled := false
	paths := append(claudemanaged.MachineSettingsFiles(managedSettingsDropInPath, managedSettingsFilePath), userSettings)
	for _, path := range paths {
		if path == "" {
			continue
		}
		// A machine-wide file linked into ~/Documents or iCloud would prompt
		// for folder access in the background.
		if privacyfolder.Guarded("", path) {
			return managedstream.HooksFact{}, false
		}
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil && (path == managedSettingsDropInPath || path == managedSettingsFilePath || path == userSettings) {
			return managedstream.HooksFact{}, false
		}
		if err != nil {
			continue // another product's drop-in Claude cannot read either
		}
		if path == userSettings {
			if claudemanaged.DisablesAllHooks(data) {
				userDisabled = true
				continue
			}
		} else {
			machine = append(machine, data)
		}
		// Hooks that name a binary an upgrade or uninstall removed cannot run.
		for event := range claudemanaged.RunnableEvents(data) {
			covered[event] = true
		}
	}
	managedDisabled := claudemanaged.MachineHooksDisabled(machine)
	present := !managedDisabled && len(covered) == len(claudemanaged.SupportedEvents)
	return managedstream.HooksFact{Present: present, DisabledAllHooks: managedDisabled || userDisabled && !present}, true
}

type managedObserveHooksStatus struct {
	disabled bool
	hasHooks bool
}

func managedObserveHooksState(path string) (managedObserveHooksStatus, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return managedObserveHooksStatus{}, nil
	}
	if err != nil {
		return managedObserveHooksStatus{}, err
	}
	return managedObserveHooksStatus{
		disabled: claudemanaged.DisablesAllHooks(data),
		hasHooks: claudemanaged.HasManagedObserveHooks(data),
	}, nil
}

// deploymentVersionWithFallback resolves the version reported with each
// ledger batch: the MDM package marker wins; brew installs have none and
// report the CLI's own version instead. Evaluated per flush so a package
// update under a running daemon is picked up.
func deploymentVersionWithFallback(fallback string) func() string {
	return func() string {
		if v := managedconfig.DeploymentVersion(); v != "" {
			return v
		}
		return fallback
	}
}

// installationPathForScope ties identity scope to config scope: a system
// (MDM) config never reads a user identity and vice versa. The env override
// (KONTEXT_INSTALLATION_STATE, honored by PathFromEnv) always wins, and the
// enterprise default is byte-identical to the pre-self-serve behavior.
func installationPathForScope(scope managedconfig.Scope) string {
	if strings.TrimSpace(os.Getenv(installation.EnvPath)) != "" {
		return installation.PathFromEnv()
	}
	if scope == managedconfig.ScopeUser {
		if path := installation.UserPath(); path != "" {
			return path
		}
	}
	return installation.PathFromEnv()
}

func loadManagedConfig(ctx context.Context) (managedconfig.LoadedConfig, string, error) {
	loadedConfig, err := managedconfig.Load()
	if err != nil {
		if errors.Is(err, managedconfig.ErrNotManaged) {
			return managedconfig.LoadedConfig{}, "", err
		}
		return managedconfig.LoadedConfig{}, "", fmt.Errorf("load managed config: %w", err)
	}
	installToken, err := managedconfig.ResolveInstallToken(ctx, loadedConfig.Config.Credentials.InstallTokenRef)
	if err != nil {
		return managedconfig.LoadedConfig{}, "", fmt.Errorf("resolve install token: %w", err)
	}
	return loadedConfig, installToken, nil
}

// envNoDeviceKey switches off device-key reporting entirely — the escape
// hatch for a backend that rejects the field before its ingest side deploys.
const envNoDeviceKey = "KONTEXT_NO_DEVICE_KEY"

// envNoClaudeAccount switches off reporting the claude.ai account id.
const envNoClaudeAccount = "KONTEXT_NO_CLAUDE_ACCOUNT"

// envClaudeAccount is set by Claude in a session it hosts, such as a Cowork
// cloud task. Such a session has no config file that names its user.
const envClaudeAccount = "CLAUDE_CODE_ACCOUNT_UUID"

var claudeAccountPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// claudeConfig caches Claude's config between flushes and reads it again
// only when the file changes.
var claudeConfig = &mcpconfig.Resolver{}

// claudeAccountID is the claude.ai account this endpoint's user is signed in
// to, or "" when it cannot be told. A hosted session says so in its
// environment and a laptop in Claude's config.
func claudeAccountID() string {
	if strings.TrimSpace(os.Getenv(envNoClaudeAccount)) != "" {
		return ""
	}
	if id := strings.ToLower(strings.TrimSpace(os.Getenv(envClaudeAccount))); claudeAccountPattern.MatchString(id) {
		return id
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return claudeConfig.ClaudeAccountID(home)
}

// cloudRuntimeKind is the runtime_kind of a session that runs in a VM the
// agent's vendor hosts, not on a machine of the user's. The dashboard marks
// such sessions in its Agent column.
const cloudRuntimeKind = "cloud"

// sessionRuntimeKind says where the sessions this daemon observes run. A
// daemon in a hosted VM is started by a hook there and inherits Claude's
// environment. A daemon on someone's machine has none of it, also when the
// session it observes is Cowork's VM on that machine.
func sessionRuntimeKind() string {
	if claudeenv.Cloud(os.Getenv) {
		return cloudRuntimeKind
	}
	return ""
}

// deviceKeyPingTimeout bounds the workspace ping inside a flush. The flush
// interval is ~10s; a hung ping must not eat the whole cycle.
const deviceKeyPingTimeout = 10 * time.Second

// Test seams (repo convention, cf. updater.go's runCommand) so device-key
// resolution never touches this machine's ioreg or a hosted backend, and a
// test on any system can stand in for a hosted VM.
var (
	platformUUIDFn  = deviceid.PlatformUUID
	workspacePingFn = ledgerping.Ping
	hostGOOS        = runtime.GOOS
)

// hostedSurface is the kind of session Claude hosts that this daemon runs
// in, or false on a machine. The plugin's hook starts the daemon there, so
// the daemon has Claude's environment and tells the session as the hook did.
func hostedSurface() (string, bool) {
	return claudeenv.HostedSurface(os.Getenv, hostGOOS)
}

// deviceKeySource resolves the device reconciliation key and caches it per
// config identity. Confined to the managed-stream goroutine, so no locking.
//
// The cache is keyed by (cloudURL, token), not held for the daemon's
// lifetime: a system-scope config can be rewritten in place to a DIFFERENT
// workspace under a running daemon (MDM re-enrollment does not restart this
// agent), and serving that workspace the key derived for the previous one
// would hand it the previous workspace's stable pseudonym — precisely the
// cross-workspace linkability the per-organization HMAC exists to prevent.
// A token rotation within one workspace also invalidates and merely costs
// one extra ping; the re-derived key is identical.
type deviceKeySource struct {
	key      string
	cloudURL string
	token    string
	resolved bool
	// hooks receives K_dev, derived from the same two inputs (ADR-0011). Nil
	// derives none.
	hooks *hookKeyBox
	// hooksWanted reports whether hook inventory is on. Nil counts as on.
	hooksWanted func() bool
}

// resolve returns the key for this flush's config identity, deriving it on
// first use or whenever the identity changed. Empty means "no key this
// flush" and the batch's device envelope simply omits the field. Every
// failure is retried on a later flush — the first flushes after login race
// the network coming up, and even the local ioreg read can fail transiently
// under resource pressure — so nothing short of the kill switch disables
// reporting for the daemon's lifetime.
//
// On a machine the key is the hardware's. In a session Claude hosts there is
// no hardware to name, and the key is the person's for that kind of session.
func (s *deviceKeySource) resolve(ctx context.Context, cloudURL, token, installationID string, client *http.Client, diag diagnostic.Logger) string {
	// The kill switch stops the device key only; K_dev is never sent, so a
	// hook scan may still need the derivation.
	killed := strings.TrimSpace(os.Getenv(envNoDeviceKey)) != ""
	// With the device key switched off and hook inventory off, nothing
	// needs the derivation, nor its ping's delay on every flush.
	if killed && (s.hooks == nil || s.hooksWanted != nil && !s.hooksWanted()) {
		return ""
	}
	if !s.resolved || s.cloudURL != cloudURL || s.token != token {
		if s.resolved {
			// A new identity may be another workspace: no hook scan or
			// upload until its own K_dev is known.
			s.hooks.clear()
		}
		s.derive(ctx, cloudURL, token, installationID, client, diag)
	}
	if killed {
		return ""
	}
	return s.key
}

func (s *deviceKeySource) derive(ctx context.Context, cloudURL, token, installationID string, client *http.Client, diag diagnostic.Logger) {
	s.key, s.resolved = "", false
	surface, hosted := hostedSurface()
	var uuid, account string
	if hosted {
		// Every such session is a new VM with a new installation id and no
		// hardware id. Who runs it is all that lasts from one to the next.
		if account = claudeAccountID(); account == "" {
			diag.Printf("device key: this %s session names no Claude account\n", surface)
			return
		}
	} else {
		var err error
		if uuid, err = platformUUIDFn(ctx); err != nil {
			diag.Printf("device key: %v\n", err)
			return
		}
	}
	pingCtx, cancel := context.WithTimeout(ctx, deviceKeyPingTimeout)
	defer cancel()
	ping, err := workspacePingFn(pingCtx, client, cloudURL, token, installationID)
	if err != nil {
		diag.Printf("device key: workspace ping: %v\n", err)
		return
	}
	var key string
	if hosted {
		key, err = deviceid.HostedSessionKey(account, surface, ping.OrganizationID)
	} else {
		key, err = deviceid.Key(uuid, ping.OrganizationID)
	}
	if err != nil {
		diag.Printf("device key: %v\n", err)
		return
	}
	// K_dev is a secret of the machine. A hosted session has none: its
	// account id is sent to the hosted API, so nothing from it may key hooks.
	if s.hooks != nil && !hosted {
		if hookKey, err := deviceid.HookInventoryKey(uuid, ping.OrganizationID); err == nil {
			s.hooks.set(hookKey, token)
		}
	}
	s.key = key
	s.cloudURL = cloudURL
	s.token = token
	s.resolved = true
}

func runManagedStream(ctx context.Context, opts DaemonOptions, dbPath, startupCloudURL, installationID string, inventoryHolder *agentInventoryHolder, authorityHolder *authorityHolder, hookHolder *hookHolder, endpointHealth *managedstream.HealthTracker, afterAcceptedPost func(), turn *turnEnd) error {
	interval := opts.StreamInterval
	if interval == 0 {
		interval = managedstream.DefaultIntervalFromEnv()
	}
	deviceKeys := &deviceKeySource{hooks: hookHolder.keys, hooksWanted: func() bool {
		on, _ := hookHolder.switchState()
		return on
	}}
	var consecutiveAuthFailures, consecutiveFlushFailures int
	flush := func() {
		err := flushManagedStream(ctx, opts, dbPath, startupCloudURL, installationID, deviceKeys, inventoryHolder, authorityHolder, hookHolder, endpointHealth, afterAcceptedPost)
		if err == nil {
			consecutiveAuthFailures = 0
			consecutiveFlushFailures = 0
			return
		}
		if endpointHealth != nil && ctx.Err() == nil && !errors.Is(err, context.Canceled) && !errors.Is(err, errCloudURLChanged) {
			endpointHealth.RecordFlushFailure(err, time.Now().UTC())
		}
		opts.Diagnostic.Printf("managed stream flush: %v\n", err)
		status, ok := managedstream.AuthFailureStatus(err)
		if ok {
			consecutiveFlushFailures = 0
			consecutiveAuthFailures++
			if managedstream.ShouldReportAuthFailure(consecutiveAuthFailures) {
				writeStreamAuthFailure(opts, dbPath, status)
			}
			return
		}
		consecutiveAuthFailures = 0
		consecutiveFlushFailures++
		if managedstream.ShouldReportFailure(consecutiveFlushFailures) {
			logAlways(opts.Diagnostic, "managed stream flush failing (%d consecutive): %v\n", consecutiveFlushFailures, err)
		}
	}
	flush()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var turnEnded <-chan struct{}
	if turn != nil {
		turnEnded = turn.now
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			flush()
		case <-turnEnded:
			// The turn's last records are written after its hooks are answered.
			turn.wait(ctx)
			flush()
			ticker.Reset(interval)
		}
	}
}

func flushManagedStream(ctx context.Context, opts DaemonOptions, dbPath, startupCloudURL, installationID string, deviceKeys *deviceKeySource, inventoryHolder *agentInventoryHolder, authorityHolder *authorityHolder, hookHolder *hookHolder, endpointHealth *managedstream.HealthTracker, afterAcceptedPost func()) error {
	loadedConfig, installToken, err := loadManagedConfig(ctx)
	if err != nil {
		return fmt.Errorf("managed stream config reload: %w", err)
	}
	// The capture settings in force were confirmed by the startup cloud.
	// Another cloud's workspace never receives uploads under them: they wait
	// in the local store until a restart confirms that cloud's own settings.
	if !sameCloudURL(loadedConfig.Config.CloudURL, startupCloudURL) {
		return errCloudURLChanged
	}
	// Resolved once per flush, not per payload: a Flush drains the backlog in
	// pages and builds a payload for each, and a hung ping retried per page
	// would stack its timeout onto every page of the drain.
	deviceKey := deviceKeys.resolve(ctx, loadedConfig.Config.CloudURL, installToken, installationID, opts.StreamHTTPClient, opts.Diagnostic)
	accepted := false
	err = managedstream.Flush(ctx, managedstream.Options{
		AllowHistoricalTurnRecovery: loadedConfig.Config.RecoverHistoricalTurnPrompts,
		EndpointConfigCachePath:     opts.EndpointConfigCachePath,
		CaptureConfiguration:        flushCapture(opts.streamCaptureConfiguration, endpointconfig.Owner(installToken)),
		DBPath:                      dbPath,
		StatePath:                   opts.StreamStatePath,
		CloudURL:                    loadedConfig.Config.CloudURL,
		InstallationID:              installationID,
		InstallToken:                installToken,
		DeviceLabel:                 loadedConfig.Config.Device.Label,
		UserEmail:                   loadedConfig.Config.Device.UserEmail,
		ClaudeAccountID:             claudeAccountID,
		SessionRuntimeKind:          sessionRuntimeKind(),
		DeploymentVersion:           deploymentVersionWithFallback(opts.FallbackDeploymentVersion),
		CLIVersion:                  opts.BinaryVersion,
		HooksFact:                   func() (managedstream.HooksFact, bool) { return managedObserveHooksFact(loadedConfig.Scope) },
		AgentsFact:                  inventoryHolder.Fact,
		Inventory:                   inventoryHolder.store,
		AuthorityFact:               authorityHolder.Fact,
		AuthorityAvailable:          authorityHolder.resend,
		AuthorityScanKnown:          authorityHolder.known,
		// Hook results go out only with the token of the enrolment whose key
		// made their ids.
		HookInventoryEnabled: func() bool { return hookHolder.uploading() && hookHolder.keys.enrolment() == installToken },
		HookKeyTag:           hookHolder.currentKeyTag,
		HookActions: func() (*managedstream.HookActions, func()) {
			return hookHolder.hookActions(installToken)
		},
		HealthFact: func() (*managedstream.EndpointHealth, func()) {
			if endpointHealth == nil {
				return nil, nil
			}
			return endpointHealth.Snapshot()
		},
		DeviceKey:  func() string { return deviceKey },
		HTTPClient: opts.StreamHTTPClient,
		Diagnostic: opts.Diagnostic,
		OnFlushSuccess: func() {
			// Once per flush, on the first accepted post: a flush can make several,
			// and draining a backlog shouldn't hold the policy back.
			if !accepted {
				accepted = true
				afterAcceptedPost()
			}
			if err := ClearAuthError(dbPath); err != nil {
				opts.Diagnostic.Printf("clear auth-error breadcrumb: %v\n", err)
			}
		},
	})
	return err
}

func writeStreamAuthFailure(opts DaemonOptions, dbPath string, status int) {
	// Unconditional stderr (Diagnostic is env-gated and would be silent under
	// launchd) plus a breadcrumb for `kontext doctor`.
	target := "hosted API"
	if loadedConfig, err := managedconfig.Load(); err == nil && strings.TrimSpace(loadedConfig.Config.CloudURL) != "" {
		target = loadedConfig.Config.CloudURL
	}
	if status == http.StatusConflict {
		fmt.Fprintln(os.Stderr, "personal key is bound to another Mac; run kontext setup with a fresh command from Get started")
	} else {
		fmt.Fprintf(os.Stderr,
			"Kontext install token rejected by %s (HTTP %d). It may have been revoked — run `kontext setup` with a new token from the dashboard.\n",
			target, status)
	}

	if err := WriteAuthError(dbPath, status); err != nil {
		opts.Diagnostic.Printf("write auth-error breadcrumb: %v\n", err)
	}
}

func idleTimeoutOrDefault(idleTimeout time.Duration) time.Duration {
	if idleTimeout == 0 {
		return DefaultIdleTimeout()
	}
	return idleTimeout
}

func cleanupStaleSessions(ctx context.Context, dbPath string, idleTimeout time.Duration) error {
	store, err := sqlite.OpenStore(dbPath)
	if err != nil {
		return err
	}
	defer store.Close()
	return store.CloseStaleDaemonObservedSessions(ctx, time.Now().UTC().Add(-idleTimeout))
}

const (
	// ledgerRetention keeps recent history local even after the hosted ledger
	// accepted it; only older rows are pruned.
	ledgerRetention = 30 * 24 * time.Hour
	// ledgerPruneBatch bounds each cleanup tick's delete transaction, so a
	// large backlog drains over hours instead of holding the write lock.
	ledgerPruneBatch = 1000
)

// pruneExportedLedger deletes old ledger rows and turns the hosted ledger has
// accepted. Without it guard.db only grows. No action is pruned until the
// managed stream has persisted an export cursor.
func pruneExportedLedger(ctx context.Context, opts DaemonOptions, dbPath string) error {
	statePath := opts.StreamStatePath
	if statePath == "" {
		statePath = managedstream.DefaultStatePathForDB(dbPath)
	}
	state, err := managedstream.LoadState(statePath)
	if err != nil {
		return err
	}
	store, err := sqlite.OpenStore(dbPath)
	if err != nil {
		return err
	}
	defer store.Close()
	// Turns carry their own export flag. The usage reader stamps a session's
	// usage from its turns on every read, so they go only with the session's
	// usage and after its transcripts' revisit window.
	if prunedTurns, err := store.PruneExportedTurns(ctx, time.Now().UTC().Add(-sqlite.UsageRevisitWindow), ledgerPruneBatch); err != nil {
		opts.Diagnostic.Printf("managed observe turn prune: %v\n", err)
	} else if prunedTurns > 0 {
		opts.Diagnostic.Printf("managed observe pruned %d exported turns\n", prunedTurns)
	}
	if state.UpdatedAfter == nil {
		return nil
	}
	pruned, err := store.PruneExportedLedger(ctx, sqlite.LedgerPruneOptions{
		ActionsExportedBefore: *state.UpdatedAfter,
		RiskTypeCreatedAfter:  state.RiskTypeCreatedAfter,
		RiskTypeAnnotationID:  state.RiskTypeAnnotationID,
		MerlinCreatedAfter:    state.MerlinCreatedAfter,
		MerlinAnnotationID:    state.MerlinAnnotationID,
		VerifiedAfter:         state.VerifiedAfter,
		VerifiedAfterID:       state.VerifiedAfterID,
		OlderThan:             time.Now().UTC().Add(-ledgerRetention),
		MaxRowBytes:           managedstream.MaxPayloadBytes / 4,
		Limit:                 ledgerPruneBatch,
	})
	if pruned > 0 {
		opts.Diagnostic.Printf("managed observe pruned %d exported ledger actions\n", pruned)
	}
	return err
}

func cleanupInterval(idleTimeout time.Duration) time.Duration {
	interval := idleTimeout / 2
	if interval <= 0 {
		return time.Nanosecond
	}
	return interval
}

// migrateSelfServeModeToRemote rewrites a self-serve (user-scope) managed
// config still carrying the pre-remote "observe" default to "remote", so the
// policy deployment's rollout mode controls the posture without a reinstall.
// Only user-scope configs are touched: those were written by `kontext setup`
// with the era's default, not by an admin choosing a static pin. MDM
// (system-scope) and env-override configs are an explicit posture choice and
// are never rewritten. Migration failure is not fatal — the daemon runs with
// the config it loaded and retries on next start.
func migrateSelfServeModeToRemote(loaded managedconfig.LoadedConfig, log diagnostic.Logger) managedconfig.LoadedConfig {
	if loaded.Scope != managedconfig.ScopeUser || loaded.Config.Mode != managedconfig.Mode {
		return loaded
	}
	// Observe is not always the era's default: it is also what the loader
	// substitutes for a mode this build cannot name. Migrating that one would
	// overwrite the operator's declared posture with this binary's guess, erase
	// the only on-disk record that the install is newer than the binary, and
	// silence the downgrade warning on the very next load. A downgraded endpoint
	// is exactly the case where nothing should be rewritten.
	if loaded.Config.UnsupportedMode != "" {
		return loaded
	}
	if err := managedconfig.RewriteMode(loaded, managedconfig.ModeRemote); err != nil {
		log.Printf("migrate self-serve managed mode to remote: %v\n", err)
		return loaded
	}
	logAlways(log, "migrated self-serve managed mode %q -> %q\n", managedconfig.Mode, managedconfig.ModeRemote)
	reloaded, err := managedconfig.LoadFile(loaded.Path)
	if err != nil {
		log.Printf("reload managed config after mode migration: %v\n", err)
		return loaded
	}
	reloaded.Scope = loaded.Scope
	return reloaded
}

// maxEnrolmentRefreshes bounds the early policy refreshes per daemon start. At
// the default flush interval it covers the minute the refresh timer would have
// taken, so an installation that never gets a principal goes back to the timer
// and adds at most this many requests per start.
const maxEnrolmentRefreshes = 6

// enrolmentRefresh refreshes the policy right after an accepted post while the
// cloud can't yet name this installation's principal. The hosted API only knows
// an installation once a post is accepted, and until the policy says otherwise
// enforcement allows every call, so waiting for the timer leaves a fresh endpoint
// ungoverned for up to a minute. Called from the flush goroutine only.
//
// The endpoint settings wait on the same thing. A new endpoint's first read is
// refused as installation_not_found, and until a read confirms the settings,
// payload capture stays on the default and calls are recorded without their
// input. On a host that is new every session, that is the start of every
// session.
type enrolmentRefresh struct {
	cache *cedarpolicy.Cache
	now   chan<- struct{}
	left  int

	settings     *endpointconfig.Cache
	settingsNow  chan<- struct{}
	settingsLeft int
}

func (e *enrolmentRefresh) afterAcceptedPost() {
	e.refreshSettings()
	e.refreshPolicy()
}

// refreshSettings asks for the endpoint settings ahead of the refresher's
// backoff while no read in this process has confirmed them.
func (e *enrolmentRefresh) refreshSettings() {
	if e.settings == nil || e.settingsLeft == 0 {
		return
	}
	if e.settings.Current().Confirmed {
		return
	}
	select {
	case e.settingsNow <- struct{}{}:
		e.settingsLeft--
	default:
	}
}

func (e *enrolmentRefresh) refreshPolicy() {
	if e.left == 0 {
		return
	}
	// An empty state means no fetch has worked yet. An accepted post shows the
	// cloud is reachable, so try ahead of the refresher's backoff.
	if !cedarpolicy.AwaitingEnrolment(e.cache.Current().State) {
		return
	}
	select {
	case e.now <- struct{}{}:
		e.left--
	default:
	}
}

// sameCloudTokenSource reads the current install token, but only while the
// managed configuration still names cloudURL, the address the caller sends
// to. After a re-enrollment to another cloud it refuses, so a new token never
// reaches the old address; the daemon's restart picks up the new one.
func sameCloudTokenSource(cloudURL string) func(context.Context) (string, error) {
	want := strings.TrimRight(strings.TrimSpace(cloudURL), "/")
	return func(ctx context.Context) (string, error) {
		loaded, err := managedconfig.Load()
		if err != nil {
			return "", err
		}
		if strings.TrimRight(strings.TrimSpace(loaded.Config.CloudURL), "/") != want {
			return "", errors.New("the managed configuration names another cloud; waiting for the daemon to restart")
		}
		return managedconfig.ResolveInstallToken(ctx, loaded.Config.Credentials.InstallTokenRef)
	}
}

// bindBrowserStore binds the store to the enrollment at startup, with the
// token the daemon started with.
func bindBrowserStore(store *browserevents.Store, token, cloudURL, installationID string, logs diagnostic.Logger) {
	if _, err := store.Bind(browserevents.Binding(cloudURL, installationID, token)); err != nil {
		diagnostic.LogAlways(logs, "browser activity: bind store: %v\n", err)
	}
}

// liveEnrolment names the enrolment whose install token the config holds
// now, as of the last token read. onChange runs when it moves.
type liveEnrolment struct {
	mu       sync.Mutex
	owner    string
	onChange func()
}

func (e *liveEnrolment) get() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.owner
}

func (e *liveEnrolment) set(owner string) {
	e.mu.Lock()
	moved := owner != "" && owner != e.owner
	if moved {
		e.owner = owner
	}
	onChange := e.onChange
	e.mu.Unlock()
	if moved && onChange != nil {
		onChange()
	}
}

// flushCapture is the capture directive for one flush, made with owner's
// token.
func flushCapture(capture func(owner string) payloadcapture.RuntimeConfiguration, owner string) func() payloadcapture.RuntimeConfiguration {
	if capture == nil {
		return nil
	}
	return func() payloadcapture.RuntimeConfiguration { return capture(owner) }
}
