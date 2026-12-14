package cedarpolicy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kontext-security/kontext/internal/cedareval"
	"github.com/kontext-security/kontext/internal/diagnostic"
	"github.com/kontext-security/kontext/internal/fsperm"
)

const (
	DefaultRefreshInterval = time.Minute
	// DefaultMaxAge remains for source compatibility. Valid v2 bundles do not
	// expire by age; they stay active until a valid replacement is installed.
	DefaultMaxAge    = 15 * time.Minute
	cacheFileVersion = 2

	// unauthorizedThreshold is how many 401s in a row, with no successful read
	// between them, end enforcement. Below it a 401 is treated as a server-side
	// blip: failing open on a blip is worse than enforcing a little longer
	// after a real revocation.
	unauthorizedThreshold = 3
	// unauthorizedRetryDelay paces the reads inside a streak, so the first 401
	// to the drop takes about a minute instead of following the failure backoff.
	unauthorizedRetryDelay = 30 * time.Second
)

// errUnauthorizedHeld marks a 401 that kept the cached policy.
var errUnauthorizedHeld = errors.New("cedar policy read was rejected as unauthorized")

type CacheStatus struct {
	State         State
	FetchedAt     time.Time
	LastAttemptAt time.Time
	Stale         bool
	Expired       bool
	LastError     string
	Invalid       bool
	// CatalogMismatch marks a deployment compiled against a different tool
	// catalog than this binary's (CLI/cloud version skew). Enforcement keeps
	// running on it; the flag is operator-visible so the skew gets fixed.
	CatalogMismatch bool
}

type Snapshot struct {
	AuthorityScan       bool
	AuthorityScanKnown  bool
	Deployment          *Deployment
	LastKnownGood       *Deployment
	LegacyDeployment    *LegacyDeployment
	LegacyLastKnownGood *LegacyDeployment
	PersistedEnforce    bool
	State               State
	Status              CacheStatus
}

// SnapshotProvider exposes validated in-memory policy state to the hook path.
// Current never performs filesystem or network I/O.
type SnapshotProvider interface {
	Current() Snapshot
}

type cacheFile struct {
	Version    int         `json:"version"`
	State      State       `json:"state"`
	FetchedAt  string      `json:"fetchedAt"`
	Deployment *Deployment `json:"deployment,omitempty"`
	LastGood   *Deployment `json:"lastGood,omitempty"`
}

type legacyCacheFile struct {
	Version    int               `json:"version"`
	State      State             `json:"state"`
	FetchedAt  string            `json:"fetchedAt"`
	Deployment *LegacyDeployment `json:"deployment,omitempty"`
	LastGood   *LegacyDeployment `json:"lastGood,omitempty"`
}

type Cache struct {
	path string
	now  func() time.Time

	authorityScan      bool
	authorityScanKnown bool
	mu                 sync.RWMutex
	state              State
	fetched            time.Time
	active             *Deployment
	lastGood           *Deployment
	legacyActive       *LegacyDeployment
	legacyLastGood     *LegacyDeployment
	persistedEnforce   bool
	status             CacheStatus
	unauthorizedCount  int
	// unauthorizedFetched is the cached read the count belongs to.
	unauthorizedFetched time.Time
}

func NewCache(path string, _ time.Duration) *Cache {
	return &Cache{path: path, now: time.Now}
}

func DefaultCachePathForDB(dbPath string) string {
	return filepath.Join(filepath.Dir(dbPath), "cedar-policy.json")
}

func (c *Cache) Load() error {
	if c.path == "" {
		return nil
	}
	c.loadUnauthorizedCount()
	data, err := os.ReadFile(c.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("cedar policy cache: read: %w", err)
	}
	c.mu.Lock()
	c.persistedEnforce = cacheDataClaimsEnforce(data)
	c.mu.Unlock()
	var version struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(data, &version); err != nil {
		return fmt.Errorf("cedar policy cache: %w", err)
	}
	if version.Version == 1 {
		return c.loadLegacy(data)
	}
	var file cacheFile
	if err := decodeStrict(strings.NewReader(string(data)), &file); err != nil {
		return fmt.Errorf("cedar policy cache: %w", err)
	}
	if file.Version != cacheFileVersion {
		return fmt.Errorf("cedar policy cache: unsupported version %d", file.Version)
	}
	if file.Deployment != nil {
		if err := file.Deployment.Validate(); err != nil {
			return fmt.Errorf("cedar policy cache: invalid deployment: %w", err)
		}
	}
	if file.LastGood != nil {
		if err := file.LastGood.Validate(); err != nil {
			return fmt.Errorf("cedar policy cache: invalid last-known-good deployment: %w", err)
		}
	}
	if file.State == StateSuccess && file.Deployment == nil && file.LastGood == nil {
		return errors.New("cedar policy cache: success state has no deployment")
	}
	fetchedAt, err := time.Parse(time.RFC3339Nano, file.FetchedAt)
	if err != nil {
		return fmt.Errorf("cedar policy cache: invalid fetchedAt: %w", err)
	}

	c.mu.Lock()
	c.state = file.State
	c.fetched = fetchedAt
	c.active = cloneDeployment(file.Deployment)
	c.lastGood = cloneDeployment(file.LastGood)
	c.legacyActive = nil
	c.legacyLastGood = nil
	c.persistedEnforce = file.Deployment != nil && file.Deployment.RolloutMode == cedareval.RolloutModeEnforce ||
		file.LastGood != nil && file.LastGood.RolloutMode == cedareval.RolloutModeEnforce
	if c.lastGood == nil && file.Deployment != nil {
		c.lastGood = cloneDeployment(file.Deployment)
	}
	c.status = CacheStatus{
		State:     file.State,
		FetchedAt: fetchedAt,
		Stale:     true,
		LastError: "persisted deployment not yet confirmed",
	}
	if catalogMismatch(file.Deployment, file.LastGood) {
		c.status.CatalogMismatch = true
		c.status.LastError = "persisted deployment was compiled against a different tool catalog (CLI/cloud version skew); enforcing it until a refresh replaces it"
	}
	c.mu.Unlock()
	return nil
}

func catalogMismatch(deployments ...*Deployment) bool {
	for _, deployment := range deployments {
		if deployment != nil && !deployment.MatchesToolCatalog() {
			return true
		}
	}
	return false
}

func (c *Cache) loadLegacy(data []byte) error {
	var file legacyCacheFile
	if err := decodeStrict(strings.NewReader(string(data)), &file); err != nil {
		return fmt.Errorf("cedar policy cache: %w", err)
	}
	if file.Deployment != nil {
		if err := file.Deployment.Validate(); err != nil {
			return fmt.Errorf("cedar policy cache: invalid legacy deployment: %w", err)
		}
	}
	if file.LastGood != nil {
		if err := file.LastGood.Validate(); err != nil {
			return fmt.Errorf("cedar policy cache: invalid legacy last-known-good deployment: %w", err)
		}
	}
	if file.State == StateSuccess && file.Deployment == nil && file.LastGood == nil {
		return errors.New("cedar policy cache: success state has no deployment")
	}
	fetchedAt, err := time.Parse(time.RFC3339Nano, file.FetchedAt)
	if err != nil {
		return fmt.Errorf("cedar policy cache: invalid fetchedAt: %w", err)
	}

	c.mu.Lock()
	c.state = file.State
	c.fetched = fetchedAt
	c.active = nil
	c.lastGood = nil
	c.legacyActive = cloneLegacyDeployment(file.Deployment)
	c.legacyLastGood = cloneLegacyDeployment(file.LastGood)
	c.persistedEnforce = file.Deployment != nil && file.Deployment.RolloutMode == cedareval.RolloutModeEnforce ||
		file.LastGood != nil && file.LastGood.RolloutMode == cedareval.RolloutModeEnforce
	if c.legacyLastGood == nil && file.Deployment != nil {
		c.legacyLastGood = cloneLegacyDeployment(file.Deployment)
	}
	c.status = CacheStatus{State: file.State, FetchedAt: fetchedAt, Stale: true, LastError: "persisted legacy deployment not yet replaced"}
	c.mu.Unlock()
	return nil
}

func (c *Cache) Apply(result FetchResult, fetchedAt time.Time) error {
	if fetchedAt.IsZero() {
		fetchedAt = c.now().UTC()
	}
	c.mu.RLock()
	file := cacheFile{
		Version:    cacheFileVersion,
		State:      c.state,
		FetchedAt:  fetchedAt.UTC().Format(time.RFC3339Nano),
		Deployment: cloneDeployment(c.active),
		LastGood:   cloneDeployment(c.lastGood),
	}
	c.mu.RUnlock()

	switch result.State {
	case StateSuccess:
		if result.Deployment == nil {
			return errors.New("cedar policy cache: success result has no deployment")
		}
		if err := result.Deployment.Validate(); err != nil {
			return err
		}
		file.State = StateSuccess
		file.Deployment = cloneDeployment(result.Deployment)
		file.LastGood = nil
	case StateNotModified:
		if file.LastGood == nil || result.ETag == "" || result.ETag != file.LastGood.DeploymentIdentity {
			return errors.New("cedar policy cache: not-modified result does not match last-known-good deployment")
		}
		file.State = StateSuccess
		file.Deployment = cloneDeployment(file.LastGood)
		file.LastGood = nil
	case StateDisabled, StateNoActivePolicy, StatePrincipalUnavailable, StateUnauthorized,
		StateUnsupportedVersion:
		if result.Response == nil || result.Response.State != result.State {
			return errors.New("cedar policy cache: state result is missing its response")
		}
		if err := result.Response.Validate(); err != nil {
			return err
		}
		file.State = result.State
		file.Deployment = nil
	case StateUnavailable:
		return errors.New("cedar policy cache: unavailable result must be recorded as a failed refresh")
	default:
		return fmt.Errorf("cedar policy cache: unsupported result state %q", result.State)
	}

	if err := c.persist(file); err != nil {
		return err
	}
	c.mu.Lock()
	if result.State != StateNotModified || result.AuthorityScan != nil {
		c.authorityScan = result.AuthorityScan != nil && *result.AuthorityScan
		c.authorityScanKnown = result.AuthorityScan != nil
	}
	c.state = file.State
	c.fetched = fetchedAt
	c.active = cloneDeployment(file.Deployment)
	c.lastGood = cloneDeployment(file.LastGood)
	c.legacyActive = nil
	c.legacyLastGood = nil
	c.persistedEnforce = file.Deployment != nil && file.Deployment.RolloutMode == cedareval.RolloutModeEnforce ||
		file.LastGood != nil && file.LastGood.RolloutMode == cedareval.RolloutModeEnforce
	if c.lastGood == nil && file.Deployment != nil {
		c.lastGood = cloneDeployment(file.Deployment)
	}
	c.status = CacheStatus{
		State:           file.State,
		FetchedAt:       fetchedAt,
		LastAttemptAt:   fetchedAt,
		CatalogMismatch: catalogMismatch(file.Deployment, file.LastGood),
	}
	c.mu.Unlock()
	return nil
}

func (c *Cache) MarkFailed(err error, attemptedAt time.Time) {
	if attemptedAt.IsZero() {
		attemptedAt = c.now().UTC()
	}
	c.mu.Lock()
	c.status.State = c.state
	c.status.FetchedAt = c.fetched
	c.status.LastAttemptAt = attemptedAt
	c.status.Stale = true
	if err != nil {
		c.status.LastError = err.Error()
	}
	c.mu.Unlock()
}

// MarkInvalid records that a cache file existed but could not be validated.
// Enforcement uses this signal to fail closed instead of treating corruption
// like a first installation with no cached policy.
func (c *Cache) MarkInvalid(err error) {
	c.mu.Lock()
	c.status.Invalid = true
	c.status.Stale = true
	c.status.Expired = true
	if err != nil {
		c.status.LastError = err.Error()
	}
	c.mu.Unlock()
}

func (c *Cache) Current() Snapshot {
	c.mu.RLock()
	state := c.state
	active := cloneDeployment(c.active)
	lastGood := cloneDeployment(c.lastGood)
	legacyActive := cloneLegacyDeployment(c.legacyActive)
	legacyLastGood := cloneLegacyDeployment(c.legacyLastGood)
	persistedEnforce := c.persistedEnforce
	status := c.status
	authorityScan := c.authorityScan
	authorityScanKnown := c.authorityScanKnown
	c.mu.RUnlock()

	if active == nil && state == StateSuccess {
		active = lastGood
	}
	if legacyActive == nil && state == StateSuccess {
		legacyActive = legacyLastGood
	}
	return Snapshot{
		AuthorityScan:       authorityScan,
		AuthorityScanKnown:  authorityScanKnown,
		Deployment:          active,
		LastKnownGood:       lastGood,
		LegacyDeployment:    legacyActive,
		LegacyLastKnownGood: legacyLastGood,
		PersistedEnforce:    persistedEnforce,
		State:               state,
		Status:              status,
	}
}

func (c *Cache) ConditionalIdentity() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.lastGood == nil {
		if c.legacyLastGood == nil {
			return ""
		}
		return c.legacyLastGood.DeploymentIdentity
	}
	return c.lastGood.DeploymentIdentity
}

func cloneLegacyDeployment(deployment *LegacyDeployment) *LegacyDeployment {
	if deployment == nil {
		return nil
	}
	copy := *deployment
	return &copy
}

// The 401 count lives beside the cache, not in it, so a held 401 can't touch the
// policy on disk and an older binary's strict decoder never sees a new field.
// Keeping it across restarts means a daemon that keeps restarting can't hold
// off a real revocation. It is tied to the cached read's time, which only a
// valid read changes, so a count an older binary or a crash left behind is ignored.
func (c *Cache) unauthorizedCountPath() string {
	return c.path + ".unauthorized"
}

func (c *Cache) loadUnauthorizedCount() {
	data, err := os.ReadFile(c.unauthorizedCountPath())
	if err != nil {
		return
	}
	// An unreadable count starts a new streak, which only costs one more window.
	countText, fetchedText, _ := strings.Cut(strings.TrimSpace(string(data)), " ")
	count, countErr := strconv.Atoi(countText)
	fetched, fetchedErr := time.Parse(time.RFC3339Nano, fetchedText)
	if countErr != nil || fetchedErr != nil || count <= 0 {
		return
	}
	c.mu.Lock()
	c.unauthorizedCount = count
	c.unauthorizedFetched = fetched
	c.mu.Unlock()
}

func (c *Cache) addUnauthorized() (int, error) {
	c.mu.Lock()
	if !c.unauthorizedFetched.Equal(c.fetched) {
		c.unauthorizedCount = 0
		c.unauthorizedFetched = c.fetched
	}
	c.unauthorizedCount++
	count := c.unauthorizedCount
	fetched := c.unauthorizedFetched
	c.mu.Unlock()
	if c.path == "" {
		return count, nil
	}
	data := strconv.Itoa(count) + " " + fetched.UTC().Format(time.RFC3339Nano) + "\n"
	return count, writeCacheFile(c.unauthorizedCountPath(), []byte(data))
}

// clearUnauthorized is best effort: a file it can't remove is ignored later,
// because the next valid read changes the time the count is tied to.
func (c *Cache) clearUnauthorized() {
	c.mu.Lock()
	counted := c.unauthorizedCount > 0
	c.unauthorizedCount = 0
	c.mu.Unlock()
	if counted && c.path != "" {
		_ = os.Remove(c.unauthorizedCountPath())
	}
}

func (c *Cache) persist(file cacheFile) error {
	if c.path == "" {
		return nil
	}
	data, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return fmt.Errorf("cedar policy cache: encode: %w", err)
	}
	return writeCacheFile(c.path, append(data, '\n'))
}

func writeCacheFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("cedar policy cache: create directory: %w", err)
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".cedar-policy-*.tmp")
	if err != nil {
		return fmt.Errorf("cedar policy cache: create temporary file: %w", err)
	}
	tempPath := temp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tempPath)
		}
	}()
	if err := fsperm.RestrictFile(temp); err != nil {
		_ = temp.Close()
		return fmt.Errorf("cedar policy cache: set permissions: %w", err)
	}
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return fmt.Errorf("cedar policy cache: write: %w", err)
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return fmt.Errorf("cedar policy cache: sync: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("cedar policy cache: close: %w", err)
	}
	if err := os.Rename(tempPath, path); err != nil {
		return fmt.Errorf("cedar policy cache: replace: %w", err)
	}
	cleanup = false
	if err := fsperm.SyncDir(filepath.Dir(path)); err != nil {
		return fmt.Errorf("cedar policy cache: sync directory: %w", err)
	}
	return nil
}

func cloneDeployment(input *Deployment) *Deployment {
	if input == nil {
		return nil
	}
	clone := *input
	return &clone
}

type TokenSource func(context.Context) (string, error)

type tokenResult struct {
	token string
	err   error
}

type Refresher struct {
	// ClaimsAuthority is the hook provider's local enforcement decision.
	// Without it the endpoint can only attest to observation.
	ClaimsAuthority          func(Snapshot) bool
	OnAuthorityScanAvailable func()
	tokenPending             chan tokenResult
	InitialRefreshDone       chan<- struct{}
	Client                   *Client
	Cache                    *Cache
	TokenSource              TokenSource
	InstallationID           string
	Interval                 time.Duration
	// RefreshNow, when signalled, runs the next refresh without waiting for
	// Interval. A nil channel never fires. A failed early refresh leaves the
	// timer and the backoff as they were.
	RefreshNow <-chan struct{}
	MaxBackoff time.Duration
	Now        func() time.Time
	// unauthorizedRetry overrides unauthorizedRetryDelay in tests.
	unauthorizedRetry time.Duration
	// Diagnostic surfaces refresh state transitions in the daemon log. A
	// refresh loop that fails silently leaves enforcement running on a stale
	// policy with no operator-visible signal, so failures must not be
	// log-invisible.
	Diagnostic diagnostic.Logger
	// OnFailure is invoked (nil-safe) on each failed policy refresh attempt.
	OnFailure func(error)

	report        *applicationReport
	reportFailure string
	lastFailure   string
	catalogWarned bool
}

func (r *Refresher) Refresh(ctx context.Context) error {
	if r.Client == nil || r.Cache == nil || r.TokenSource == nil {
		err := errors.New("cedar policy refresher is not configured")
		if r.Cache != nil {
			r.recordFailure(err)
		}
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	// A hung credential helper may ignore cancellation. Keep at most one worker
	// outstanding while allowing the initial refresh and daemon shutdown to finish.
	var token string
	var err error
	for {
		started := r.tokenPending == nil
		if started {
			pending := make(chan tokenResult, 1)
			r.tokenPending = pending
			go func() { token, err := r.TokenSource(ctx); pending <- tokenResult{token, err} }()
		}
		select {
		case <-ctx.Done():
			err = ctx.Err()
		case result := <-r.tokenPending:
			r.tokenPending = nil
			if !started && result.err != nil {
				// This worker outlived the call that started it, so its
				// context had ended. Its error is that ending, whatever it
				// says (a killed credential helper reports "signal: killed"),
				// and tells nothing about this call: ask again.
				continue
			}
			token, err = result.token, result.err
		}
		break
	}
	if err != nil {
		r.recordFailure(err)
		return err
	}
	result, err := r.Client.Fetch(ctx, token, r.InstallationID, r.Cache.ConditionalIdentity())
	if err != nil {
		r.recordFailure(err)
		return err
	}
	if result.State == StateUnavailable {
		err = httpStatusError{
			code: http.StatusServiceUnavailable,
			msg:  "cedar policy is temporarily unavailable",
		}
		r.recordFailure(err)
		return err
	}
	previous := r.Cache.Current()
	holdsPolicy := previous.Deployment != nil || previous.LegacyDeployment != nil
	if result.State == StateUnauthorized && holdsPolicy {
		if err := r.holdUnauthorized(); err != nil {
			r.recordFailure(err)
			return err
		}
	}
	// The client has validated this read, so it ends a streak even if applying
	// it fails. A drop clears the count only once written, so it is tried again.
	if result.State != StateUnauthorized {
		r.Cache.clearUnauthorized()
	}
	if err := r.Cache.Apply(result, r.now()); err != nil {
		if result.State == StateUnauthorized && holdsPolicy {
			// The drop didn't land, so this 401 kept the policy after all.
			wrapped := fmt.Errorf("%w: could not save the drop: %w", errUnauthorizedHeld, err)
			err = httpStatusError{
				code: http.StatusUnauthorized,
				msg:  wrapped.Error(),
				wrap: wrapped,
			}
		}
		r.recordFailure(err)
		return err
	}
	r.Cache.clearUnauthorized()
	if (!previous.AuthorityScanKnown || !previous.AuthorityScan) && r.Cache.Current().AuthorityScan && r.OnAuthorityScanAvailable != nil {
		r.OnAuthorityScanAvailable()
	}
	if result.State != StateUnauthorized {
		r.recovered()
	} else if holdsPolicy {
		diagnostic.LogAlways(r.Diagnostic, "cedar policy read was rejected as unauthorized %d times in a row; dropped the cached policy, enforcement is off until a read succeeds\n", unauthorizedThreshold)
	}
	r.warnCatalogMismatch()
	// Reporting never changes the policy decision or turns an active
	// policy into a failed refresh. Retry on the next verified read.
	if err := r.reportApplication(ctx, token, result); err != nil {
		if err.Error() != r.reportFailure {
			diagnostic.LogAlways(r.Diagnostic, "cedar policy acknowledgement: %v\n", err)
			r.reportFailure = err.Error()
		}
	} else {
		r.reportFailure = ""
	}
	return nil
}

// holdUnauthorized counts a 401 against the cached policy. It returns an error
// wrapping errUnauthorizedHeld while the policy must stay, and nil once the
// streak has reached the threshold. The check is >= so a drop whose Apply failed
// is tried again on the next 401.
func (r *Refresher) holdUnauthorized() error {
	count, err := r.Cache.addUnauthorized()
	if err != nil {
		diagnostic.LogAlways(r.Diagnostic, "%v\n", err)
	}
	if count >= unauthorizedThreshold {
		return nil
	}
	wrapped := fmt.Errorf("%w: %d of %d in a row before enforcement stops", errUnauthorizedHeld, count, unauthorizedThreshold)
	return httpStatusError{
		code: http.StatusUnauthorized,
		msg:  wrapped.Error(),
		wrap: wrapped,
	}
}

// warnCatalogMismatch logs once per skew episode that the fetched policy was
// compiled against another tool catalog. It is not a refresh failure: the
// policy is active, but the endpoint and the cloud disagree on tool ids.
func (r *Refresher) warnCatalogMismatch() {
	mismatch := r.Cache.Current().Status.CatalogMismatch
	if mismatch && !r.catalogWarned {
		diagnostic.LogAlways(r.Diagnostic, "cedar policy was compiled against a different tool catalog than this CLI (version skew); enforcing it as-is until the CLI or the cloud catches up\n")
	}
	r.catalogWarned = mismatch
}

func (r *Refresher) Run(ctx context.Context) {
	interval := r.Interval
	if interval <= 0 {
		interval = DefaultRefreshInterval
	}
	maxBackoff := r.MaxBackoff
	if maxBackoff < interval {
		maxBackoff = 10 * interval
	}
	unauthorizedRetry := r.unauthorizedRetry
	if unauthorizedRetry <= 0 {
		unauthorizedRetry = unauthorizedRetryDelay
	}
	delay := interval
	first := true
	for {
		if ctx.Err() != nil {
			return
		}
		err := r.Refresh(ctx)
		held := errors.Is(err, errUnauthorizedHeld)
		if err == nil {
			delay = interval
		} else if !held && delay < maxBackoff {
			delay *= 2
			if delay > maxBackoff {
				delay = maxBackoff
			}
		}
		if first {
			if r.InitialRefreshDone != nil {
				close(r.InitialRefreshDone)
			}
			first = false
		}
		next := delay
		if held {
			next = min(delay, unauthorizedRetry)
		}
		timer := time.NewTimer(next)
		deadline := time.Now().Add(next)
	wait:
		for {
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-r.RefreshNow:
				// A failed early refresh keeps the timer as it was, so it can't
				// delay the retry already scheduled or grow the backoff.
				err := r.Refresh(ctx)
				if err == nil {
					timer.Stop()
					delay = interval
					timer = time.NewTimer(delay)
					deadline = time.Now().Add(delay)
				} else if retry := min(delay, unauthorizedRetry); errors.Is(err, errUnauthorizedHeld) && time.Until(deadline) > retry {
					// A streak started by an early refresh gets the short retry
					// too. This only ever brings the next read forward.
					timer.Stop()
					timer = time.NewTimer(retry)
					deadline = time.Now().Add(retry)
				}
			case <-timer.C:
				break wait
			}
		}
	}
}

func (r *Refresher) recordFailure(err error) {
	r.Cache.MarkFailed(err, r.now())
	if r.OnFailure != nil {
		r.OnFailure(err)
	}
	// Log once per distinct error, not once per attempt: the loop retries
	// every minute and a repeated line per retry would drown the daemon log.
	if message := err.Error(); message != r.lastFailure {
		r.lastFailure = message
		diagnostic.LogAlways(r.Diagnostic, "cedar policy refresh failed (running on the last cached policy until it recovers): %v\n", err)
	}
}

func (r *Refresher) recovered() {
	if r.lastFailure == "" {
		return
	}
	r.lastFailure = ""
	diagnostic.LogAlways(r.Diagnostic, "cedar policy refresh recovered\n")
}

func (r *Refresher) now() time.Time {
	if r.Now != nil {
		return r.Now().UTC()
	}
	return time.Now().UTC()
}
