package cedarpolicy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/kontext-security/kontext/internal/cedareval"
)

var errIneligible = errors.New("installation or key is not eligible to report policy application")

type preparation struct {
	Revision       int    `json:"revision"`
	ArtifactDigest string `json:"artifactDigest"`
}

func readPreparation(h http.Header) *preparation {
	revisions, digests := h.Values("X-Kontext-Policy-Revision"), h.Values("X-Kontext-Policy-Artifact-Digest")
	if len(revisions) != 1 || len(digests) != 1 || !sha256HexPattern.MatchString(digests[0]) {
		return nil
	}
	n, err := strconv.ParseUint(revisions[0], 10, 31)
	if err != nil || strconv.FormatUint(n, 10) != revisions[0] {
		return nil
	}
	return &preparation{int(n), digests[0]}
}

type applicationReport struct {
	preparation
	EventID       string                `json:"eventId"`
	AppliedAt     time.Time             `json:"appliedAt"`
	EffectiveMode cedareval.RolloutMode `json:"effectiveMode"`
	Contract      int                   `json:"contract"`

	identity  string
	owner     [32]byte
	delivered bool
	rejection error
}

func (r *Refresher) reportApplication(ctx context.Context, token string, result FetchResult) error {
	if result.State != StateSuccess && result.State != StateNotModified {
		r.report = nil
		return nil
	}
	p := result.preparation
	if p == nil {
		return errors.New("missing or invalid preparation headers")
	}
	snapshot := r.Cache.Current()
	d := snapshot.Deployment
	if snapshot.State != StateSuccess || snapshot.Status.Stale || d == nil ||
		d.EvaluationPrincipal.EntityID != r.InstallationID ||
		d.DeploymentIdentity != result.ETag || d.PolicySet.SourceHash != p.ArtifactDigest {
		return errors.New("preparation does not match the active deployment")
	}
	mode := cedareval.RolloutModeObserve
	if r.ClaimsAuthority != nil && r.ClaimsAuthority(snapshot) {
		mode = cedareval.RolloutModeEnforce
	}
	now := r.now()
	owner := sha256.Sum256([]byte(token))
	report := r.report
	// Refresh evidence daily within the fleet's seven-day freshness window.
	// A retry after a lost response must replay the exact event and timestamp.
	if report == nil || report.owner != owner || report.identity != result.ETag ||
		report.preparation != *p || report.EffectiveMode != mode ||
		now.Before(report.AppliedAt) || now.Sub(report.AppliedAt) >= 24*time.Hour {
		// The hook constructs this same evaluator lazily. A correct digest alone
		// cannot prove that the local Cedar engine accepts the source.
		if _, err := cedareval.New(d.PolicySet.Source); err != nil {
			return errors.New("active policy cannot be compiled")
		}
		id, err := uuid.NewRandom()
		if err != nil {
			return errors.New("could not create event ID")
		}
		report = &applicationReport{
			preparation: *p, EventID: id.String(), AppliedAt: now,
			EffectiveMode: mode, Contract: d.RequestContractVersion,
			identity: result.ETag, owner: owner,
		}
		r.report = report
	}
	if report.rejection != nil {
		return report.rejection
	}
	if report.delivered {
		return nil
	}
	body, err := json.Marshal(report)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.Client.baseURL+"/api/v1/installations/"+r.InstallationID+"/policy/acknowledgements", bytes.NewReader(body))
	if err != nil {
		return errors.New("could not create acknowledgement request")
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.Client.http.Do(req)
	if err != nil {
		return errors.New("delivery failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		// Shared installation keys can fetch policies but cannot attest.
		// Do not repeat a denied request on every poll for that credential.
		if resp.StatusCode == http.StatusNotFound {
			report.rejection = errIneligible
			return errIneligible
		}
		if resp.StatusCode == http.StatusConflict {
			// A server requiring an exact preparation match cannot accept a
			// local observe override. Avoid retrying it on every poll.
			if mode != d.RolloutMode {
				report.rejection = errors.New("server rejected local mode differing from prepared policy (HTTP 409)")
				return report.rejection
			}
			r.report = nil
		}
		return fmt.Errorf("unexpected response HTTP %d", resp.StatusCode)
	}
	report.delivered = true
	return nil
}
