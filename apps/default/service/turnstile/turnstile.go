// Copyright 2023-2026 Ant Investor Ltd
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package turnstile verifies Cloudflare Turnstile tokens submitted with the
// login forms that send a one-time code (OTP), and the signed in-cluster
// bypass used by the platform's automated sign-in.
//
// Turnstile is enabled only when both a site key and a secret are configured;
// otherwise Check reports OutcomeDisabled and callers behave exactly as they
// did without it.
//
// # Failure policy
//
// A missing, oversized or rejected token always fails closed. When siteverify
// itself cannot be reached (transport error, client timeout, HTTP 429 or 5xx)
// the verifier fails OPEN by default, but only for a request that carries a
// non-empty token. That token is NOT validated in that case: during a
// siteverify outage any client that fills the field passes, and the per-IP
// login rate limit is the remaining control. Reasoning: every public request to the login page already transits
// Cloudflare, so the widget script and siteverify share Cloudflare's fate;
// a siteverify-only outage would otherwise block every email/phone sign-in,
// and an attacker cannot cause our egress to siteverify to fail. The
// per-IP login rate limit still applies on that path. Each fail-open is
// logged at error level (turnstile_fail_open=true). Operators can switch to
// fail-closed with TURNSTILE_FAIL_OPEN=false, e.g. during an active attack.
//
// # Automated sign-in bypass
//
// See bypass.go: an HMAC-signed, login-event-bound, short-lived token that is
// honoured only on requests that did not traverse Cloudflare.
package turnstile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/pitabwire/util"
)

const (
	// DefaultSiteverifyURL is Cloudflare's server-side validation endpoint.
	DefaultSiteverifyURL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
	// ScriptURL is the widget loader the login templates include when enabled.
	ScriptURL = "https://challenges.cloudflare.com/turnstile/v0/api.js"
	// ResponseField is the form field the widget fills with its token.
	ResponseField = "cf-turnstile-response"

	// maxTokenLength is Cloudflare's documented maximum token length.
	maxTokenLength = 2048
	// maxSiteverifyBody bounds how much of a siteverify response is read.
	maxSiteverifyBody = 64 << 10

	// Actions bind a token to the form that obtained it.
	ActionLogin      = "login"
	ActionFedCMLogin = "fedcm_login"
)

// Outcome is the result of a Check.
type Outcome int

const (
	// OutcomeDisabled: Turnstile is not configured; proceed as before.
	OutcomeDisabled Outcome = iota
	// OutcomePassed: siteverify accepted the token.
	OutcomePassed
	// OutcomeBypassed: a valid in-cluster bypass token was presented.
	OutcomeBypassed
	// OutcomeRejected: the token is missing or siteverify rejected it.
	OutcomeRejected
	// OutcomeUnavailableAllowed: siteverify unreachable, fail-open applied.
	OutcomeUnavailableAllowed
	// OutcomeUnavailableRejected: siteverify unreachable, fail-closed applied.
	OutcomeUnavailableRejected
)

// Allowed reports whether the request may proceed.
func (o Outcome) Allowed() bool {
	switch o {
	case OutcomeDisabled, OutcomePassed, OutcomeBypassed, OutcomeUnavailableAllowed:
		return true
	default:
		return false
	}
}

func (o Outcome) String() string {
	switch o {
	case OutcomeDisabled:
		return "disabled"
	case OutcomePassed:
		return "passed"
	case OutcomeBypassed:
		return "bypassed"
	case OutcomeRejected:
		return "rejected"
	case OutcomeUnavailableAllowed:
		return "unavailable_allowed"
	case OutcomeUnavailableRejected:
		return "unavailable_rejected"
	default:
		return "unknown"
	}
}

// Result carries the outcome and Cloudflare's error codes, if any.
type Result struct {
	Outcome    Outcome
	ErrorCodes []string
}

// Config configures a Verifier.
type Config struct {
	SiteKey   string
	SecretKey string
	// BypassKey enables the in-cluster bypass when non-empty (>= 32 bytes).
	BypassKey string
	// FailOpen admits token-bearing requests when siteverify is unreachable.
	FailOpen bool
	// SiteverifyURL defaults to DefaultSiteverifyURL.
	SiteverifyURL string
	// HTTPClient must carry its own timeout (set at construction).
	HTTPClient *http.Client
	// Now defaults to time.Now.
	Now func() time.Time
}

// Verifier checks Turnstile tokens. The zero value and a nil *Verifier are
// disabled.
type Verifier struct {
	siteKey   string
	secretKey string
	bypassKey []byte
	failOpen  bool
	endpoint  string
	client    *http.Client
	now       func() time.Time
}

// ErrPartialConfig is returned when only one of the site key and secret is set.
var ErrPartialConfig = errors.New("turnstile: site key and secret must both be set or both be empty")

// New builds a Verifier. Both keys empty yields a disabled verifier and no
// error. Exactly one key set, a short bypass key or a missing HTTP client is
// a configuration error.
func New(cfg Config) (*Verifier, error) {
	siteKey := strings.TrimSpace(cfg.SiteKey)
	secretKey := strings.TrimSpace(cfg.SecretKey)
	bypassKey := strings.TrimSpace(cfg.BypassKey)

	if siteKey == "" && secretKey == "" {
		if bypassKey != "" {
			return nil, errors.New("turnstile: a bypass key is set but Turnstile is not enabled")
		}
		return &Verifier{}, nil
	}
	if siteKey == "" || secretKey == "" {
		return nil, ErrPartialConfig
	}
	if bypassKey != "" && len(bypassKey) < minBypassKeyLength {
		return nil, fmt.Errorf("turnstile: bypass key must be at least %d bytes", minBypassKeyLength)
	}
	if cfg.HTTPClient == nil {
		return nil, errors.New("turnstile: an HTTP client is required")
	}

	endpoint := strings.TrimSpace(cfg.SiteverifyURL)
	if endpoint == "" {
		endpoint = DefaultSiteverifyURL
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}

	v := &Verifier{
		siteKey:   siteKey,
		secretKey: secretKey,
		failOpen:  cfg.FailOpen,
		endpoint:  endpoint,
		client:    cfg.HTTPClient,
		now:       now,
	}
	if bypassKey != "" {
		v.bypassKey = []byte(bypassKey)
	}
	return v, nil
}

// Enabled reports whether the widget must be rendered and verified.
func (v *Verifier) Enabled() bool {
	return v != nil && v.siteKey != "" && v.secretKey != ""
}

// BypassEnabled reports whether the in-cluster bypass is configured.
func (v *Verifier) BypassEnabled() bool {
	return v.Enabled() && len(v.bypassKey) > 0
}

// SiteKey is the public widget key ("" when disabled).
func (v *Verifier) SiteKey() string {
	if !v.Enabled() {
		return ""
	}
	return v.siteKey
}

// Check verifies the Turnstile token posted with req for the given action.
// bypassSubject is the login event id the bypass token must be bound to;
// "" disables the bypass for this form. The request form must be parseable
// (Check calls PostFormValue).
func (v *Verifier) Check(ctx context.Context, req *http.Request, action, bypassSubject string) Result {
	if !v.Enabled() {
		return Result{Outcome: OutcomeDisabled}
	}
	log := util.Log(ctx).WithField("turnstile_action", action)

	if bypassSubject != "" && v.BypassEnabled() {
		if presented := strings.TrimSpace(req.Header.Get(BypassHeader)); presented != "" {
			switch {
			case viaCloudflare(req):
				// A bypass token must never arrive through Cloudflare: the
				// automated sign-in reaches Envoy in-cluster. Seeing one here
				// means the token leaked; ignore it and alert.
				log.Error("turnstile bypass token presented through Cloudflare: ignored")
			case v.validBypass(presented, bypassSubject):
				log.Info("turnstile bypassed by a valid in-cluster bypass token")
				return Result{Outcome: OutcomeBypassed}
			default:
				log.Warn("turnstile bypass token invalid or expired: ignored")
			}
		}
	}

	token := strings.TrimSpace(req.PostFormValue(ResponseField))
	if token == "" {
		return Result{Outcome: OutcomeRejected, ErrorCodes: []string{"missing-input-response"}}
	}
	if len(token) > maxTokenLength {
		return Result{Outcome: OutcomeRejected, ErrorCodes: []string{"invalid-input-response"}}
	}

	resp, err := v.siteverify(ctx, token, ClientIP(req))
	if err != nil {
		if ctx.Err() != nil {
			// The caller went away; nothing to fail open for.
			return Result{Outcome: OutcomeUnavailableRejected}
		}
		var unavailable *unavailableError
		if !errors.As(err, &unavailable) {
			log.WithError(err).Error("turnstile siteverify returned an unusable response: rejecting")
			return Result{Outcome: OutcomeRejected, ErrorCodes: []string{"internal-error"}}
		}
		if v.failOpen {
			log.WithError(err).WithField("turnstile_fail_open", true).
				Error("turnstile siteverify unreachable: failing open (token present, rate limit still applies)")
			return Result{Outcome: OutcomeUnavailableAllowed}
		}
		log.WithError(err).WithField("turnstile_fail_open", false).
			Error("turnstile siteverify unreachable: failing closed")
		return Result{Outcome: OutcomeUnavailableRejected}
	}

	if !resp.Success {
		for _, code := range resp.ErrorCodes {
			if code == "missing-input-secret" || code == "invalid-input-secret" {
				log.WithField("error_codes", resp.ErrorCodes).
					Error("turnstile secret rejected by Cloudflare: check TURNSTILE_SECRET_KEY")
				break
			}
		}
		return Result{Outcome: OutcomeRejected, ErrorCodes: resp.ErrorCodes}
	}
	if resp.Action != "" && resp.Action != action {
		log.WithField("token_action", resp.Action).Warn("turnstile token minted for another form")
		return Result{Outcome: OutcomeRejected, ErrorCodes: []string{"action-mismatch"}}
	}
	return Result{Outcome: OutcomePassed}
}

type siteverifyResponse struct {
	Success    bool     `json:"success"`
	ErrorCodes []string `json:"error-codes"`
	Hostname   string   `json:"hostname"`
	Action     string   `json:"action"`
}

// unavailableError marks failures that mean "siteverify could not answer"
// (as opposed to "siteverify answered something unusable").
type unavailableError struct{ err error }

func (e *unavailableError) Error() string { return e.err.Error() }
func (e *unavailableError) Unwrap() error { return e.err }

func (v *Verifier) siteverify(ctx context.Context, token, remoteIP string) (*siteverifyResponse, error) {
	form := url.Values{}
	form.Set("secret", v.secretKey)
	form.Set("response", token)
	if remoteIP != "" {
		form.Set("remoteip", remoteIP)
	}
	// The HTTP client retries transient failures; an idempotency key makes
	// a retried validation of the same single-use token safe.
	form.Set("idempotency_key", uuid.NewString())

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, v.endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("build siteverify request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := v.client.Do(httpReq)
	if err != nil {
		return nil, &unavailableError{err: fmt.Errorf("siteverify request: %w", err)}
	}
	defer util.CloseAndLogOnError(ctx, resp.Body, "close siteverify response")

	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= http.StatusInternalServerError {
		return nil, &unavailableError{err: fmt.Errorf("siteverify status %d", resp.StatusCode)}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("siteverify status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSiteverifyBody))
	if err != nil {
		return nil, &unavailableError{err: fmt.Errorf("read siteverify response: %w", err)}
	}
	var out siteverifyResponse
	if err = json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode siteverify response: %w", err)
	}
	return &out, nil
}

// cloudflareHeaders are set by Cloudflare's edge on every proxied request and
// overwrite any client-supplied value.
var cloudflareHeaders = []string{"CF-Connecting-IP", "CF-Ray"}

// viaCloudflare reports whether the request traversed Cloudflare's proxy.
func viaCloudflare(req *http.Request) bool {
	for _, h := range cloudflareHeaders {
		if _, ok := req.Header[http.CanonicalHeaderKey(h)]; ok {
			return true
		}
	}
	return false
}

// ClientIP is the end user's address: CF-Connecting-IP when the request came
// through Cloudflare (Cloudflare overwrites any client-supplied value), else
// the first X-Forwarded-For entry / X-Real-IP / peer address.
func ClientIP(req *http.Request) string {
	if ip := strings.TrimSpace(req.Header.Get("CF-Connecting-IP")); ip != "" && net.ParseIP(ip) != nil {
		return ip
	}
	return util.GetIP(req)
}
