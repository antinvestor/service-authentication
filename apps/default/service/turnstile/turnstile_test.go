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

package turnstile_test

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/antinvestor/service-authentication/apps/default/service/turnstile"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// Cloudflare's documented Turnstile test keys
// (https://developers.cloudflare.com/turnstile/troubleshooting/testing/).
const (
	testSiteKeyPass     = "1x00000000000000000000AA"
	testSecretPass      = "1x0000000000000000000000000000000AA"
	testSecretFail      = "2x0000000000000000000000000000000AA"
	testSecretSpent     = "3x0000000000000000000000000000000AA"
	testDummyToken      = "XXXX.DUMMY.TOKEN.XXXX"
	testBypassKey       = "0123456789abcdef0123456789abcdef"
	testLoginEventID    = "le-123"
	testClientPublicIP  = "203.0.113.7"
	testSiteverifyLimit = 2 * time.Second
)

// fakeSiteverify answers like Cloudflare does for its test secrets and
// records what it was sent.
type fakeSiteverify struct {
	calls    atomic.Int32
	lastForm atomic.Value // url.Values
	action   string       // action to report on success ("" like the test keys)
	status   int          // override HTTP status (0 = 200)
	rawBody  string       // override body
	delay    time.Duration
}

func (f *fakeSiteverify) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.calls.Add(1)
	if f.delay > 0 {
		time.Sleep(f.delay)
	}
	_ = r.ParseForm()
	f.lastForm.Store(r.PostForm)
	if f.status != 0 {
		w.WriteHeader(f.status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if f.rawBody != "" {
		_, _ = w.Write([]byte(f.rawBody))
		return
	}
	resp := map[string]any{"success": false, "error-codes": []string{}}
	switch {
	case r.PostForm.Get("response") == "":
		resp["error-codes"] = []string{"missing-input-response"}
	case r.PostForm.Get("secret") == testSecretPass:
		resp["success"] = true
		resp["hostname"] = "example.com"
		if f.action != "" {
			resp["action"] = f.action
		}
	case r.PostForm.Get("secret") == testSecretFail:
		resp["error-codes"] = []string{"invalid-input-response"}
	case r.PostForm.Get("secret") == testSecretSpent:
		resp["error-codes"] = []string{"timeout-or-duplicate"}
	default:
		resp["error-codes"] = []string{"invalid-input-secret"}
	}
	_ = json.NewEncoder(w).Encode(resp)
}

func (f *fakeSiteverify) form() url.Values {
	v, _ := f.lastForm.Load().(url.Values)
	return v
}

type opts struct {
	secret    string
	bypassKey string
	failOpen  bool
	failMax   int // fail-open admissions per minute (default 1000 when failOpen)
	endpoint  string
	now       time.Time
	clock     func() time.Time
	hostnames []string // default: example.com (what the test keys report)
	replay    turnstile.ReplayGuard
}

// memReplay is a set-if-absent store like the shared cache.
type memReplay struct {
	mu   sync.Mutex
	seen map[string]time.Duration
	err  error
}

func (m *memReplay) FirstUse(_ context.Context, key string, ttl time.Duration) (bool, error) {
	if m.err != nil {
		return false, m.err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.seen == nil {
		m.seen = map[string]time.Duration{}
	}
	if _, ok := m.seen[key]; ok {
		return false, nil
	}
	m.seen[key] = ttl
	return true, nil
}

func newVerifier(t *testing.T, o opts) *turnstile.Verifier {
	t.Helper()
	if o.hostnames == nil {
		o.hostnames = []string{"example.com"}
	}
	if o.failOpen && o.failMax == 0 {
		o.failMax = 1000
	}
	if o.bypassKey != "" && o.replay == nil {
		o.replay = &memReplay{}
	}
	cfg := turnstile.Config{
		SiteKey:              testSiteKeyPass,
		SecretKey:            o.secret,
		BypassKey:            o.bypassKey,
		FailOpen:             o.failOpen,
		FailOpenMaxPerMinute: o.failMax,
		Hostnames:            o.hostnames,
		ReplayGuard:          o.replay,
		SiteverifyURL:        o.endpoint,
		HTTPClient:           &http.Client{Timeout: testSiteverifyLimit},
	}
	switch {
	case o.clock != nil:
		cfg.Now = o.clock
	case !o.now.IsZero():
		now := o.now
		cfg.Now = func() time.Time { return now }
	}
	v, err := turnstile.New(cfg)
	require.NoError(t, err)
	require.True(t, v.Enabled())
	return v
}

// formRequest builds a login form POST as it reaches the service.
func formRequest(token string, headers map[string]string) *http.Request {
	form := url.Values{"contactDetail": {"someone@example.com"}}
	if token != "" {
		form.Set(turnstile.ResponseField, token)
	}
	req := httptest.NewRequest(http.MethodPost, "/s/login/"+testLoginEventID+"/post", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return req
}

func TestNew(t *testing.T) {
	client := &http.Client{Timeout: time.Second}
	hosts := []string{"accounts.stawi.org"}
	guard := &memReplay{}
	tests := []struct {
		name    string
		cfg     turnstile.Config
		enabled bool
		bypass  bool
		wantErr bool
	}{
		{name: "both keys empty is disabled", cfg: turnstile.Config{}, enabled: false},
		{name: "whitespace keys are disabled", cfg: turnstile.Config{SiteKey: "  ", SecretKey: "\t"}, enabled: false},
		{name: "site key only is an error", cfg: turnstile.Config{SiteKey: testSiteKeyPass, HTTPClient: client}, wantErr: true},
		{name: "secret only is an error", cfg: turnstile.Config{SecretKey: testSecretPass, HTTPClient: client}, wantErr: true},
		{name: "bypass key without turnstile is an error", cfg: turnstile.Config{BypassKey: testBypassKey}, wantErr: true},
		{name: "short bypass key is an error", cfg: turnstile.Config{SiteKey: testSiteKeyPass, SecretKey: testSecretPass, BypassKey: "short", HTTPClient: client, Hostnames: hosts, ReplayGuard: guard}, wantErr: true},
		{name: "missing http client is an error", cfg: turnstile.Config{SiteKey: testSiteKeyPass, SecretKey: testSecretPass, Hostnames: hosts}, wantErr: true},
		{name: "missing hostnames is an error", cfg: turnstile.Config{SiteKey: testSiteKeyPass, SecretKey: testSecretPass, HTTPClient: client, Hostnames: []string{" "}}, wantErr: true},
		{name: "bypass key without replay guard is an error", cfg: turnstile.Config{SiteKey: testSiteKeyPass, SecretKey: testSecretPass, BypassKey: testBypassKey, HTTPClient: client, Hostnames: hosts}, wantErr: true},
		{name: "both keys enable", cfg: turnstile.Config{SiteKey: testSiteKeyPass, SecretKey: testSecretPass, HTTPClient: client, Hostnames: hosts}, enabled: true},
		{name: "bypass key enables bypass", cfg: turnstile.Config{SiteKey: testSiteKeyPass, SecretKey: testSecretPass, BypassKey: testBypassKey, HTTPClient: client, Hostnames: hosts, ReplayGuard: guard}, enabled: true, bypass: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, err := turnstile.New(tt.cfg)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.enabled, v.Enabled())
			require.Equal(t, tt.bypass, v.BypassEnabled())
			if tt.enabled {
				require.Equal(t, testSiteKeyPass, v.SiteKey())
			} else {
				require.Empty(t, v.SiteKey())
			}
		})
	}
}

func TestCheckDisabled(t *testing.T) {
	var nilVerifier *turnstile.Verifier
	disabled, err := turnstile.New(turnstile.Config{})
	require.NoError(t, err)

	for name, v := range map[string]*turnstile.Verifier{"nil": nilVerifier, "unconfigured": disabled} {
		t.Run(name, func(t *testing.T) {
			res := v.Check(t.Context(), formRequest("", nil), turnstile.ActionLogin, testLoginEventID)
			require.Equal(t, turnstile.OutcomeDisabled, res.Outcome)
			require.True(t, res.Outcome.Allowed())
			require.Empty(t, v.SiteKey())
		})
	}
}

func TestCheckSiteverify(t *testing.T) {
	tests := []struct {
		name      string
		secret    string
		token     string
		action    string // action siteverify reports
		hostnames []string
		headers   map[string]string
		outcome   turnstile.Outcome
		codes     []string
		wantCalls int32
	}{
		{name: "enabled valid token", secret: testSecretPass, token: testDummyToken, outcome: turnstile.OutcomePassed, wantCalls: 1},
		{name: "enabled valid token matching action", secret: testSecretPass, token: testDummyToken, action: turnstile.ActionLogin, outcome: turnstile.OutcomePassed, wantCalls: 1},
		{name: "enabled token minted for another form", secret: testSecretPass, token: testDummyToken, action: turnstile.ActionFedCMLogin, outcome: turnstile.OutcomeRejected, codes: []string{"action-mismatch"}, wantCalls: 1},
		{name: "enabled invalid token", secret: testSecretFail, token: testDummyToken, outcome: turnstile.OutcomeRejected, codes: []string{"invalid-input-response"}, wantCalls: 1},
		{name: "enabled spent token", secret: testSecretSpent, token: testDummyToken, outcome: turnstile.OutcomeRejected, codes: []string{"timeout-or-duplicate"}, wantCalls: 1},
		{name: "enabled missing token never calls siteverify", secret: testSecretPass, token: "", outcome: turnstile.OutcomeRejected, codes: []string{"missing-input-response"}, wantCalls: 0},
		{name: "enabled whitespace token is missing", secret: testSecretPass, token: "   ", outcome: turnstile.OutcomeRejected, codes: []string{"missing-input-response"}, wantCalls: 0},
		{name: "enabled oversized token never calls siteverify", secret: testSecretPass, token: strings.Repeat("a", 2049), outcome: turnstile.OutcomeRejected, codes: []string{"invalid-input-response"}, wantCalls: 0},
		{name: "enabled wrong secret fails closed", secret: "0x-not-our-secret", token: testDummyToken, outcome: turnstile.OutcomeRejected, codes: []string{"invalid-input-secret"}, wantCalls: 1},
		{name: "enabled token solved on another hostname", secret: testSecretPass, token: testDummyToken, hostnames: []string{"accounts.stawi.org"}, outcome: turnstile.OutcomeRejected, codes: []string{"hostname-mismatch"}, wantCalls: 1},
		{name: "enabled hostname match is case-insensitive", secret: testSecretPass, token: testDummyToken, hostnames: []string{"accounts.stawi.org", "EXAMPLE.com"}, outcome: turnstile.OutcomePassed, wantCalls: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &fakeSiteverify{action: tt.action}
			srv := httptest.NewServer(fake)
			defer srv.Close()

			v := newVerifier(t, opts{secret: tt.secret, endpoint: srv.URL, failOpen: true, hostnames: tt.hostnames})
			res := v.Check(t.Context(), formRequest(tt.token, tt.headers), turnstile.ActionLogin, testLoginEventID)

			require.Equal(t, tt.outcome, res.Outcome, "outcome %s", res.Outcome)
			require.Equal(t, tt.outcome.Allowed(), res.Outcome.Allowed())
			if tt.codes != nil {
				require.Equal(t, tt.codes, res.ErrorCodes)
			}
			require.Equal(t, tt.wantCalls, fake.calls.Load())
			if tt.wantCalls > 0 {
				form := fake.form()
				require.Equal(t, tt.secret, form.Get("secret"))
				require.Equal(t, strings.TrimSpace(tt.token), form.Get("response"))
				_, uerr := uuid.Parse(form.Get("idempotency_key"))
				require.NoError(t, uerr, "idempotency_key must be a UUID")
			}
		})
	}
}

func TestCheckSendsRemoteIP(t *testing.T) {
	tests := []struct {
		name    string
		headers map[string]string
		want    string
	}{
		{name: "cloudflare client ip wins over spoofable forwarded-for", headers: map[string]string{"CF-Connecting-IP": testClientPublicIP, "X-Forwarded-For": "198.51.100.1"}, want: testClientPublicIP},
		{name: "invalid cloudflare header falls back", headers: map[string]string{"CF-Connecting-IP": "not-an-ip", "X-Forwarded-For": "198.51.100.1"}, want: "198.51.100.1"},
		{name: "no cloudflare header uses forwarded-for", headers: map[string]string{"X-Forwarded-For": "198.51.100.2, 10.42.0.5"}, want: "198.51.100.2"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &fakeSiteverify{}
			srv := httptest.NewServer(fake)
			defer srv.Close()
			v := newVerifier(t, opts{secret: testSecretPass, endpoint: srv.URL})

			res := v.Check(t.Context(), formRequest(testDummyToken, tt.headers), turnstile.ActionLogin, "")
			require.Equal(t, turnstile.OutcomePassed, res.Outcome)
			require.Equal(t, tt.want, fake.form().Get("remoteip"))
		})
	}
}

func TestCheckSiteverifyUnavailable(t *testing.T) {
	closedURL := func(t *testing.T) string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		addr := l.Addr().String()
		require.NoError(t, l.Close())
		return "http://" + addr + "/siteverify"
	}

	tests := []struct {
		name     string
		fake     *fakeSiteverify // nil: nothing listens
		failOpen bool
		token    string
		outcome  turnstile.Outcome
	}{
		{name: "5xx fail-open admits a token-bearing request", fake: &fakeSiteverify{status: http.StatusServiceUnavailable}, failOpen: true, token: testDummyToken, outcome: turnstile.OutcomeUnavailableAllowed},
		{name: "5xx fail-closed refuses", fake: &fakeSiteverify{status: http.StatusBadGateway}, failOpen: false, token: testDummyToken, outcome: turnstile.OutcomeUnavailableRejected},
		{name: "429 fail-open", fake: &fakeSiteverify{status: http.StatusTooManyRequests}, failOpen: true, token: testDummyToken, outcome: turnstile.OutcomeUnavailableAllowed},
		{name: "connection refused fail-open", fake: nil, failOpen: true, token: testDummyToken, outcome: turnstile.OutcomeUnavailableAllowed},
		{name: "connection refused fail-closed", fake: nil, failOpen: false, token: testDummyToken, outcome: turnstile.OutcomeUnavailableRejected},
		{name: "client timeout fail-open", fake: &fakeSiteverify{delay: testSiteverifyLimit + time.Second}, failOpen: true, token: testDummyToken, outcome: turnstile.OutcomeUnavailableAllowed},
		{name: "fail-open never admits a request without a token", fake: nil, failOpen: true, token: "", outcome: turnstile.OutcomeRejected},
		{name: "4xx is not an outage: refused even with fail-open", fake: &fakeSiteverify{status: http.StatusBadRequest}, failOpen: true, token: testDummyToken, outcome: turnstile.OutcomeRejected},
		{name: "garbage 200 body is refused even with fail-open", fake: &fakeSiteverify{rawBody: "<html>oops"}, failOpen: true, token: testDummyToken, outcome: turnstile.OutcomeRejected},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			endpoint := ""
			if tt.fake == nil {
				endpoint = closedURL(t)
			} else {
				srv := httptest.NewServer(tt.fake)
				defer srv.Close()
				endpoint = srv.URL
			}
			v := newVerifier(t, opts{secret: testSecretPass, endpoint: endpoint, failOpen: tt.failOpen})
			res := v.Check(t.Context(), formRequest(tt.token, nil), turnstile.ActionLogin, "")
			require.Equal(t, tt.outcome, res.Outcome, "outcome %s", res.Outcome)
		})
	}
}

func TestBypassVector(t *testing.T) {
	// Pinned so the deploy repo's shell signer (openssl) stays compatible:
	//   printf 'stawi-turnstile-bypass/v1\nle-123\n1900000000' |
	//     openssl dgst -sha256 -mac HMAC -macopt key:<key> -binary | basenc --base64url | tr -d '='
	got := turnstile.SignBypass([]byte(testBypassKey), testLoginEventID, time.Unix(1900000000, 0))
	require.Equal(t, "v1.1900000000.59Dsf6v2U4L9fHZm-y104UwcdHwsHZ2ZHT-qFleJXx4", got)
}

func TestCheckBypass(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	key := []byte(testBypassKey)
	valid := turnstile.SignBypass(key, testLoginEventID, now.Add(5*time.Minute))

	tests := []struct {
		name      string
		bypassKey string
		subject   string // bypass subject the handler passes
		header    string
		headers   map[string]string
		outcome   turnstile.Outcome
	}{
		{name: "valid in-cluster bypass", bypassKey: testBypassKey, subject: testLoginEventID, header: valid, outcome: turnstile.OutcomeBypassed},
		{name: "through cloudflare (CF-Connecting-IP) the bypass is ignored", bypassKey: testBypassKey, subject: testLoginEventID, header: valid, headers: map[string]string{"CF-Connecting-IP": testClientPublicIP}, outcome: turnstile.OutcomeRejected},
		{name: "through cloudflare (CF-Ray) the bypass is ignored", bypassKey: testBypassKey, subject: testLoginEventID, header: valid, headers: map[string]string{"CF-Ray": "a62c7a0d5b20c84d-EBB"}, outcome: turnstile.OutcomeRejected},
		{name: "empty CF-Connecting-IP still counts as cloudflare", bypassKey: testBypassKey, subject: testLoginEventID, header: valid, headers: map[string]string{"CF-Connecting-IP": ""}, outcome: turnstile.OutcomeRejected},
		{name: "token bound to another login event", bypassKey: testBypassKey, subject: "le-other", header: valid, outcome: turnstile.OutcomeRejected},
		{name: "form without a bypass subject", bypassKey: testBypassKey, subject: "", header: valid, outcome: turnstile.OutcomeRejected},
		{name: "bypass key not configured", bypassKey: "", subject: testLoginEventID, header: valid, outcome: turnstile.OutcomeRejected},
		{name: "signed with another key", bypassKey: testBypassKey, subject: testLoginEventID, header: turnstile.SignBypass([]byte("ffffffffffffffffffffffffffffffff"), testLoginEventID, now.Add(time.Minute)), outcome: turnstile.OutcomeRejected},
		{name: "expired", bypassKey: testBypassKey, subject: testLoginEventID, header: turnstile.SignBypass(key, testLoginEventID, now.Add(-time.Second)), outcome: turnstile.OutcomeRejected},
		{name: "expires exactly now", bypassKey: testBypassKey, subject: testLoginEventID, header: turnstile.SignBypass(key, testLoginEventID, now), outcome: turnstile.OutcomeRejected},
		{name: "lifetime beyond the maximum", bypassKey: testBypassKey, subject: testLoginEventID, header: turnstile.SignBypass(key, testLoginEventID, now.Add(turnstile.MaxBypassLifetime+time.Second)), outcome: turnstile.OutcomeRejected},
		{name: "lifetime at the maximum", bypassKey: testBypassKey, subject: testLoginEventID, header: turnstile.SignBypass(key, testLoginEventID, now.Add(turnstile.MaxBypassLifetime)), outcome: turnstile.OutcomeBypassed},
		{name: "tampered expiry", bypassKey: testBypassKey, subject: testLoginEventID, header: strings.Replace(valid, ".1800000300.", ".1800000400.", 1), outcome: turnstile.OutcomeRejected},
		{name: "non-canonical expiry", bypassKey: testBypassKey, subject: testLoginEventID, header: strings.Replace(valid, ".1800000300.", ".01800000300.", 1), outcome: turnstile.OutcomeRejected},
		{name: "wrong version", bypassKey: testBypassKey, subject: testLoginEventID, header: "v2" + strings.TrimPrefix(valid, "v1"), outcome: turnstile.OutcomeRejected},
		{name: "garbage", bypassKey: testBypassKey, subject: testLoginEventID, header: "nope", outcome: turnstile.OutcomeRejected},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Siteverify always fails here, so only the bypass can admit.
			fake := &fakeSiteverify{}
			srv := httptest.NewServer(fake)
			defer srv.Close()
			v := newVerifier(t, opts{secret: testSecretFail, bypassKey: tt.bypassKey, endpoint: srv.URL, now: now})

			headers := map[string]string{turnstile.BypassHeader: tt.header}
			for k, val := range tt.headers {
				headers[k] = val
			}
			req := formRequest(testDummyToken, nil)
			for k, val := range headers {
				req.Header[http.CanonicalHeaderKey(k)] = []string{val}
			}
			res := v.Check(t.Context(), req, turnstile.ActionLogin, tt.subject)
			require.Equal(t, tt.outcome, res.Outcome, "outcome %s", res.Outcome)
			if tt.outcome == turnstile.OutcomeBypassed {
				require.Zero(t, fake.calls.Load(), "a bypass must not call siteverify")
			}
		})
	}
}

// TestLiveSiteverify exercises Cloudflare's real endpoint with its documented
// test secrets. Network-dependent, so opt-in: TURNSTILE_LIVE_TEST=1.
func TestLiveSiteverify(t *testing.T) {
	if os.Getenv("TURNSTILE_LIVE_TEST") != "1" {
		t.Skip("set TURNSTILE_LIVE_TEST=1 to call challenges.cloudflare.com")
	}
	tests := []struct {
		secret  string
		outcome turnstile.Outcome
	}{
		{testSecretPass, turnstile.OutcomePassed},
		{testSecretFail, turnstile.OutcomeRejected},
		{testSecretSpent, turnstile.OutcomeRejected},
	}
	for _, tt := range tests {
		t.Run(tt.secret[:2], func(t *testing.T) {
			v, err := turnstile.New(turnstile.Config{
				SiteKey: testSiteKeyPass, SecretKey: tt.secret, Hostnames: []string{"example.com"},
				HTTPClient: &http.Client{Timeout: 10 * time.Second},
			})
			require.NoError(t, err)
			res := v.Check(t.Context(), formRequest(testDummyToken, map[string]string{"CF-Connecting-IP": testClientPublicIP}), turnstile.ActionLogin, "")
			require.Equal(t, tt.outcome, res.Outcome, "codes %v", res.ErrorCodes)
		})
	}
}

func TestFailOpenBudget(t *testing.T) {
	srv := httptest.NewServer(&fakeSiteverify{status: http.StatusServiceUnavailable})
	defer srv.Close()
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { return now }
	v := newVerifier(t, opts{secret: testSecretPass, endpoint: srv.URL, failOpen: true, failMax: 2, clock: clock})

	check := func() turnstile.Outcome {
		return v.Check(t.Context(), formRequest(testDummyToken, nil), turnstile.ActionLogin, "").Outcome
	}
	require.Equal(t, turnstile.OutcomeUnavailableAllowed, check())
	require.Equal(t, turnstile.OutcomeUnavailableAllowed, check())
	require.Equal(t, turnstile.OutcomeUnavailableRejected, check(), "budget spent: fail closed")
	now = now.Add(59 * time.Second)
	require.Equal(t, turnstile.OutcomeUnavailableRejected, check(), "same minute")
	now = now.Add(2 * time.Second)
	require.Equal(t, turnstile.OutcomeUnavailableAllowed, check(), "next minute: budget renewed")
}

func TestFailOpenDisabledByZeroBudget(t *testing.T) {
	srv := httptest.NewServer(&fakeSiteverify{status: http.StatusServiceUnavailable})
	defer srv.Close()
	v, err := turnstile.New(turnstile.Config{
		SiteKey: testSiteKeyPass, SecretKey: testSecretPass, Hostnames: []string{"example.com"},
		FailOpen: true, FailOpenMaxPerMinute: 0, SiteverifyURL: srv.URL,
		HTTPClient: &http.Client{Timeout: testSiteverifyLimit},
	})
	require.NoError(t, err)
	res := v.Check(t.Context(), formRequest(testDummyToken, nil), turnstile.ActionLogin, "")
	require.Equal(t, turnstile.OutcomeUnavailableRejected, res.Outcome)
}

func TestBypassSingleUse(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	srv := httptest.NewServer(&fakeSiteverify{})
	defer srv.Close()
	guard := &memReplay{}
	v := newVerifier(t, opts{secret: testSecretFail, bypassKey: testBypassKey, endpoint: srv.URL, now: now, replay: guard})
	token := turnstile.SignBypass([]byte(testBypassKey), testLoginEventID, now.Add(5*time.Minute))

	use := func() turnstile.Outcome {
		req := formRequest("", map[string]string{turnstile.BypassHeader: token})
		return v.Check(t.Context(), req, turnstile.ActionLogin, testLoginEventID).Outcome
	}
	require.Equal(t, turnstile.OutcomeBypassed, use())
	require.Equal(t, turnstile.OutcomeRejected, use(), "a replayed bypass token is refused")
	require.Len(t, guard.seen, 1)
	for _, ttl := range guard.seen {
		require.Equal(t, 6*time.Minute, ttl, "recorded until expiry plus grace")
	}

	failing := newVerifier(t, opts{secret: testSecretFail, bypassKey: testBypassKey, endpoint: srv.URL, now: now,
		replay: &memReplay{err: errors.New("cache down")}})
	req := formRequest("", map[string]string{turnstile.BypassHeader: token})
	require.Equal(t, turnstile.OutcomeRejected, failing.Check(t.Context(), req, turnstile.ActionLogin, testLoginEventID).Outcome,
		"no replay record: no bypass")
}
