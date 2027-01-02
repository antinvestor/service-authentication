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

package handlers

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/antinvestor/service-authentication/apps/default/service/hydra"
	"github.com/antinvestor/service-authentication/apps/default/service/models"
	"github.com/antinvestor/service-authentication/apps/default/service/turnstile"
	"github.com/antinvestor/service-authentication/apps/default/utils"
	client "github.com/ory/hydra-client-go/v25"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/util"
)

// Login flow error definitions for consistent error handling
var (
	ErrLoginChallengeNotFound = errors.New("login_challenge not found")
	ErrLoginEventNotFound     = errors.New("login_event not found")
	ErrClientIDMissing        = errors.New("client_id is required for login")
	ErrLoginEventCacheFailure = errors.New("failed to cache login event")
)

// userFacingError carries a safe title/message for the error page while
// preserving the full cause for logs. Used when ExposeErrors is false so
// users see actionable copy instead of the generic "Error / unexpected".
type userFacingError struct {
	title   string
	message string
	cause   error
}

func (e *userFacingError) Error() string {
	if e == nil {
		return ""
	}
	if e.cause != nil {
		return e.cause.Error()
	}
	return e.message
}

func (e *userFacingError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.cause
}

// isTransientNetworkError reports timeouts / connectivity failures so handlers
// can map them to actionable user-facing copy. Deadlines come from the
// outbound HTTP client, not per-call context budgets.
func isTransientNetworkError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return true
	}
	msg := strings.ToLower(err.Error())
	for _, needle := range []string{
		"timeout",
		"deadline exceeded",
		"connection refused",
		"connection reset",
		"temporary failure",
		"i/o timeout",
		"unavailable",
		"eof",
	} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}

// loginEventPropertyFedCMNonce holds the per-login nonce we pass into
// navigator.credentials.get({identity: …}) on /s/login. The id_token returned
// by FedCM (from either our own IdP or a federated provider like Google) MUST
// carry this exact value in its "nonce" claim, otherwise the completion
// endpoints reject it as a replay or substitution attempt. Persisting the
// nonce here — rather than re-deriving it from a cookie or signed token —
// gives us a single server-controlled binding that's destroyed alongside the
// LoginEvent when the login completes.
const loginEventPropertyFedCMNonce = "fedcm_nonce"

// loginEventPropertyReauthRequested marks a login whose authorization request
// asked for re-authentication; FedCM completion refuses such a login.
const loginEventPropertyReauthRequested = "reauth_requested"

// loginEventPropertyReauthMaxAge holds the request's max_age (seconds), when
// it had one, so provider redirects can forward it.
const loginEventPropertyReauthMaxAge = "reauth_max_age"

// loginEventPropertyRequestedAt is when the login page was requested (unix
// seconds). A provider login counts as fresh only if the provider's verified
// auth_time is no older than this, less clock skew.
const loginEventPropertyRequestedAt = "requested_at"

// loginEventPropertyCredentialAt is when the person presented a credential
// for this login (unix seconds): a code verified, or a provider's verified
// id_token auth_time for a provider_verified login. Absent otherwise.
const loginEventPropertyCredentialAt = "credential_at"

// loginEventPropertyACR is the acr a provider login was accepted with
// (provider_verified or provider_unverified), kept for a workspace resume.
const loginEventPropertyACR = "login_acr"

// requestedMaxAge returns the max_age (seconds) of the request behind a
// login, if it has a valid one.
func requestedMaxAge(loginReq *client.OAuth2LoginRequest) (int64, bool) {
	if loginReq == nil {
		return 0, false
	}
	requestURL, err := url.Parse(loginReq.GetRequestUrl())
	if err != nil || !requestURL.Query().Has("max_age") {
		return 0, false
	}
	maxAge, err := strconv.ParseInt(requestURL.Query().Get("max_age"), 10, 64)
	if err != nil || maxAge < 0 {
		return 0, true
	}
	return maxAge, true
}

// loginRequestWantsReauthentication reports whether the authorization
// request behind a login asks for the person to authenticate again:
// prompt=login, or any max_age (when Hydra still shows the login page with
// max_age set, the existing session is too old for it).
func loginRequestWantsReauthentication(loginReq *client.OAuth2LoginRequest) bool {
	if loginReq == nil {
		return false
	}
	requestURL, err := url.Parse(loginReq.GetRequestUrl())
	if err != nil {
		return false
	}
	query := requestURL.Query()
	if query.Has("max_age") {
		return true
	}
	for _, prompt := range query["prompt"] {
		if slices.Contains(strings.Fields(prompt), "login") {
			return true
		}
	}
	return false
}

const SessionKeyLoginStorageName = "login-storage"
const SessionKeyLoginEventID = "login-event-id"

// updateTenancyForLoginEvent enriches a cached login event with partition/tenant
// info. Used by paths that already have a login_event_id (e.g. Google FedCM
// completion) and can tolerate soft failure. For the initial GET /s/login form
// render use softEnrichLoginEventTenancy with the Hydra login request instead —
// that path stays local (metadata/cache) and never blocks page render on RPCs.
//
// Resolution order (when not soft-enriching from the login request):
//  1. Tenancy service GetOAuthClient → partition
//  2. Hydra OAuth2 client metadata tenant_id/partition_id
func (h *AuthServer) updateTenancyForLoginEvent(ctx context.Context, loginEventID string) {
	log := util.Log(ctx).WithField("login_event_id", loginEventID)
	start := time.Now()

	// Soft budget so callers (FedCM) cannot hang for Frame's 30s default.

	loginEvt, err := h.getLoginEventFromCache(ctx, loginEventID)
	if err != nil {
		log.WithError(err).WithField("duration_ms", time.Since(start).Milliseconds()).
			Error("cache lookup failed for login event")
		return
	}

	if loginEvt.ClientID == "" {
		log.Warn("login event missing client_id - cannot enrich with partition info")
		return
	}

	// Prefer Hydra admin first (no self-token loop), then tenancy best-effort.
	source := tenancySourceHydraAdmin
	tenantID, partitionID, metaErr := h.tenancyIDsFromHydraClient(ctx, loginEvt.ClientID)
	if metaErr == nil {
		loginEvt.TenantID = tenantID
		loginEvt.PartitionID = partitionID
	} else {
		partitionObj, partErr := h.resolvePartitionByClientID(ctx, loginEvt.ClientID)
		if partErr != nil || partitionObj == nil {
			log.WithError(metaErr).WithField("client_id", loginEvt.ClientID).
				Warn("login event tenancy enrichment failed within soft budget")
			return
		}
		loginEvt.PartitionID = partitionObj.GetId()
		loginEvt.TenantID = partitionObj.GetTenantId()
		source = tenancySourceTenancy
	}

	if !ValidTenancyPair(loginEvt.TenantID, loginEvt.PartitionID) {
		log.WithFields(map[string]any{
			"client_id":    loginEvt.ClientID,
			"tenant_id":    loginEvt.TenantID,
			"partition_id": loginEvt.PartitionID,
		}).Warn("resolved incomplete tenancy pair for login event")
		return
	}

	if err = h.setLoginEventToCache(ctx, loginEvt); err != nil {
		log.WithError(err).Error("failed to update login event cache with partition info")
		return
	}

	log.WithFields(map[string]any{
		"partition_id":   loginEvt.PartitionID,
		"tenant_id":      loginEvt.TenantID,
		"tenancy_source": source,
		"duration_ms":    time.Since(start).Milliseconds(),
	}).Debug("login event enriched with partition info")
}

// createLoginEvent creates a new login event and best-effort caches it for the
// OAuth2 flow. Cache failure must never block form render (p99 SLO): Valkey
// spikes were hard-failing GET /s/login into the error page under formCtx.
func (h *AuthServer) createLoginEvent(ctx context.Context, req *http.Request, loginReq *client.OAuth2LoginRequest, loginChallenge string) (*models.LoginEvent, error) {
	log := util.Log(ctx)
	start := time.Now()

	deviceSessionID := utils.SessionIDFromContext(ctx)

	cli, ok := loginReq.GetClientOk()
	if !ok || cli.GetClientId() == "" {
		log.WithField("oauth2_session_id", loginReq.GetSessionId()).
			Error("login request missing client_id")
		return nil, ErrClientIDMissing
	}

	clientID := cli.GetClientId()
	loginEvt := models.LoginEvent{
		ClientID:         clientID,
		LoginChallengeID: loginChallenge,
		SessionID:        deviceSessionID,
		Oauth2SessionID:  loginReq.GetSessionId(),
		IP:               util.GetIP(req),
		Client:           req.UserAgent(),
	}
	loginEvt.ID = util.IDString()
	applyRequestedWorkspace(&loginEvt, loginReq)

	// Detached cache write: never inherit a spent formCtx deadline.
	if err := h.setLoginEventToCache(ctx, &loginEvt); err != nil {
		log.WithError(err).WithFields(map[string]any{
			"login_event_id": loginEvt.GetID(),
			"client_id":      clientID,
		}).Warn("failed to cache login event on create — rendering form anyway")
	}

	log.WithFields(map[string]any{
		"login_event_id": loginEvt.GetID(),
		"client_id":      clientID,
		"session_id":     deviceSessionID,
		"oauth2_session": loginReq.GetSessionId(),
		"duration_ms":    time.Since(start).Milliseconds(),
	}).Debug("login event created")

	h.emitAnalyticsEvent(ctx, req, "", evtLoginEventCreated, map[string]any{
		"login_event_id": loginEvt.GetID(),
		"client_id":      clientID,
	})

	return &loginEvt, nil
}

// LoginEndpointShow displays the login page for OAuth2 authorization flow.
// It validates the login challenge, checks for session skip, and renders the login form.
//
// Soft-enriches tenancy from login-request metadata / shared cache only;
// Hydra GetLoginRequest is bounded by the admin HTTP client timeout.
func (h *AuthServer) LoginEndpointShow(rw http.ResponseWriter, req *http.Request) error {
	ctx := req.Context()
	start := time.Now()
	log := util.Log(ctx)

	hydraCli := h.defaultHydraCli

	// Step 1: Extract and validate login challenge
	loginChallenge, err := hydra.GetLoginChallengeID(req)
	if err != nil {
		log.WithError(err).WithField("url", req.URL.String()).
			Warn("missing or invalid login_challenge parameter")
		return fmt.Errorf("%w: %v", ErrLoginChallengeNotFound, err)
	}

	// Use first 16 chars of challenge for logging (avoid logging full challenge)
	challengePrefix := loginChallenge
	if len(challengePrefix) > 16 {
		challengePrefix = challengePrefix[:16]
	}
	log = log.WithField("login_challenge_prefix", challengePrefix)

	// Step 2: Fetch login request from Hydra (client timeout + Frame retries).
	getLogReq, err := hydraCli.GetLoginRequest(ctx, loginChallenge)
	if err != nil {
		log.WithError(err).Error("hydra login request lookup failed")
		return &userFacingError{
			title:   "Sign-in temporarily unavailable",
			message: "We could not start sign-in just now. Please go back and try again.",
			cause:   fmt.Errorf("failed to get login request from hydra: %w", err),
		}
	}

	// Step 3: Handle session skip (already authenticated) — soft budget.
	// Never abort the OAuth challenge on skip failure: fall through to the
	// login form (same posture as remember-me). Hard errors here previously
	// caused Hydra "Authorization request must be aborted" + gateway 504s
	// for returning users (device S2S + login_events INSERT under 800ms).
	if getLogReq.Skip {
		subjectID := getLogReq.GetSubject()
		oauth2SessionID := getLogReq.GetSessionId()
		log.WithFields(map[string]any{
			"subject_id":        subjectID,
			"oauth2_session_id": oauth2SessionID,
		}).Debug("skipping login - session already exists")

		skipLoginEvent, skipErr := h.resumeSkippedLogin(ctx, req, getLogReq, loginChallenge, subjectID)
		if skipErr == nil && skipLoginEvent != nil {
			params := &hydra.AcceptLoginRequestParams{
				LoginChallenge:   loginChallenge,
				SubjectID:        subjectID,
				SessionID:        skipLoginEvent.GetID(),
				ExtendSession:    true,
				Remember:         true,
				RememberDuration: h.config.SessionRememberDuration,
			}
			loginCtx := map[string]any{
				"login_event_id": skipLoginEvent.GetID(),
			}
			redirectURL, acceptErr := hydraCli.AcceptLoginRequest(ctx, params, loginCtx, "session_refresh")
			if acceptErr == nil {
				log.WithFields(map[string]any{
					"subject_id":     subjectID,
					"login_event_id": skipLoginEvent.GetID(),
					"duration_ms":    time.Since(start).Milliseconds(),
				}).Info("login skipped - redirecting to OAuth2 flow")
				setLoginStatusLoggedIn(rw)
				http.Redirect(rw, req, redirectURL, http.StatusSeeOther)
				return nil
			}
			log.WithError(acceptErr).Warn("session skip accept failed - showing login form")
		} else {
			if skipErr != nil {
				log.WithError(skipErr).Warn("session skip event resolve failed - showing login form")
			}
		}
	}

	// A client asking for re-authentication (prompt=login, max_age) wants
	// proof the person is present now. Hydra stamps whatever login we accept
	// as fresh, so a cookie-only sign-in (remember-me, our own FedCM) must not
	// answer it: the credential form is shown instead.
	reauthRequested := loginRequestWantsReauthentication(getLogReq)

	// Step 3.5: Attempt remember-me auto-login (soft budget — fall through to form)
	rememberMeLoginEventID := h.getRememberMeLoginEventID(req)
	if reauthRequested && rememberMeLoginEventID != "" {
		log.Debug("re-authentication requested - remember-me not used")
	}
	if rememberMeLoginEventID != "" && !reauthRequested {
		redirectURL, rememberErr := h.attemptRememberMeLogin(ctx, req, loginChallenge, getLogReq, rememberMeLoginEventID)
		if rememberErr == nil {
			log.WithField("old_login_event_id", rememberMeLoginEventID).
				Info("remember-me auto-login successful")
			setLoginStatusLoggedIn(rw)
			http.Redirect(rw, req, redirectURL, http.StatusSeeOther)
			return nil
		}
		log.WithError(rememberErr).Debug("remember-me auto-login failed - showing login form")
	}

	// Step 4–7: New authentication form path (form budget).
	// Use parent ctx for template i18n; only short steps use formCtx so a
	// spent form budget cannot block HTML render after event creation.

	loginEvent, err := h.createLoginEvent(ctx, req, getLogReq, loginChallenge)
	if err != nil {
		log.WithError(err).Error("failed to create login event")
		return err
	}

	// Soft tenancy: never block form render on tenancy/token loops.
	// Strong tenancy is enforced at verification complete and consent.
	tenancySource := h.softEnrichLoginEventTenancy(ctx, loginEvent, getLogReq)

	// FedCM nonce: same value is rendered into the page and stored on the LoginEvent.
	fedcmNonce := util.IDString()
	if loginEvent.Properties == nil {
		loginEvent.Properties = map[string]any{}
	}
	loginEvent.Properties[loginEventPropertyFedCMNonce] = fedcmNonce
	loginEvent.Properties[loginEventPropertyRequestedAt] = start.Unix()
	if reauthRequested {
		loginEvent.Properties[loginEventPropertyReauthRequested] = true
		if maxAge, ok := requestedMaxAge(getLogReq); ok {
			loginEvent.Properties[loginEventPropertyReauthMaxAge] = maxAge
		}
	}
	// Best-effort cache write for FedCM nonce; failure still renders the form.
	if cacheErr := h.setLoginEventToCache(ctx, loginEvent); cacheErr != nil {
		log.WithError(cacheErr).Debug("failed to re-cache login event with FedCM nonce")
	}

	payload := h.initTemplatePayloadWithI18n(ctx, req)
	payload[pathValueLoginEventID] = loginEvent.GetID()
	payload["ClientID"] = loginEvent.ClientID
	payload["FedCMNonce"] = fedcmNonce
	// Our FedCM sign-in rests on the IdP session cookie alone.
	payload["FedCMProbe"] = !reauthRequested
	payload["GoogleClientID"] = h.config.AuthProviderGoogleClientID
	payload["PostHogAPIKey"] = h.config.PostHogAPIKey
	payload["PostHogHost"] = h.config.PostHogHost
	payload["error"] = h.loginErrorMessage(ctx, req, req.URL.Query().Get("error"))

	maps.Copy(payload, h.loginOptions)
	loginClient := getLogReq.GetClient()
	addBrandPayload(payload, h.signInBranding(ctx, loginEvent.PartitionID, &loginClient))
	phoneComingSoon := !phoneLoginAvailableForLogin(h.config, loginEvent.PartitionID)
	payload[loginPayloadPhoneLoginComingSoon] = phoneComingSoon
	if phoneComingSoon && req.URL.Query().Get("error") == loginErrorPhoneUnavailable {
		// The notice above the email field already says it.
		payload["error"] = ""
	}
	h.addTurnstilePayload(payload, turnstile.ActionLogin)

	log.WithFields(map[string]any{
		"login_event_id": loginEvent.GetID(),
		"client_id":      loginEvent.ClientID,
		"tenancy_source": tenancySource,
		"duration_ms":    time.Since(start).Milliseconds(),
	}).Info("login page rendered")

	return loginTmpl.Execute(rw, payload)
}

// resumeSkippedLogin gives a login Hydra skips the login event it resumes,
// and refuses it when the session's contact may no longer sign the profile
// in. A nil event with a nil error means there is nothing to resume.
func (h *AuthServer) resumeSkippedLogin(
	ctx context.Context,
	req *http.Request,
	loginReq *client.OAuth2LoginRequest,
	loginChallenge string,
	subjectID string,
) (*models.LoginEvent, error) {
	loginEvent, err := h.ensureLoginEventForSkippedLogin(ctx, req, loginReq, loginChallenge, subjectID)
	if err != nil || loginEvent == nil {
		return nil, err
	}
	if err = h.recheckSignInLink(serviceBotContext(ctx), subjectID, loginEvent.ContactID); err != nil {
		return nil, err
	}
	return loginEvent, nil
}

// ensureLoginEventForSkippedLogin guarantees that Hydra skip flows still carry a
// login_event identity Hydra can put in the session. Prefer cache + soft
// tenancy; durable DB write and strong tenancy are best-effort so a slow
// device/profile/DB path cannot abort OAuth — soft-fail into the form.
func (h *AuthServer) ensureLoginEventForSkippedLogin(
	ctx context.Context,
	req *http.Request,
	loginReq *client.OAuth2LoginRequest,
	loginChallenge string,
	subjectID string,
) (*models.LoginEvent, error) {
	if loginReq == nil {
		return nil, fmt.Errorf("login request is required")
	}
	if subjectID == "" {
		return nil, fmt.Errorf("subject_id is required for skipped login")
	}

	cli, ok := loginReq.GetClientOk()
	if !ok || cli.GetClientId() == "" {
		return nil, fmt.Errorf("client_id is required for skipped login")
	}
	clientID := cli.GetClientId()
	oauth2SessionID := loginReq.GetSessionId()

	existingLoginEvent, err := h.resolveExistingSkippedLoginEvent(ctx, oauth2SessionID, clientID, subjectID)
	if err != nil {
		return nil, err
	}

	loginRecord, err := h.resolveSkippedLoginRecord(ctx, subjectID, clientID, existingLoginEvent)
	if err != nil {
		return nil, err
	}

	// Device S2S is soft — never let processDeviceSession own the skip budget.
	userAgent := req.UserAgent()
	deviceID := h.resolveSkippedLoginDeviceID(ctx, subjectID, userAgent, existingLoginEvent)

	newLoginEvent := newSkippedLoginEvent(req, loginChallenge, clientID, subjectID, oauth2SessionID, userAgent, deviceID, loginRecord, existingLoginEvent)
	newLoginEvent.ID = util.IDString()
	applyRequestedWorkspace(newLoginEvent, loginReq)

	// Soft tenancy from Hydra client metadata / Valkey map first (no S2S token loop).
	_ = h.softEnrichLoginEventTenancy(ctx, newLoginEvent, loginReq)

	// Cache first so AcceptLogin can proceed even if DB is slow.
	if cacheErr := h.setLoginEventToCache(ctx, newLoginEvent); cacheErr != nil {
		util.Log(ctx).WithError(cacheErr).Debug("failed to cache skipped-login event")
	}

	// Best-effort durable write under remaining budget; failure is non-fatal
	// for skip accept (consent re-resolves tenancy under strong budgets).
	if createErr := h.loginEventRepo.Create(ctx, newLoginEvent); createErr != nil {
		util.Log(ctx).WithError(createErr).Warn("skipped-login event DB create failed; continuing with cache-only event")
	}

	// Strong tenancy only if soft left us incomplete and budget remains.
	if !ValidTenancyPair(newLoginEvent.TenantID, newLoginEvent.PartitionID) && ctx.Err() == nil {
		if enriched, tenErr := h.ensureLoginEventTenancyAccess(ctx, newLoginEvent, clientID, subjectID); tenErr != nil {
			util.Log(ctx).WithError(tenErr).Warn("skipped-login strong tenancy failed; continuing with soft/cached tenancy")
		} else {
			newLoginEvent = enriched
			_ = h.setLoginEventToCache(ctx, newLoginEvent)
		}
	}

	return newLoginEvent, nil
}

// resolveExistingSkippedLoginEvent finds the login event of the Hydra login
// session being resumed, or nil when it has none.
func (h *AuthServer) resolveExistingSkippedLoginEvent(
	ctx context.Context,
	oauth2SessionID string,
	clientID string,
	subjectID string,
) (*models.LoginEvent, error) {
	var sessionSeed *models.LoginEvent

	if oauth2SessionID != "" {
		existing, err := h.loginEventRepo.GetByOauth2SessionID(ctx, oauth2SessionID)
		if err != nil {
			if !data.ErrorIsNoRows(err) {
				return nil, fmt.Errorf("failed to resolve login event by oauth2_session_id: %w", err)
			}
		} else if existing != nil {
			if existing.ProfileID != "" && existing.ProfileID != subjectID {
				return nil, fmt.Errorf("existing login event subject mismatch")
			}

			sessionSeed = existing
			if existing.ClientID == "" || existing.ClientID == clientID {
				return existing, nil
			}

			util.Log(ctx).WithFields(map[string]any{
				"oauth2_session_id":  oauth2SessionID,
				"existing_client_id": existing.ClientID,
				"current_client_id":  clientID,
				"profile_id":         subjectID,
			}).Info("skipped-login session reused across OAuth client boundary")
		}
	}

	// Only the session's own login event is resumed: another event of the
	// profile may carry a contact this session never signed in with.
	return sessionSeed, nil
}

func (h *AuthServer) resolveSkippedLoginRecord(
	ctx context.Context,
	subjectID string,
	clientID string,
	existingLoginEvent *models.LoginEvent,
) (*models.Login, error) {
	loginRecord, err := h.loginRepo.GetByProfileID(ctx, subjectID)
	if err != nil {
		if !data.ErrorIsNoRows(err) {
			return nil, fmt.Errorf("failed to resolve login record: %w", err)
		}
		loginRecord = &models.Login{
			ProfileID: subjectID,
			ClientID:  clientID,
			Source:    string(models.LoginSourceSessionRefresh),
		}
		loginRecord.GenID(ctx)
		if createErr := h.loginRepo.Create(ctx, loginRecord); createErr != nil {
			return nil, fmt.Errorf("failed to create login record for skipped login: %w", createErr)
		}
	}
	if existingLoginEvent != nil && existingLoginEvent.LoginID != "" {
		loginRecord.ID = existingLoginEvent.LoginID
	}

	return loginRecord, nil
}

func (h *AuthServer) resolveSkippedLoginDeviceID(
	ctx context.Context,
	subjectID string,
	userAgent string,
	existingLoginEvent *models.LoginEvent,
) string {
	deviceID := utils.DeviceIDFromContext(ctx)
	deviceObj, deviceErr := h.processDeviceSession(ctx, subjectID, userAgent)
	if deviceErr != nil {
		util.Log(ctx).WithError(deviceErr).Warn("device session processing failed during skip-login")
	}
	if deviceObj != nil && deviceObj.GetId() != "" {
		deviceID = deviceObj.GetId()
	}
	if deviceID == "" && existingLoginEvent != nil {
		deviceID = existingLoginEvent.DeviceID
	}
	return deviceID
}

func newSkippedLoginEvent(
	req *http.Request,
	loginChallenge string,
	clientID string,
	subjectID string,
	oauth2SessionID string,
	userAgent string,
	deviceID string,
	loginRecord *models.Login,
	existingLoginEvent *models.LoginEvent,
) *models.LoginEvent {
	newLoginEvent := &models.LoginEvent{
		ClientID:         clientID,
		LoginID:          loginRecord.GetID(),
		LoginChallengeID: loginChallenge,
		ProfileID:        subjectID,
		SessionID:        utils.SessionIDFromContext(req.Context()),
		Oauth2SessionID:  oauth2SessionID,
		DeviceID:         deviceID,
		IP:               util.GetIP(req),
		Client:           userAgent,
		Properties: map[string]any{
			loginEventPropertyLoginSource: string(models.LoginSourceSessionRefresh),
		},
	}
	if existingLoginEvent != nil {
		newLoginEvent.ContactID = existingLoginEvent.ContactID
		if workspaceProps := copyWorkspaceProperties(existingLoginEvent.Properties); len(workspaceProps) > 0 {
			newLoginEvent.Properties = mergeLoginEventProperties(newLoginEvent.Properties, workspaceProps)
		}
		if existingLoginEvent.ClientID == "" || existingLoginEvent.ClientID == clientID {
			newLoginEvent.AccessID = existingLoginEvent.AccessID
			newLoginEvent.TenantID = existingLoginEvent.TenantID
			newLoginEvent.PartitionID = existingLoginEvent.PartitionID
		}
	}
	return newLoginEvent
}

// getRememberMeLoginEventID reads and decodes the remember-me cookie, returning
// the stored login event ID or an empty string on any failure.
func (h *AuthServer) getRememberMeLoginEventID(req *http.Request) string {
	cookie, err := req.Cookie(SessionKeyRememberMeStorageName)
	if err != nil {
		return ""
	}

	var loginEventID string
	if decodeErr := h.cookiesCodec.Decode(SessionKeyRememberMeLoginEventIDKey, cookie.Value, &loginEventID); decodeErr == nil {
		return loginEventID
	}
	return ""
}

// attemptRememberMeLogin tries to auto-login a returning user by looking up a
// previous login event (stored in the remember-me cookie) and creating a new
// login event that copies the profile/tenant context from the old one.
// Returns the redirect URL on success or an error on any failure.
func (h *AuthServer) attemptRememberMeLogin(ctx context.Context, req *http.Request,
	loginChallenge string, loginReq *client.OAuth2LoginRequest, oldLoginEventID string) (string, error) {

	oldLoginEvent, err := h.loginEventRepo.GetByID(ctx, oldLoginEventID)
	if err != nil || oldLoginEvent == nil {
		return "", fmt.Errorf("old login event not found: %w", err)
	}

	if oldLoginEvent.ProfileID == "" {
		return "", fmt.Errorf("old login event has no profile ID")
	}

	// The contact that signed in then must still be one that may sign the
	// profile in now.
	if recheckErr := h.recheckSignInLink(serviceBotContext(ctx), oldLoginEvent.ProfileID,
		oldLoginEvent.ContactID); recheckErr != nil {
		return "", fmt.Errorf("remember-me session rejected: %w", recheckErr)
	}

	// Security: Verify the old login event was for the same OAuth2 client
	// This prevents session reuse across different OAuth2 clients
	cli, ok := loginReq.GetClientOk()
	if !ok || cli.GetClientId() == "" {
		return "", fmt.Errorf("current login request missing client_id")
	}
	if oldLoginEvent.ClientID != cli.GetClientId() {
		util.Log(ctx).WithFields(map[string]any{
			"old_client_id": oldLoginEvent.ClientID,
			"new_client_id": cli.GetClientId(),
		}).Warn("remember-me session rejected: client_id mismatch")
		return "", fmt.Errorf("session client mismatch")
	}

	deviceSessionID := utils.SessionIDFromContext(ctx)

	newLoginEvent := models.LoginEvent{
		ClientID:         oldLoginEvent.ClientID,
		LoginID:          oldLoginEvent.LoginID,
		LoginChallengeID: loginChallenge,
		ContactID:        oldLoginEvent.ContactID,
		ProfileID:        oldLoginEvent.ProfileID,
		SessionID:        deviceSessionID,
		Oauth2SessionID:  loginReq.GetSessionId(),
		DeviceID:         oldLoginEvent.DeviceID,
		IP:               util.GetIP(req),
		Client:           req.UserAgent(),
		Properties: map[string]any{
			loginEventPropertyLoginSource: string(models.LoginSourceSessionRefresh),
		},
	}
	newLoginEvent.ID = util.IDString()
	newLoginEvent.TenantID = oldLoginEvent.TenantID
	newLoginEvent.PartitionID = oldLoginEvent.PartitionID
	newLoginEvent.AccessID = oldLoginEvent.AccessID
	if workspaceProps := copyWorkspaceProperties(oldLoginEvent.Properties); len(workspaceProps) > 0 {
		newLoginEvent.Properties = mergeLoginEventProperties(newLoginEvent.Properties, workspaceProps)
	}
	applyRequestedWorkspace(&newLoginEvent, loginReq)

	if err = h.loginEventRepo.Create(ctx, &newLoginEvent); err != nil {
		return "", fmt.Errorf("failed to persist remember-me login event: %w", err)
	}

	if cacheErr := h.setLoginEventToCache(ctx, &newLoginEvent); cacheErr != nil {
		util.Log(ctx).WithError(cacheErr).Debug("failed to cache remember-me login event")
	}

	loginContext := map[string]any{
		"login_event_id": newLoginEvent.GetID(),
	}

	params := &hydra.AcceptLoginRequestParams{
		LoginChallenge:   loginChallenge,
		SubjectID:        oldLoginEvent.ProfileID,
		SessionID:        newLoginEvent.GetID(),
		ExtendSession:    true,
		Remember:         true,
		RememberDuration: h.config.SessionRememberDuration,
	}

	redirectURL, err := h.defaultHydraCli.AcceptLoginRequest(ctx, params, loginContext, "remembered", oldLoginEvent.ContactID)
	if err != nil {
		return "", fmt.Errorf("failed to accept login request for remember-me: %w", err)
	}

	return redirectURL, nil
}

// getLoginEventFromCache retrieves a login event from cache with consistent error handling.
// Returns the login event, or an error if not found or cache failure.
func (h *AuthServer) getLoginEventFromCache(ctx context.Context, loginEventID string) (*models.LoginEvent, error) {
	if loginEventID == "" {
		return nil, ErrLoginEventNotFound
	}

	eventCache := h.loginEventCache()
	if eventCache == nil {
		util.Log(ctx).Warn("login event cache unavailable - falling back to database lookup")
		return h.loginEventRepo.GetByID(ctx, loginEventID)
	}

	cacheKey := loginEventCachePrefix + loginEventID
	loginEvt, ok, err := eventCache.Get(ctx, cacheKey)
	if err != nil {
		util.Log(ctx).WithError(err).WithFields(map[string]any{
			"login_event_id": loginEventID,
			"cache_key":      cacheKey,
		}).Error("cache error retrieving login event")
		return nil, fmt.Errorf("cache error: %w", err)
	}
	if !ok {
		util.Log(ctx).WithField("login_event_id", loginEventID).
			Warn("login event not found in cache - may have expired")
		return nil, ErrLoginEventNotFound
	}

	return &loginEvt, nil
}

func (h *AuthServer) setLoginEventToCache(ctx context.Context, loginEvent *models.LoginEvent) error {
	eventCache := h.loginEventCache()
	if eventCache == nil {
		util.Log(ctx).Debug("login event cache unavailable - skipping cache update")
		return nil
	}

	// Detach from a nearly-spent parent budget (soft tenancy is 80ms total).
	// A spent parent was causing "context deadline exceeded" on Valkey SET
	// even when the value was already resolved in memory.

	cacheKey := loginEventCachePrefix + loginEvent.GetID()
	if err := eventCache.Set(ctx, cacheKey, *loginEvent, time.Hour); err != nil {
		util.Log(ctx).WithError(err).Error("failed to update login event cache with partition info")
		return err
	}
	return nil
}
