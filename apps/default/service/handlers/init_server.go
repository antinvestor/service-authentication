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
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"connectrpc.com/connect/v2"
	"github.com/antinvestor/service-authentication/apps/default/service/branding"

	"buf.build/gen/go/antinvestor/device/connectrpc/go/v2/device/v1/devicev1connect"
	devicev1 "buf.build/gen/go/antinvestor/device/protocolbuffers/go/device/v1"
	"buf.build/gen/go/antinvestor/notification/connectrpc/go/v2/notification/v1/notificationv1connect"
	"buf.build/gen/go/antinvestor/profile/connectrpc/go/v2/profile/v1/profilev1connect"
	"buf.build/gen/go/antinvestor/tenancy/connectrpc/go/v2/tenancy/v1/tenancyv1connect"
	"buf.build/gen/go/antinvestor/tenancy/connectrpc/go/v2/tenancy/v2/tenancyv2connect"
	aconfig "github.com/antinvestor/service-authentication/apps/default/config"
	"github.com/antinvestor/service-authentication/apps/default/service/fedcm"
	"github.com/antinvestor/service-authentication/apps/default/service/handlers/providers"
	"github.com/antinvestor/service-authentication/apps/default/service/hydra"
	"github.com/antinvestor/service-authentication/apps/default/service/models"
	"github.com/antinvestor/service-authentication/apps/default/service/nativecredentials"
	"github.com/antinvestor/service-authentication/apps/default/service/repository"
	"github.com/antinvestor/service-authentication/apps/default/service/sessionproof"
	"github.com/antinvestor/service-authentication/apps/default/service/telemetry"
	"github.com/antinvestor/service-authentication/apps/default/service/turnstile"
	"github.com/antinvestor/service-authentication/apps/default/utils"
	"github.com/antinvestor/service-authentication/pkg/hydraadmin"
	"github.com/pitabwire/frame/v3/cache"
	"github.com/pitabwire/frame/v3/client"
	fevents "github.com/pitabwire/frame/v3/events"
	"github.com/pitabwire/frame/v3/localization"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/util"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	SessionKeyDeviceStorageName  = "device_storage"
	SessionKeySessionStorageName = "session_storage"
	SessionKeyDeviceIDKey        = "link_id"
	SessionKeyDeviceSessionIDKey = "sess_id"

	SessionKeyRememberMeStorageName     = "remember_me_storage"
	SessionKeyRememberMeLoginEventIDKey = "remember_login_event_id"
)

type AuthServer struct {
	cookiesCodec *providers.StateCodec
	config       *aconfig.AuthenticationConfig

	securityAuth security.Authenticator
	authorizer   security.Authorizer

	cacheMan cache.Manager

	profileCli   profilev1connect.ProfileServiceClient
	deviceCli    devicev1connect.DeviceServiceClient
	partitionCli tenancyv1connect.TenancyServiceClient
	// brandResolver reads partition branding for the sign-in pages.
	brandResolver   *branding.Resolver
	brandCacheTTL   time.Duration
	authContractCli tenancyv2connect.AuthContractServiceClient
	notificationCli notificationv1connect.NotificationServiceClient

	iCache cache.Cache[string, models.LoginEvent]

	// Repository dependencies
	loginRepo            repository.LoginRepository
	loginEventRepo       repository.LoginEventRepository
	externalIdentityRepo repository.ExternalIdentityRepository

	// Login options enabled
	loginOptions map[string]any

	loginAuthProviders map[string]providers.AuthProvider

	defaultHydraCli hydra.Hydra

	// Rate limit config for login attempts (counters live in cacheMan)
	loginRateLimitConfig RateLimitConfig

	// Localization manager for i18n support
	localizationManager localization.Manager

	// FedCM Identity Provider components
	fedcmSession    *fedcm.SessionCodec
	fedcmRevocation *fedcm.RevocationStore
	fedcmDriver     *fedcm.HeadlessDriver
	fedcmWellKnown  *FedCMWellKnownHandler

	nativeVerifier *nativecredentials.Verifier

	// turnstile verifies Cloudflare Turnstile on the OTP-sending forms.
	// Never nil after NewAuthServer; disabled unless both keys are set.
	turnstile *turnstile.Verifier

	// Genesis session proof (GFOS §8.2, P26; platform change K9). All three
	// are nil/empty when no signing key is configured, and the endpoints then
	// refuse to serve rather than issue an unverifiable proof.
	sessionProofIssuer   *sessionproof.Issuer
	sessionProofVerifier *sessionproof.Verifier
	sessionProofKeys     sessionproof.KeySet
	proofNonceCache      cache.RawCache
	// sessionLookup overrides the login-event read used by the liveness
	// check; production leaves it nil and the repository is used.
	sessionLookup sessionLookup

	// tokenFacadeClient reaches Hydra for the public /oauth2/token and
	// discovery facades. It carries a bounded timeout and is built with a
	// background context so it does NOT attach the service OAuth2 token
	// source — proxied requests are forwarded with the caller's own auth.
	tokenFacadeClient *http.Client

	// jwkSignCache holds process-local parsed Hydra private keys for
	// private_key_jwt. Private key material stays out of Valkey.
	jwkSignCache *jwkSigningCache

	// Product analytics. Always non-nil — telemetry.New returns a noop
	// client when POSTHOG_API_KEY is empty — so handlers can call
	// analytics.Capture(...) unconditionally.
	analytics telemetry.Client

	// eventsMan is used by handlers to publish async events (e.g. avatar
	// sync after social login, SA login audit). Set via SetEventsManager after
	// the frame service has been initialised. Emitters must nil-guard this
	// field — local-dev and some test setups may run without a queue backend.
	eventsMan fevents.Manager
}

// SetEventsManager attaches the frame events manager so that HTTP handlers
// can publish asynchronous events. Safe to call once; subsequent calls
// replace the reference.
func (h *AuthServer) SetEventsManager(m fevents.Manager) {
	h.eventsMan = m
}

func NewAuthServer(ctx context.Context,
	securityMan security.Manager,
	authConfig *aconfig.AuthenticationConfig,
	cacheMan cache.Manager,
	loginRepository repository.LoginRepository, loginEventRepository repository.LoginEventRepository, externalIdentityRepository repository.ExternalIdentityRepository,
	profileCli profilev1connect.ProfileServiceClient,
	deviceCli devicev1connect.DeviceServiceClient,
	partitionCli tenancyv1connect.TenancyServiceClient,
	authContractCli tenancyv2connect.AuthContractServiceClient,
	notificationCli notificationv1connect.NotificationServiceClient,
	localizationMan localization.Manager) *AuthServer {

	log := util.Log(ctx)

	var httpOpts []client.HTTPOption
	if authConfig.TraceReq() {
		httpOpts = append(httpOpts, client.WithHTTPTraceRequests(), client.WithHTTPTraceRequestHeaders())
	}

	// Hydra admin must not inherit service OAuth2 (private_key_jwt circularity
	// via the signing webhook). hydraadmin still attaches a Google ID token
	// when admin is HTTPS Cloud Run (roles/run.invoker); cluster http:// stays plain.
	// Hydra admin timeout is the single bound for all admin API hops.
	httpOpts = append(httpOpts, client.WithHTTPTimeout(hydraAdminHTTPTimeout))
	adminURI := authConfig.GetOauth2ServiceAdminURI()
	hydraHTTPCli := hydraadmin.NewHTTPClient(ctx, adminURI, httpOpts...)
	hydraCli := hydra.NewDefaultHydra(hydraHTTPCli, adminURI)

	h := &AuthServer{

		cacheMan:     cacheMan,
		securityAuth: securityMan.GetAuthenticator(ctx),
		authorizer:   securityMan.GetAuthorizer(ctx),

		config:          authConfig,
		profileCli:      profileCli,
		deviceCli:       deviceCli,
		partitionCli:    partitionCli,
		authContractCli: authContractCli,
		notificationCli: notificationCli,

		// Initialise repositories
		loginRepo:            loginRepository,
		loginEventRepo:       loginEventRepository,
		externalIdentityRepo: externalIdentityRepository,

		defaultHydraCli: hydraCli,
		jwkSignCache:    newJWKSigningCache(),

		// Sign-in attempts per client address (cache is lazily initialised)
		loginRateLimitConfig: DefaultLoginRateLimitConfig(),

		// Localization manager for i18n
		localizationManager: localizationMan,
	}

	err := h.setupSecureCookies(ctx, authConfig)
	if err != nil {
		log.WithError(err).Fatal("Failed to setup secure cookies")
	}

	if serr := h.setupGenesisSessionProof(authConfig); serr != nil {
		// Misconfiguration must stop the process: an operator who set a key
		// reference expects proofs to be signed with it.
		log.WithError(serr).Fatal("Failed to setup the genesis session proof signer")
	}

	h.fedcmSession = fedcm.NewSessionCodec(h.cookiesCodec, authConfig.FedCMIdPSessionCookieKey)
	if kv := newFedCMRevocationKV(h.cacheMan); kv != nil {
		h.fedcmRevocation = fedcm.NewRevocationStore(kv, nil)
	}
	publicOrigin := strings.TrimRight(authConfig.FedCMPublicOrigin, "/")
	h.fedcmWellKnown = NewFedCMWellKnownHandler(publicOrigin, authConfig.FedCMDefaultBgColor, authConfig.FedCMDefaultIconURL)
	h.fedcmDriver = &fedcm.HeadlessDriver{
		HydraAdmin:          h.defaultHydraCli,
		HydraPublicURL:      hydraPublicURL(authConfig),
		InternalCallbackURL: publicOrigin + "/_internal/fedcm-callback",
		Now:                 time.Now,
		HTTPTimeout:         hydraPublicHTTPTimeout,
	}
	h.nativeVerifier = nativecredentials.NewVerifier()

	// Token facade proxies Hydra /oauth2/token (includes enrich hooks). Use the
	// token-path client timeout, not the short FedCM hop timeout. Background
	// context keeps the service OAuth2 token source off proxied requests.
	facadeHTTPOpts := append([]client.HTTPOption{client.WithHTTPTimeout(hydraTokenHTTPTimeout)}, httpOpts...)
	h.tokenFacadeClient = client.NewHTTPClient(context.Background(), facadeHTTPOpts...)

	// Load signing key before traffic so private_key_jwt is warm after deploy.
	h.prewarmSigningKey(ctx)

	h.analytics = telemetry.New(ctx, authConfig.PostHogAPIKey, authConfig.PostHogHost)

	h.setupLoginOptions(authConfig)
	h.setupBranding(authConfig)

	if terr := h.setupTurnstile(ctx, authConfig); terr != nil {
		log.WithError(terr).Fatal("Failed to setup Cloudflare Turnstile")
	}

	authProviders, provErr := providers.SetupAuthProviders(ctx, authConfig)
	if provErr != nil {
		log.WithError(provErr).Error("failed to setup auth providers - provider login will be unavailable")
	} else {
		h.loginAuthProviders = authProviders
		for name := range authProviders {
			log.WithField("provider", name).Info("auth provider registered")
		}
	}

	return h
}

func (h *AuthServer) loginEventCache() cache.Cache[string, models.LoginEvent] {

	if h.iCache == nil {

		if h.cacheMan == nil {
			return nil
		}

		rCache, ok := h.cacheMan.GetRawCache(h.config.CacheName)
		if !ok {
			return nil
		}

		h.iCache = cache.NewGenericCache[string, models.LoginEvent](rCache, func(k string) string {
			return k
		})
	}
	return h.iCache
}

func (h *AuthServer) Config() *aconfig.AuthenticationConfig {
	return h.config
}

func (h *AuthServer) ProfileCli() profilev1connect.ProfileServiceClient {
	return h.profileCli
}

func (h *AuthServer) DeviceCli() devicev1connect.DeviceServiceClient {
	return h.deviceCli
}

func (h *AuthServer) PartitionCli() tenancyv1connect.TenancyServiceClient {
	return h.partitionCli
}

func (h *AuthServer) AuthContractCli() tenancyv2connect.AuthContractServiceClient {
	return h.authContractCli
}

func (h *AuthServer) NotificationCli() notificationv1connect.NotificationServiceClient {
	return h.notificationCli
}

func (h *AuthServer) LoginEventRepo() repository.LoginEventRepository {
	return h.loginEventRepo
}

// setupSecureCookies initialises the StateCodec used for encrypting cookie values.
// It uses the SecureCookieBlockKey from config as the AES-256-GCM encryption key.
func (h *AuthServer) setupSecureCookies(_ context.Context, cfg *aconfig.AuthenticationConfig) error {
	isTestEnv := cfg.Name() == "authentication_tests"
	if !isTestEnv {
		if cfg.SecureCookieBlockKey == aconfig.DefaultSecureCookieBlockKey || cfg.SecureCookieHashKey == aconfig.DefaultSecureCookieHashKey {
			return fmt.Errorf("insecure default cookie keys are not allowed outside test environments")
		}
	}

	blockKey, err := hex.DecodeString(cfg.SecureCookieBlockKey)
	if err != nil {
		return fmt.Errorf("failed to decode secure cookie block key: %w", err)
	}

	// AES-256 requires exactly 32 bytes
	if len(blockKey) != 32 {
		return fmt.Errorf("secure cookie block key must be 32 bytes (64 hex chars), got %d bytes", len(blockKey))
	}

	codec, err := providers.NewStateCodec(blockKey)
	if err != nil {
		return fmt.Errorf("failed to create state codec: %w", err)
	}

	h.cookiesCodec = codec
	return nil
}

type ErrorResponse struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

const genericErrorMessage = "An unexpected error occurred. Please try again later."

// redirectToErrorPage redirects to the error page with appropriate error details.
// If ExposeErrors is false, only generic messages are shown to users.
func (h *AuthServer) redirectToErrorPage(w http.ResponseWriter, r *http.Request, err error, errorTitle string) {
	log := util.Log(r.Context())

	var redirectErr *accessInstructionsRedirectError
	if errors.As(err, &redirectErr) {
		redirectURI := ""
		if len(redirectErr.AccessiblePartitions) > 0 && strings.TrimSpace(redirectErr.LoginEventID) != "" {
			redirectURI = buildAccessInstructionsPageURL(r, redirectErr)
		} else {
			redirectURI = redirectErr.RedirectURI()
			if redirectURI == "" {
				redirectURI = buildAccessInstructionsPageURL(r, redirectErr)
			}
		}
		if redirectURI != "" {
			log.WithField("redirect_uri", redirectURI).Debug("redirecting to access instructions")
			http.Redirect(w, r, redirectURI, http.StatusSeeOther)
			return
		}
	}

	// Always log the full error details
	log.WithError(err).WithField("error_title", errorTitle).Error("redirecting to error page")

	// Determine what to show the user
	var displayTitle, displayDescription string
	var ufe *userFacingError
	if errors.As(err, &ufe) && ufe != nil && ufe.message != "" {
		// Safe, actionable copy for retriable / known user paths.
		displayTitle = ufe.title
		if displayTitle == "" {
			displayTitle = "Sign-in interrupted"
		}
		displayDescription = ufe.message
	} else if h.config != nil && h.config.ExposeErrors {
		displayTitle = errorTitle
		displayDescription = err.Error()
	} else {
		displayTitle = "Error"
		displayDescription = genericErrorMessage
	}

	// Build redirect URL with error parameters
	errorURL := fmt.Sprintf("/error?error=%s&error_description=%s",
		url.QueryEscape(displayTitle),
		url.QueryEscape(displayDescription))

	http.Redirect(w, r, errorURL, http.StatusSeeOther)
}

func initTemplatePayload(ctx context.Context) map[string]any {
	payload := make(map[string]any)

	deviceId := utils.DeviceIDFromContext(ctx)
	payload["DeviceID"] = deviceId

	return payload
}

// initTemplatePayloadWithI18n creates a template payload with i18n support
func (h *AuthServer) initTemplatePayloadWithI18n(ctx context.Context, req *http.Request) map[string]any {
	payload := initTemplatePayload(ctx)

	// Detect language from request (ui_locales query param for Hydra, Accept-Language header, or default)
	lang := h.detectLanguage(req)
	payload["lang"] = lang

	// Build translation map for templates
	payload["t"] = h.buildTranslationMap(ctx, req)

	// Every auth page (including errors and FedCM cold-start) gets at least
	// the platform branding; partition-specific pages overwrite this with
	// signInBranding.
	addBrandPayload(payload, defaultBranding(h.config))

	return payload
}

// detectLanguage extracts the preferred language from the request
// Priority: 1) ui_locales query param (from Hydra), 2) Accept-Language header, 3) default "en"
func (h *AuthServer) detectLanguage(req *http.Request) string {
	// Check ui_locales from Hydra (space-separated list of BCP47 tags)
	if uiLocales := req.URL.Query().Get("ui_locales"); uiLocales != "" {
		// Return the first locale
		locales := strings.Fields(uiLocales)
		if len(locales) > 0 {
			// Extract base language (e.g., "en" from "en-US")
			parts := strings.Split(locales[0], "-")
			return parts[0]
		}
	}

	// Use frame's language extraction from Accept-Language header
	langs := localization.ExtractLanguageFromHTTPRequest(req)
	if len(langs) > 0 && langs[0] != "" {
		// Extract base language
		parts := strings.Split(langs[0], "-")
		return parts[0]
	}

	return "en"
}

// buildTranslationMap creates a map of all translations for templates
func (h *AuthServer) buildTranslationMap(ctx context.Context, req *http.Request) map[string]string {
	translations := make(map[string]string)

	if h.localizationManager == nil {
		return translations
	}

	// List of all translation keys used in templates
	keys := []string{
		"page_title_sign_in", "page_title_verification", "page_title_complete_sign_in",
		"page_title_signed_in", "page_title_signed_out", "page_title_error", "page_title_not_found", "page_title_suffix",
		"noscript_notice",
		"label_email_or_phone", "label_email", "label_your_name", "label_verification_code", "label_error", "label_details",
		"placeholder_email_phone", "placeholder_email", "placeholder_name", "placeholder_code",
		"help_send_verification", "notice_phone_login_coming_soon", "help_check_email", "help_check_phone", "help_check_email_or_phone",
		"help_code_sent", "help_enter_name_and_code", "help_no_code", "help_contact_support",
		"btn_continue", "btn_verify", "btn_resend", "btn_resend_with_count", "btn_no_resends_left",
		"btn_close_tab", "btn_sending",
		"divider_or_continue_with",
		"provider_google", "provider_facebook", "provider_apple", "provider_microsoft",
		"aria_continue_with_provider",
		"overlay_signing_in",
		"success_signed_in", "success_signed_out", "success_close_tab", "success_code_sent", "success_verification_sent",
		"error_generic", "error_something_wrong", "error_unexpected", "error_page_not_found",
		"error_close_and_retry", "error_no_signin_methods", "error_contact_required",
		"error_invalid_phone", "error_invalid_email", "error_invalid_code", "error_enter_name",
		"error_rate_limit", "error_rate_limit_wait", "error_session_expired", "error_session_not_found",
		"error_login_failed", "error_verification_incorrect", "error_verification_failed",
		"error_max_resends", "error_resend_wait", "error_resend_failed", "error_unable_resend", "error_network",
		"aria_resend_wait", "aria_seconds_remaining", "aria_can_resend", "aria_sending_code",
		"footer_contact_support", "code_404",
		"aria_back_to_site", "link_back_to", "brand_signing_in_to", "link_terms", "link_privacy", "link_new_tab",
	}

	for _, key := range keys {
		translations[key] = h.localizationManager.Translate(ctx, req, key)
	}

	return translations
}

// writeAPIError writes a JSON error response for API endpoints.
// Always logs the full error but only exposes details if ExposeErrors is enabled.
func (h *AuthServer) writeAPIError(ctx context.Context, w http.ResponseWriter, err error, msg string) {
	const code = http.StatusInternalServerError
	w.Header().Set("Content-Type", "application/json")

	log := util.Log(ctx).WithError(err).WithFields(map[string]any{
		"code":    code,
		"message": msg,
	})
	log.Error("API error")
	w.WriteHeader(code)

	// Determine what message to show
	var displayMessage string
	if h.config.ExposeErrors {
		displayMessage = fmt.Sprintf("%s: %s", msg, err.Error())
	} else {
		displayMessage = genericErrorMessage
	}

	encodeErr := json.NewEncoder(w).Encode(&ErrorResponse{
		Code:    code,
		Message: displayMessage,
	})
	if encodeErr != nil {
		log.WithError(encodeErr).Error("could not write error to response")
	}
}

func (h *AuthServer) NotFoundEndpoint(rw http.ResponseWriter, req *http.Request) error {
	rw.Header().Set("Content-Type", "text/html")
	rw.WriteHeader(http.StatusNotFound)
	return notFoundTmpl.Execute(rw, h.initTemplatePayloadWithI18n(req.Context(), req))
}

// LogoutSuccessfulEndpoint is Hydra's post-logout landing page
// (urls.post_logout_redirect, https://accounts.<zone>/logout-successful).
// It must exist: without it every completed logout ends on a 404.
func (h *AuthServer) LogoutSuccessfulEndpoint(rw http.ResponseWriter, req *http.Request) error {
	rw.Header().Set("Content-Type", "text/html")
	rw.Header().Set("Cache-Control", "no-store")
	return logoutSuccessfulTmpl.Execute(rw, h.initTemplatePayloadWithI18n(req.Context(), req))
}

// deviceIDMiddleware to ensure secure cookie and session handling
func (h *AuthServer) deviceIDMiddleware(next http.Handler) http.Handler {

	performDeviceLog := func(ctx context.Context, r *http.Request, deviceID, sessionID string) {
		ipAddr := util.GetIP(r)
		userAgent := r.UserAgent()

		extras, _ := structpb.NewStruct(map[string]any{"refer": r.Referer()})

		req := devicev1.LogRequest{
			SessionId: sessionID,
			Ip:        ipAddr,
			UserAgent: userAgent,
			LastSeen:  time.Now().String(),
			Extras:    extras,
		}

		if deviceID != "" {
			req.DeviceId = deviceID
		}

		_, err := h.DeviceCli().Log(ctx, &req)
		if err != nil {
			util.Log(ctx).WithError(err).WithFields(map[string]any{
				"device_id":    deviceID,
				"session_id":   sessionID,
				"connect_code": connect.CodeOf(err).String(),
			}).Warn("device session log failed")
		}
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()

		var deviceID string
		var sessionID string
		var sessionIDExists bool

		// Try to get the existing device ID cookie
		deviceCookie, err := r.Cookie(SessionKeyDeviceStorageName)
		if err == nil {
			// Decode and verify the device ID cookie
			if decodeErr := h.cookiesCodec.Decode(SessionKeyDeviceIDKey, deviceCookie.Value, &deviceID); decodeErr != nil {
				util.Log(ctx).WithError(decodeErr).Debug("failed to decode device ID cookie")
			}
		}

		// Try to get the existing session ID cookie
		sessionCookie, err := r.Cookie(SessionKeySessionStorageName)
		if err == nil {
			// Decode and verify the session ID cookie
			if decodeErr := h.cookiesCodec.Decode(SessionKeyDeviceSessionIDKey, sessionCookie.Value, &sessionID); decodeErr == nil {
				sessionIDExists = true
			}
		}

		// If session ID doesn't exist, create a new one
		if !sessionIDExists {
			sessionID = util.IDString()

			// Encode and sign the session ID cookie
			encoded, encodeErr := h.cookiesCodec.Encode(SessionKeyDeviceSessionIDKey, sessionID)
			if encodeErr != nil {
				http.Error(w, "failed to encode session cookie", http.StatusInternalServerError)
				return
			}

			// Set the secure, signed session ID cookie (short-term for login session)
			http.SetCookie(w, &http.Cookie{
				Name:     SessionKeySessionStorageName,
				Value:    encoded,
				Path:     "/",
				MaxAge:   1800, // 1 hour for login session
				Secure:   true, // HTTPS-only
				HttpOnly: true, // No JavaScript access
				SameSite: http.SameSiteLaxMode,
				Expires:  time.Now().Add(30 * time.Minute),
			})
		}

		if deviceID != "" {
			// Add both device ID and session ID to context
			ctx = utils.DeviceIDToContext(ctx, deviceID)
		}
		ctx = utils.SessionIDToContext(ctx, sessionID)
		r = r.WithContext(ctx)

		// Perform device logging asynchronously to avoid blocking the request
		go func() {
			bgCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			performDeviceLog(bgCtx, r, deviceID, sessionID)
		}()

		// Continue to the next handler
		next.ServeHTTP(w, r)
	})
}

func (h *AuthServer) addHandler(router *http.ServeMux,
	f func(w http.ResponseWriter, r *http.Request) error, path string, name string) {

	router.HandleFunc(fmt.Sprintf("GET %s", path), func(w http.ResponseWriter, r *http.Request) {
		err := f(w, r)
		if err != nil {
			h.writeAPIError(r.Context(), w, err, name)
		}
	})
}

// SwaggerEndpoint serves the OpenAPI specification as JSON
func (h *AuthServer) SwaggerEndpoint(rw http.ResponseWriter, req *http.Request) error {
	ctx := req.Context()

	// Try known locations for the OpenAPI JSON file (no parent traversal)
	possiblePaths := []string{
		"openapi.json",                     // Current directory
		"apps/default/openapi.json",        // Relative to project root
		"openapi-apikey.json",              // Alternative naming in current dir
		"apps/default/openapi-apikey.json", // Alternative naming in apps/default
	}

	var jsonData []byte
	var err error
	var foundPath string

	// Try each path until we find the file
	for _, path := range possiblePaths {
		jsonData, err = os.ReadFile(path)
		if err == nil {
			foundPath = path
			break
		}
	}

	// If no file found in any location, return error
	if foundPath == "" {
		util.Log(ctx).WithError(err).Error("could not find OpenAPI JSON file in any expected location")
		return fmt.Errorf("OpenAPI specification file not found")
	}

	// Set headers and serve the JSON content directly
	rw.Header().Set("Content-Type", "application/json")
	rw.Header().Set("Access-Control-Allow-Origin", "*")
	rw.WriteHeader(http.StatusOK)

	// Write the JSON content directly without parsing/encoding
	_, err = rw.Write(jsonData)
	return err
}
