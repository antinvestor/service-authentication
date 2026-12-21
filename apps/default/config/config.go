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

package config

import (
	"strings"
	"time"

	"github.com/pitabwire/frame/v3/config"
)

const (
	DefaultSecureCookieHashKey  = "d1f4f1a3b8d84f79e6d4b8b5c3f04725a8a7d6b4c2f9a987d5e4f3a2b1c086d1"
	DefaultSecureCookieBlockKey = "a7e7b4f8d2e5a3c1f0b6d9d4f3a5c20798d1c1e7c4f6a3e4b0e5c2f4a7d6b301"
)

type AuthenticationConfig struct {
	config.ConfigurationDefault

	// Error handling configuration
	// When true, detailed error messages are shown to users (useful for development)
	// When false, generic messages are shown and details are only logged
	ExposeErrors bool `envDefault:"false" env:"EXPOSE_ERRORS"`

	// Cache configuration (Redis or similar)
	CacheName            string `envDefault:"defaultCache"           env:"CACHE_NAME"`
	CacheURI             string `envDefault:"mem://defaultCache" env:"CACHE_URI"`
	CacheCredentialsFile string `envDefault:""                       env:"CACHE_CREDENTIALS_FILE"`

	SessionRememberDuration                  int64  `envDefault:"7776000" env:"SESSION_REMEMBER_DURATION"`
	TenancyServiceURI                        string `envDefault:"127.0.0.1:7003" env:"TENANCY_SERVICE_URI"`
	ProfileServiceURI                        string `envDefault:"127.0.0.1:7020" env:"PROFILE_SERVICE_URI"`
	DeviceServiceURI                         string `envDefault:"127.0.0.1:7020" env:"DEVICE_SERVICE_URI"`
	NotificationServiceURI                   string `envDefault:"127.0.0.1:7020" env:"NOTIFICATION_SERVICE_URI"`
	FilesServiceURI                          string `envDefault:"127.0.0.1:7040" env:"FILES_SERVICE_URI"`
	TenancyServiceWorkloadAPITargetPath      string `envDefault:"/ns/auth/sa/service-tenancy" env:"TENANCY_SERVICE_WORKLOAD_API_TARGET_PATH"`
	ProfileServiceWorkloadAPITargetPath      string `envDefault:"/ns/profile/sa/service-profile" env:"PROFILE_SERVICE_WORKLOAD_API_TARGET_PATH"`
	DeviceServiceWorkloadAPITargetPath       string `envDefault:"/ns/profile/sa/service-devices" env:"DEVICE_SERVICE_WORKLOAD_API_TARGET_PATH"`
	NotificationServiceWorkloadAPITargetPath string `envDefault:"/ns/notifications/sa/service-notification" env:"NOTIFICATION_SERVICE_WORKLOAD_API_TARGET_PATH"`
	FilesServiceWorkloadAPITargetPath        string `envDefault:"/ns/files/sa/service-files" env:"FILES_SERVICE_WORKLOAD_API_TARGET_PATH"`

	HydraWebhookAPIToken string `envDefault:"" env:"HYDRA_WEBHOOK_API_PSK"`

	// Genesis session proof (GFOS §8.2, P26; platform change K9). Without a
	// resolvable signing key the endpoints refuse to serve: a proof nobody
	// can verify is worse than no proof.
	//   GENESIS_PROOF_SIGNING_KEY_REF   file:///path or vault://<path>#<prop>
	//   GENESIS_PROOF_SIGNING_KEY_ID    active key id, published with the key
	//   GENESIS_PROOF_RETIRED_KEYS      "kid:hex,kid2:hex" — verify, never sign
	GenesisProofSigningKeyRef      string        `envDefault:"" env:"GENESIS_PROOF_SIGNING_KEY_REF"`
	GenesisProofSigningKeyID       string        `envDefault:"" env:"GENESIS_PROOF_SIGNING_KEY_ID"`
	GenesisProofSigningKeyMountDir string        `envDefault:"/var/run/secrets/genesis-proof" env:"GENESIS_PROOF_SIGNING_KEY_MOUNT_DIR"`
	GenesisProofRetiredKeys        string        `envDefault:"" env:"GENESIS_PROOF_RETIRED_KEYS"`
	GenesisProofTTL                time.Duration `envDefault:"5m" env:"GENESIS_PROOF_TTL"`
	GenesisProofAudience           string        `envDefault:"stawi-genesis" env:"GENESIS_PROOF_AUDIENCE"`

	SecureCookieHashKey  string `envDefault:"d1f4f1a3b8d84f79e6d4b8b5c3f04725a8a7d6b4c2f9a987d5e4f3a2b1c086d1" env:"SECURE_COOKIE_HASH_KEY"`
	SecureCookieBlockKey string `envDefault:"a7e7b4f8d2e5a3c1f0b6d9d4f3a5c20798d1c1e7c4f6a3e4b0e5c2f4a7d6b301" env:"SECURE_COOKIE_BLOCK_KEY"`

	AuthProviderContactLoginDisabled bool `envDefault:"false" env:"AUTH_PROVIDER_CONTACT_LOGIN_DISABLED"`
	// Phone sign-in needs a channel (WhatsApp or SMS) that can deliver the
	// code. Set AUTH_PHONE_LOGIN_ENABLED=false while the platform has none:
	// the login page then asks for an email and refuses a phone number
	// before any code is sent. AUTH_PHONE_LOGIN_DISABLED_PARTITIONS (comma
	// separated partition ids) does the same for single partitions while the
	// platform switch is on.
	AuthPhoneLoginEnabled                           bool     `envDefault:"true" env:"AUTH_PHONE_LOGIN_ENABLED"`
	AuthPhoneLoginDisabledPartitions                []string `envDefault:"" env:"AUTH_PHONE_LOGIN_DISABLED_PARTITIONS"`
	AuthProviderContactLoginMaxVerificationAttempts int      `envDefault:"3" env:"AUTH_PROVIDER_CONTACT_LOGIN_MAX_VERIFICATION_ATTEMPTS"`
	// SignInRequireVerifiedLegacyContacts refuses sign-in through a contact
	// that was linked to its profile before the profile service recorded
	// how contacts are linked, unless it is verified. Off by default: such
	// links are kept until their owner decides.
	SignInRequireVerifiedLegacyContacts bool     `envDefault:"false" env:"SIGN_IN_REQUIRE_VERIFIED_LEGACY_CONTACTS"`
	AuthProviderSessionAge              int      `envDefault:"5184000"  env:"AUTH_PROVIDER_SESSION_AGE"`
	AuthProviderGoogleClientID          string   `envDefault:"" env:"AUTH_PROVIDER_GOOGLE_CLIENT_ID"`
	AuthProviderGoogleSecret            string   `envDefault:"" env:"AUTH_PROVIDER_GOOGLE_SECRET"`
	AuthProviderGoogleCallbackURL       string   `envDefault:"" env:"AUTH_PROVIDER_GOOGLE_CALLBACK_URL"`
	AuthProviderGoogleScopes            []string `envDefault:"" env:"AUTH_PROVIDER_GOOGLE_SCOPES"`

	AuthProviderMetaClientID    string   `envDefault:"" env:"AUTH_PROVIDER_META_CLIENT_ID"`
	AuthProviderMetaSecret      string   `envDefault:"" env:"AUTH_PROVIDER_META_SECRET"`
	AuthProviderMetaCallbackURL string   `envDefault:"" env:"AUTH_PROVIDER_META_CALLBACK_URL"`
	AuthProviderMetaScopes      []string `envDefault:"" env:"AUTH_PROVIDER_META_SCOPES"`

	AuthProviderAppleClientID        string `envDefault:"" env:"AUTH_PROVIDER_APPLE_CLIENT_ID"`
	AuthProviderAppleClientSecretJWT string `envDefault:"" env:"AUTH_PROVIDER_APPLE_CLIENT_SECRET_JWT"`
	AuthProviderAppleCallbackURL     string `envDefault:"" env:"AUTH_PROVIDER_APPLE_CALLBACK_URL"`

	AuthProviderMicrosoftTenant      string `envDefault:"common" env:"AUTH_PROVIDER_MICROSOFT_TENANT"`
	AuthProviderMicrosoftClientID    string `envDefault:"" env:"AUTH_PROVIDER_MICROSOFT_CLIENT_ID"`
	AuthProviderMicrosoftSecret      string `envDefault:"" env:"AUTH_PROVIDER_MICROSOFT_SECRET"`
	AuthProviderMicrosoftCallbackURL string `envDefault:"" env:"AUTH_PROVIDER_MICROSOFT_CALLBACK_URL"`

	// FedCM provider configuration. All FedCM endpoints are served from the
	// authentication service's own origin. These URLs should be absolute.
	//
	// FedCMHydraPublicURL is the Hydra public endpoint (port 4444) used by the
	// headless driver for server-to-server /oauth2/auth and /oauth2/token calls.
	// When empty, the driver falls back to Oauth2ServiceURI.
	FedCMHydraPublicURL string `envDefault:"" env:"FEDCM_HYDRA_PUBLIC_URL"`
	FedCMPublicOrigin   string `envDefault:"https://accounts.stawi.org" env:"FEDCM_PUBLIC_ORIGIN"`
	// Sign-in page branding when the login's partition sets none (the
	// partition's branding_* properties in tenancy come first, then the
	// OAuth client's name, logo and policy links). The defaults are Stawi's,
	// so pages without product-specific branding never fall back to a generic
	// purple page. Terms and privacy fall back to FEDCM_DEFAULT_TOS_URL /
	// FEDCM_DEFAULT_PRIVACY_URL and the logo to FEDCM_DEFAULT_ICON_URL.
	AuthBrandName         string `envDefault:"Stawi" env:"AUTH_BRAND_NAME"`
	AuthBrandWebsiteURL   string `envDefault:"https://stawi.org/" env:"AUTH_BRAND_WEBSITE_URL"`
	AuthBrandPrimary      string `envDefault:"#0f8534" env:"AUTH_BRAND_PRIMARY_COLOUR"`
	AuthBrandSupportEmail string `envDefault:"info@stawi.org" env:"AUTH_BRAND_SUPPORT_EMAIL"`
	// AuthBrandCacheSeconds is how long a partition's branding is cached.
	AuthBrandCacheSeconds int `envDefault:"300" env:"AUTH_BRAND_CACHE_SECONDS"`

	FedCMDefaultPrivacyURL string `envDefault:"https://stawi.org/legal/privacy/" env:"FEDCM_DEFAULT_PRIVACY_URL"`
	FedCMDefaultToSURL     string `envDefault:"https://stawi.org/legal/terms/" env:"FEDCM_DEFAULT_TOS_URL"`
	FedCMDefaultIconURL    string `envDefault:"https://stawi.org/images/logo.png" env:"FEDCM_DEFAULT_ICON_URL"`
	FedCMDefaultBgColor    string `envDefault:"#ffffff" env:"FEDCM_DEFAULT_BACKGROUND_COLOUR"`
	// FedCMIdPSessionCookieKey is the codec key label used by the StateCodec
	// when encrypting/decrypting the idp_session cookie. Rotating this value
	// invalidates all outstanding idp_session cookies without changing the
	// underlying AES key.
	FedCMIdPSessionCookieKey string `envDefault:"fedcm_idp_session_v1" env:"FEDCM_IDP_SESSION_COOKIE_KEY"`

	// NativeCredentialExchangeEnabled is the deployment-level kill switch for
	// mobile Google/Apple ID-token exchange. The default is enabled because each
	// exchange is still constrained to a known local OAuth client whose tenancy
	// properties opt that client into native login. Provider audiences come from
	// server-side authentication provider configuration.
	NativeCredentialExchangeEnabled bool `envDefault:"true" env:"NATIVE_CREDENTIAL_EXCHANGE_ENABLED"`

	// Oauth2HydraPublicInternalURL is the Hydra public URL used by the token
	// facade when the externally advertised issuer routes /oauth2/token to the
	// authentication service. When empty, FedCMHydraPublicURL/Oauth2ServiceURI is
	// used.
	Oauth2HydraPublicInternalURL string `envDefault:"" env:"OAUTH2_HYDRA_PUBLIC_INTERNAL_URL"`

	// Cloudflare Turnstile on the forms that send a one-time code (/s/login
	// and the FedCM cold-start form). Enabled only when BOTH the site key and
	// the secret are set; otherwise the forms behave exactly as without it.
	// TURNSTILE_FAIL_OPEN admits token-bearing requests unvalidated when
	// siteverify is unreachable, capped per minute (service/turnstile package
	// doc). TURNSTILE_BYPASS_KEY enables the signed, single-use bypass for the
	// automated sign-in (service/turnstile/bypass.go); leave it empty where
	// nothing needs it.
	TurnstileSiteKey   string `envDefault:"" env:"TURNSTILE_SITE_KEY"`
	TurnstileSecretKey string `envDefault:"" env:"TURNSTILE_SECRET_KEY"`
	TurnstileBypassKey string `envDefault:"" env:"TURNSTILE_BYPASS_KEY"`
	TurnstileFailOpen  bool   `envDefault:"true" env:"TURNSTILE_FAIL_OPEN"`
	// At most this many fail-open admissions per minute per process; then
	// fail closed for the rest of the minute. 0 disables fail-open.
	TurnstileFailOpenMaxPerMinute int `envDefault:"30" env:"TURNSTILE_FAIL_OPEN_MAX_PER_MINUTE"`
	// Hostnames a siteverify success must report (comma separated). Empty:
	// the host of FEDCM_PUBLIC_ORIGIN (the accounts host).
	TurnstileHostnames     []string `envDefault:"" env:"TURNSTILE_HOSTNAMES"`
	TurnstileSiteverifyURL string   `envDefault:"https://challenges.cloudflare.com/turnstile/v0/siteverify" env:"TURNSTILE_SITEVERIFY_URL"`

	// PostHog product analytics. The same phc_* project key is used by both
	// the Go server SDK and the browser SDK — that is by design in PostHog,
	// the project key is public. Set PostHogAPIKey to the empty string in
	// any environment where analytics should be disabled (the wrapper falls
	// back to a noop client).
	PostHogHost   string `envDefault:"https://eu.posthog.com" env:"POSTHOG_HOST"`
	PostHogAPIKey string `envDefault:"phc_zoC2QdgTQcNfo7RPqCYYMyjGmJxEynav54w2mjbHcTmm" env:"POSTHOG_API_KEY"`
}

// GoogleLoginConfigured reports whether the hosted web Google login flow is
// fully configured. The login page needs the web client ID for FedCM/One Tap and
// the secret + callback URL for the OAuth redirect fallback.
func (c *AuthenticationConfig) GoogleLoginConfigured() bool {
	if c == nil {
		return false
	}
	return strings.TrimSpace(c.AuthProviderGoogleClientID) != "" &&
		strings.TrimSpace(c.AuthProviderGoogleSecret) != "" &&
		strings.TrimSpace(c.AuthProviderGoogleCallbackURL) != ""
}
