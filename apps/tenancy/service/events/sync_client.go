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

package events

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/repository"
	"github.com/pitabwire/frame/v3/client"
	"github.com/pitabwire/frame/v3/config"
	"github.com/pitabwire/frame/v3/data"
	fevents "github.com/pitabwire/frame/v3/events"
	"github.com/pitabwire/util"
)

const EventKeyClientSynchronization = "client.synchronization.event"

type ClientSyncEvent struct {
	cfg                 config.ConfigurationOAUTH2
	cli                 client.Manager
	clientRepository    repository.ClientRepository
	recipientRepository repository.OAuthClientRecipientRepository
	serviceAccountRepo  repository.ServiceAccountRepository
	adminManifestRepo   repository.ServiceAdminManifestRepository
}

func NewClientSynchronizationEventHandler(
	_ context.Context,
	cfg config.ConfigurationOAUTH2,
	cli client.Manager,
	clientRepo repository.ClientRepository,
	recipientRepo repository.OAuthClientRecipientRepository,
	saRepo repository.ServiceAccountRepository,
	adminManifestRepo repository.ServiceAdminManifestRepository,
) fevents.EventI {
	return &ClientSyncEvent{
		cfg:                 cfg,
		cli:                 cli,
		clientRepository:    clientRepo,
		recipientRepository: recipientRepo,
		serviceAccountRepo:  saRepo,
		adminManifestRepo:   adminManifestRepo,
	}
}

func (e *ClientSyncEvent) Name() string {
	return EventKeyClientSynchronization
}

func (e *ClientSyncEvent) PayloadType() any {
	var payloadT map[string]any
	return &payloadT
}

func (e *ClientSyncEvent) Validate(_ context.Context, payload any) error {
	d, ok := payload.(*map[string]any)
	if !ok {
		return fmt.Errorf("invalid payload type, expected *map[string]any got %T", payload)
	}
	m := data.JSONMap(*d)
	if m.GetString("id") == "" {
		return errors.New("client id is required")
	}
	return nil
}

func (e *ClientSyncEvent) Execute(ictx context.Context, payload any) error {
	d, ok := payload.(*map[string]any)
	if !ok {
		return fmt.Errorf("invalid payload type, expected *map[string]any got %T", payload)
	}

	jsonPayload := data.JSONMap(*d)
	// The queue binds the emitting request's tenancy; the sync reads rows
	// outside it (other partitions, the namespace registry).
	ctx := repository.PlatformScope(ictx)
	clientDBID := jsonPayload.GetString("id")
	profileID := jsonPayload.GetString("profile_id")

	logger := util.Log(ctx).WithFields(map[string]any{
		"client_db_id": clientDBID,
		"type":         e.Name(),
	})

	cl, err := e.clientRepository.GetByIDIncludingDeleted(ctx, clientDBID)
	if err != nil {
		if isPermanentError(err) {
			logger.WithError(err).Warn("client record not found — skipping sync")
			return nil
		}
		return fmt.Errorf("failed to get client %s: %w", clientDBID, err)
	}

	// For client_credentials clients, look up the SA for the subject
	// (profile_id) and the service name the token hook emits as the
	// service_name claim. The name is needed even when the payload already
	// carries profile_id.
	var serviceName string
	if cl.Type == "internal" || cl.Type == "external" {
		sa, saErr := e.serviceAccountRepo.GetByClientRef(ctx, cl.GetID())
		// A transient lookup failure must not push metadata without the
		// service name (it would overwrite the current value); retry.
		if saErr != nil && !isPermanentError(saErr) {
			return fmt.Errorf("look up service account for client %s: %w", cl.GetID(), saErr)
		}
		if saErr == nil && sa != nil {
			if profileID == "" {
				profileID = sa.ProfileID
			}
			serviceName = sa.Name
		}
	}

	var adminAudiencePaths []string
	if cl.Type == "public" && IsAdminConsoleClient(cl) && e.adminManifestRepo != nil {
		adminAudiencePaths, err = AdminAudiencePaths(ctx, e.adminManifestRepo)
		if err != nil {
			return fmt.Errorf("load admin audiences for client %s: %w", cl.GetID(), err)
		}
	}

	err = SyncClientOnHydra(ctx, e.cfg, e.cli, e.clientRepository, e.recipientRepository, cl, profileID, serviceName,
		adminAudiencePaths)
	if err != nil {
		if isPermanentError(err) {
			logger.WithError(err).Warn("permanent error syncing client to Hydra — skipping")
			return nil
		}
		return err
	}

	logger.Debug("client synchronised on hydra")
	return nil
}

// SyncClientOnHydra registers, updates, or deletes a Client's Hydra OAuth2 client.
func SyncClientOnHydra(
	ctx context.Context,
	cfg config.ConfigurationOAUTH2,
	cli client.Manager,
	clientRepo repository.ClientRepository,
	recipientRepo repository.OAuthClientRecipientRepository,
	cl *models.Client,
	profileID string,
	serviceName string,
	adminAudiencePaths []string,
) error {
	hydraBaseURL := cfg.GetOauth2ServiceAdminURI()
	hydraURL := fmt.Sprintf("%s/admin/clients", hydraBaseURL)
	clientID := cl.ClientID

	hydraIDURL := fmt.Sprintf("%s/%s", hydraURL, clientID)

	// Handle soft-deleted client → delete from Hydra. Gone (2xx) or already
	// absent (404) is recorded so client sync stops re-queueing it; any other
	// answer is retried.
	if cl.DeletedAt.Valid {
		resp, err := cli.Invoke(ctx, http.MethodDelete, hydraIDURL, nil, nil)
		if err != nil {
			return err
		}
		util.CloseAndLogOnError(ctx, resp)
		if resp.StatusCode != http.StatusNotFound && (resp.StatusCode < 200 || resp.StatusCode > 299) {
			return fmt.Errorf("delete Hydra client %q: unexpected status %d", clientID, resp.StatusCode)
		}
		return clientRepo.MarkHydraRemoved(ctx, cl.GetID())
	}

	// Check if client already exists
	httpMethod := http.MethodPost
	resp, err := cli.Invoke(ctx, http.MethodGet, hydraIDURL, nil, nil)
	if err != nil {
		return err
	}
	util.CloseAndLogOnError(ctx, resp)

	if resp.StatusCode == http.StatusOK {
		httpMethod = http.MethodPut
		hydraURL = hydraIDURL
	}

	recipients, err := recipientRepo.ListByClientRef(ctx, cl.GetID())
	if err != nil {
		return fmt.Errorf("load OAuth recipients for client %q: %w", cl.GetID(), err)
	}
	audiences := make([]string, 0, len(recipients)+1)
	for _, recipient := range recipients {
		audiences = append(audiences, recipient.ResourceAudience)
	}
	// Internal service bots always need the tenancy resource audience so Frame
	// can call /_internal/register/permissions without per-service custom code.
	// Colony injects the matching OAUTH2_REQUESTED_AUDIENCES entry; Hydra must
	// whitelist it on the client or token requests fail with "not been
	// whitelisted by the OAuth 2.0 Client".
	baseURL := oauth2AudienceBaseURL(cfg)
	if cl.Type == "internal" {
		audiences = ensureTenancyAudience(audiences, baseURL)
	}
	// Public (user) clients get baseline platform self-service audiences so a
	// logged-in member can call profile/devices/geo/chat-agent/etc. with their
	// JWT without per-product oauth_client_recipients rows for every SPA.
	// Product-specific APIs (matching, jobs, payment, …) stay explicit.
	// See docs/adr/0002-product-peer-mesh-not-per-tenant-grants.md § user baseline.
	if cl.Type == "public" {
		audiences = ensurePublicPlatformAudiences(audiences, baseURL)
	}
	// An admin console client (properties.admin_console=true) also gets the
	// audience of every service with a registered admin manifest. Keto still
	// decides every call, so the audiences grant nothing on their own.
	if cl.Type == "public" {
		audiences = ensureAdminConsoleAudiences(audiences, cl, baseURL, adminAudiencePaths)
	}

	// Build payload
	payload := buildClientHydraPayload(cl, profileID, serviceName, audiences)

	resp, err = cli.Invoke(ctx, httpMethod, hydraURL, payload, nil)
	if err != nil {
		return err
	}

	// Concurrent syncs can race GET→POST: Hydra returns 409 once the client
	// exists. Fall through to PUT so the payload still lands.
	if resp.StatusCode == http.StatusConflict && httpMethod == http.MethodPost {
		util.CloseAndLogOnError(ctx, resp)
		resp, err = cli.Invoke(ctx, http.MethodPut, hydraIDURL, payload, nil)
		if err != nil {
			return err
		}
	}
	defer util.CloseAndLogOnError(ctx, resp)

	result, err := resp.ToContent(ctx)
	if err != nil {
		return err
	}

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("invalid response status %d: %s", resp.StatusCode, string(result))
	}

	// Update client properties with Hydra response data
	return updateClientWithResponse(ctx, clientRepo, cl, result)
}

// buildClientHydraPayload builds the Hydra admin client payload. serviceName
// is the owning service account's name; it is stored in metadata for the
// token hook and is empty for clients without a service account.
func buildClientHydraPayload(cl *models.Client, profileID, serviceName string, audiences []string) map[string]any {
	grantTypes := getStringSlice(cl.GrantTypes, "types")
	if len(grantTypes) == 0 {
		grantTypes = []string{"authorization_code", "refresh_token"}
	}

	responseTypes := getStringSlice(cl.ResponseTypes, "types")
	if len(responseTypes) == 0 {
		responseTypes = []string{"code"}
	}

	redirectURIs := getStringSlice(cl.RedirectURIs, "uris")
	redirectURIs = ensureFedCMCallbackRedirectURI(redirectURIs, grantTypes)

	scopes := cl.Scopes
	if scopes == "" {
		scopes = "openid offline_access profile"
	}

	payload := map[string]any{
		"client_name":    cl.Name,
		"client_id":      cl.ClientID,
		"grant_types":    grantTypes,
		"response_types": responseTypes,
		"scope":          scopes,
		"redirect_uris":  redirectURIs,
		"audience":       slices.Clone(audiences),
	}

	applyHydraClientAuthPayload(
		payload,
		cl.TokenEndpointAuthMethod,
		cl.ClientSecret,
		cl.Properties,
		nil,
		cl.Type == "internal",
	)

	// Subject for client_credentials flow
	if profileID != "" {
		payload["subject"] = profileID
	}

	// Store metadata so the token enrichment webhook and other consumers can
	// resolve the tenant/partition context from the Hydra admin API without
	// calling the partition service (avoids circular dependency during token issuance).
	metadata := map[string]any{
		"tenant_id":    cl.TenantID,
		"partition_id": cl.PartitionID,
		"type":         cl.Type,
	}
	if profileID != "" {
		metadata["profile_id"] = profileID
	}
	if cl.ServiceAccountID != "" {
		metadata["service_account_id"] = cl.ServiceAccountID
	}
	if name := strings.TrimSpace(serviceName); name != "" {
		metadata["service_name"] = name
	}
	if accessID := cl.Properties.GetString("access_id"); accessID != "" {
		metadata["access_id"] = accessID
	}
	payload["metadata"] = metadata

	// Logo URI
	if cl.LogoURI != "" {
		payload["logo_uri"] = cl.LogoURI
	}

	// Post-logout redirect URIs
	if postLogoutURIs := getStringSlice(cl.PostLogoutRedirectURIs, "uris"); len(postLogoutURIs) > 0 {
		payload["post_logout_redirect_uris"] = postLogoutURIs
	}

	return payload
}

// oauth2AudienceBaseURL reads the platform API base from the concrete OAuth
// config when available (ConfigurationOAUTH2 does not expose it).
func oauth2AudienceBaseURL(cfg config.ConfigurationOAUTH2) string {
	type audienceBaseURLProvider interface {
		GetOauth2AudienceBaseURL() string
	}
	if provider, ok := cfg.(audienceBaseURLProvider); ok {
		return provider.GetOauth2AudienceBaseURL()
	}
	return ""
}

// ensureTenancyAudience appends {base}/tenancy when missing so internal bots
// can register permission manifests against tenancy without each service
// authoring a custom oauth recipient row.
func ensureTenancyAudience(audiences []string, audienceBaseURL string) []string {
	return ensureAudiencePaths(audiences, audienceBaseURL, "/tenancy")
}

// publicPlatformAudiencePaths are user-scoped platform services that any
// logged-in partition member may call with their own JWT (ROLE_MEMBER +
// partition access). Kept small and personal — not product-domain APIs.
//
// Not in this list (product must add oauth_client_recipients explicitly):
//
//	/settings, /notification — opt-in at SPA/product setup only.
//
// Paths must stay in sync with docs/adr/0002 and ROLE_MEMBER bindings on
// each service's proto service_permissions.
var publicPlatformAudiencePaths = []string{ //nolint:gochecknoglobals // stable platform baseline
	"/profile",
	"/devices",
	"/geolocation",
	"/chat-agent",
	"/files",
}

// ensurePublicPlatformAudiences appends baseline user-platform audiences so
// public OAuth clients can obtain tokens for self-service RPCs without
// hand-maintaining oauth_client_recipients for every SPA.
func ensurePublicPlatformAudiences(audiences []string, audienceBaseURL string) []string {
	return ensureAudiencePaths(audiences, audienceBaseURL, publicPlatformAudiencePaths...)
}

// adminConsoleProperty flags a public OAuth client as an admin console
// (business.AdminConsoleProperty; events cannot import business).
const adminConsoleProperty = "admin_console"

// IsAdminConsoleClient reports whether cl is an admin console. Only platform
// (root partition) clients qualify, so a tenant admin who manages to store the
// flag on its own client gains nothing; tenancy also lets only platform
// operators set it (business.guardAdminConsoleProperty).
func IsAdminConsoleClient(cl *models.Client) bool {
	if cl == nil || cl.Properties == nil || cl.PartitionID != authz.RootPartitionID {
		return false
	}
	switch v := cl.Properties[adminConsoleProperty].(type) {
	case bool:
		return v
	case string:
		return strings.EqualFold(strings.TrimSpace(v), "true")
	}
	return false
}

// ensureAdminConsoleAudiences adds, for an admin console client, the tenancy
// audience (ListAdminManifests) and the given admin audience paths.
func ensureAdminConsoleAudiences(
	audiences []string, cl *models.Client, audienceBaseURL string, adminAudiencePaths []string,
) []string {
	if !IsAdminConsoleClient(cl) {
		return audiences
	}
	return ensureAudiencePaths(audiences, audienceBaseURL, append([]string{"/tenancy"}, adminAudiencePaths...)...)
}

// AdminAudiencePaths lists the audience paths of every service with a
// registered admin manifest.
func AdminAudiencePaths(ctx context.Context, repo repository.ServiceAdminManifestRepository) ([]string, error) {
	manifests, err := repo.ListAll(ctx)
	if err != nil {
		return nil, err
	}
	paths := make([]string, 0, len(manifests))
	for _, manifest := range manifests {
		if path, ok := manifest.Manifest["audiencePath"].(string); ok && strings.TrimSpace(path) != "" {
			paths = append(paths, path)
		}
	}
	return paths, nil
}

// ensureAudiencePaths appends each {base}{path} that is not already present.
func ensureAudiencePaths(audiences []string, audienceBaseURL string, paths ...string) []string {
	base := strings.TrimSuffix(strings.TrimSpace(audienceBaseURL), "/")
	if base == "" || len(paths) == 0 {
		return audiences
	}
	out := audiences
	for _, path := range paths {
		path = strings.TrimSpace(path)
		if path == "" {
			continue
		}
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		want := base + path
		found := false
		for _, audience := range out {
			if strings.EqualFold(strings.TrimSpace(audience), want) {
				found = true
				break
			}
		}
		if !found {
			out = append(out, want)
		}
	}
	return out
}

func getStringSlice(m data.JSONMap, key string) []string {
	if m == nil {
		return nil
	}
	raw, ok := m[key]
	if !ok {
		return nil
	}
	switch typed := raw.(type) {
	case []any:
		result := make([]string, 0, len(typed))
		for _, v := range typed {
			if s, ok := v.(string); ok {
				result = append(result, s)
			}
		}
		return result
	case []string:
		return typed
	case string:
		if strings.Contains(typed, ",") {
			return strings.Split(typed, ",")
		}
		if typed != "" {
			return []string{typed}
		}
	}
	return nil
}

func updateClientWithResponse(
	ctx context.Context,
	clientRepo repository.ClientRepository,
	cl *models.Client,
	result []byte,
) error {
	var response map[string]any
	if err := json.Unmarshal(result, &response); err != nil {
		return err
	}

	props := cl.Properties
	if props == nil {
		props = data.JSONMap{}
	}

	for k, v := range response {
		props[k] = v
	}

	cl.Properties = props
	now := time.Now()
	cl.SyncedAt = &now
	return repository.UpdateVersioned(ctx, clientRepo, cl, "properties", "synced_at")
}
