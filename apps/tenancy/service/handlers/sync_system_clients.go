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
	"encoding/json"
	"math"
	"net/http"
	"strconv"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/business"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/security"
	securityhttp "github.com/pitabwire/frame/v3/security/interceptors/httptor"
	"github.com/pitabwire/util"
)

// defaultSyncLimit is large enough to cover all records in a single invocation.
// StableSearch internally batches at 50 rows, so memory usage stays bounded
// regardless of this value.
const defaultSyncLimit = math.MaxInt32

const SyncClientsHTTPPath = "/_system/sync/clients"

// SynchronizeSystemClients serves the platform-wide sync on the public
// (gateway-exposed) route. It re-queues every tenant's records, so only a
// platform caller (isPlatformCaller) may start it.
func (prtSrv *TenancyServer) SynchronizeSystemClients(rw http.ResponseWriter, req *http.Request) {
	ctx := req.Context()
	log := util.Log(ctx)

	log.WithFields(map[string]any{
		"method": req.Method,
		"url":    req.URL.String(),
	}).Info("synchronise system clients called")

	if !isPlatformCaller(ctx) {
		http.Error(rw, platformCallerRequired, http.StatusForbidden)
		return
	}

	prtSrv.executeSyncClients(rw, req)
}

// syncStepFailed is the value of a failed step's response key. The cause is
// logged; it is never returned to the caller.
const syncStepFailed = "failed"

// executeSyncClients performs the actual sync work. Called by both the
// authenticated handler and the internal (unauthenticated) handler.
func (prtSrv *TenancyServer) executeSyncClients(rw http.ResponseWriter, req *http.Request) {
	ctx := req.Context()
	log := util.Log(ctx)

	// Skip tenancy checks on downstream queries so the sync can read all partitions.
	ctx = security.SkipTenancyChecksOnClaims(ctx)

	response := map[string]any{}
	response["triggered"] = true

	// Optional count parameter caps total records per category.
	// Default is unlimited — all records are synced.
	limit := defaultSyncLimit
	if limitStr := req.URL.Query().Get("count"); limitStr != "" {
		if n, err := strconv.Atoi(limitStr); err == nil && n > 0 {
			limit = n
		}
	}

	log.WithField("limit", limit).Debug("starting synchronisation")

	// Resolve bot profiles before syncing to Hydra. This ensures service
	// accounts seeded via SQL migrations get real profile_id values from
	// the profile service, so Hydra metadata and token subjects are correct.
	botResolution := prtSrv.resolveBotProfiles(ctx)
	if botResolution.Unresolved > 0 {
		response["unresolved_bot_profiles"] = botResolution.Unresolved
		log.WithField("unresolved", botResolution.Unresolved).
			Warn("some service accounts still have placeholder profile_ids")
	}
	if botResolution.Resolved > 0 {
		response["resolved_bot_profiles"] = botResolution.Resolved
	}

	syncQuery := func() *data.SearchQuery {
		return data.NewSearchQuery(data.WithSearchLimit(limit))
	}

	err := business.ReQueuePartitionsForAuthorizationSync(ctx, prtSrv.PartitionRepo, prtSrv.eventsMan, syncQuery())
	if err != nil {
		log.WithError(err).Error("internal service error synchronising partition authorization")
		response["partition_authz_sync_error"] = syncStepFailed
	}

	// Sync clients — register/update Hydra OAuth2 clients for Client records
	err = business.ReQueueClientsForHydraSync(ctx, prtSrv.ClientRepo, prtSrv.eventsMan, syncQuery())
	if err != nil {
		log.WithError(err).Error("internal service error synchronising clients on Hydra")
		response["client_hydra_sync_error"] = syncStepFailed
	}

	// Remove the Hydra clients of removed service accounts and deleted clients.
	err = business.ReQueueDeletedClientsForHydraRemoval(ctx, prtSrv.ClientRepo, prtSrv.eventsMan)
	if err != nil {
		log.WithError(err).Error("internal service error queueing Hydra client removals")
		response["client_hydra_removal_error"] = syncStepFailed
	}

	// Reconcile normalised service-account authorization policies.
	err = business.ReQueueServiceAccountPolicies(
		ctx,
		prtSrv.ServiceAccountRepo,
		prtSrv.AuthorizationPolicyRepo,
		prtSrv.eventsMan,
		syncQuery(),
	)
	if err != nil {
		log.WithError(err).Error("internal service error synchronising service account authz")
		response["service_account_authz_sync_error"] = syncStepFailed
	}

	// Sync user access records — ensures migration-seeded accesses get Keto tuples
	err = business.ReQueueAccessesForSync(ctx, prtSrv.AccessRepo, prtSrv.eventsMan, syncQuery())
	if err != nil {
		log.WithError(err).Error("internal service error synchronising user access authz")
		response["access_authz_sync_error"] = syncStepFailed
	}

	// Queue the service-account profile audit after every re-queue. It runs
	// on the events queue, off the request path, so a slow profile service
	// never holds up Hydra/Keto reconciliation or this response. Findings go
	// to the logs and the authenticated audit report. The failure key avoids
	// the "_error" suffix the sync CronJob treats as a failed sync: an audit
	// problem is no reason to retry the sync.
	if err = business.QueueServiceAccountProfileAudit(ctx, prtSrv.eventsMan); err != nil {
		log.WithError(err).Warn("could not queue the service account profile audit")
		response["service_account_profile_audit_failure"] = syncStepFailed
	} else {
		response["service_account_profile_audit"] = "queued"
	}

	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(rw).Encode(response)
}

func (prtSrv *TenancyServer) NewSecureRouterV1() *http.ServeMux {
	userServeMux := http.NewServeMux()

	userServeMux.HandleFunc(SyncClientsHTTPPath, prtSrv.SynchronizeSystemClients)

	return userServeMux
}

// ServiceAccountProfileAuditPath is the read-only report of service accounts
// not bound to a bot profile of their own tenant. It lists identifiers across
// every tenant, so it requires an authenticated platform caller.
const ServiceAccountProfileAuditPath = "/_internal/audit/service-account-profiles"

func (prtSrv *TenancyServer) auditServiceAccountProfiles(ctx context.Context) (*business.ServiceAccountProfileAudit, error) {
	return business.AuditServiceAccountProfiles(
		ctx, prtSrv.ServiceAccountRepo, prtSrv.ClientRepo, business.NewProfileServiceTypeLookup(prtSrv.ProfileCli))
}

const platformCallerRequired = "a platform caller is required"

// isPlatformCaller reports whether the verified token belongs to a caller
// homed on the platform root partition with the internal role: a root
// platform service account, or a root owner/admin (who receive the internal
// role at login). It reads the token itself, never security.ClaimsFromContext:
// an internal caller may replace its tenancy with X-Tenant-Id and
// X-Partition-Id headers, so a tenant-held internal token could otherwise
// pass by naming the root.
func isPlatformCaller(ctx context.Context) bool {
	claims := security.VerifiedTokenClaimsFromContext(ctx)
	return claims != nil && claims.IsInternalSystem() &&
		claims.GetTenantID() == authz.RootTenantID && claims.GetPartitionID() == authz.RootPartitionID
}

// requirePlatformCaller refuses every request whose verified token is not a
// platform caller's (see isPlatformCaller).
func requirePlatformCaller(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		if !isPlatformCaller(req.Context()) {
			http.Error(rw, platformCallerRequired, http.StatusForbidden)
			return
		}
		next.ServeHTTP(rw, req)
	})
}

// NewServiceAccountProfileAuditHandler serves the profile-binding audit
// behind authentication; see ServeServiceAccountProfileAudit.
func (prtSrv *TenancyServer) NewServiceAccountProfileAuditHandler(authenticator security.Authenticator) http.Handler {
	return securityhttp.AuthenticationMiddleware(
		http.HandlerFunc(prtSrv.ServeServiceAccountProfileAudit), authenticator)
}

// ServeServiceAccountProfileAudit answers the audit for an authenticated
// platform caller (isPlatformCaller) and refuses everyone else.
func (prtSrv *TenancyServer) ServeServiceAccountProfileAudit(rw http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodGet {
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !isPlatformCaller(req.Context()) {
		http.Error(rw, platformCallerRequired, http.StatusForbidden)
		return
	}
	ctx := req.Context()
	audit, err := prtSrv.auditServiceAccountProfiles(ctx)
	rw.Header().Set("Content-Type", "application/json")
	if err != nil {
		util.Log(ctx).WithError(err).Error("service account profile audit failed")
		rw.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(rw).Encode(map[string]any{"error": "service account profile audit unavailable"})
		return
	}
	rw.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(rw).Encode(audit)
}

// NewInternalSyncHandler returns an http.Handler for the internal (unauthenticated)
// sync endpoint. This is used for bootstrap: syncing seeded clients to Hydra before
// any service can obtain tokens. Only accessible within the cluster — not exposed
// through the API gateway.
func (prtSrv *TenancyServer) NewInternalSyncHandler() http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		log := util.Log(req.Context())
		log.Debug("internal sync endpoint called")
		prtSrv.executeSyncClients(rw, req)
	})
}
