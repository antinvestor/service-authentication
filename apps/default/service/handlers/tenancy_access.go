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
	"io"
	"net/url"
	"slices"
	"strings"

	tenancyv1 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v1"
	tenancyv2 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v2"
	"github.com/antinvestor/service-authentication/apps/default/service/models"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/pkg/partitionpolicy"
	client "github.com/ory/hydra-client-go/v25"
	"github.com/pitabwire/frame/v3"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/util"
)

type loginEventContextKey string

const (
	loginEventContextKeyID loginEventContextKey = "login_event_id"
)

const (
	loginEventPropertySelectedPartitionID = "selected_partition_id"
	loginEventPropertyLoginSource         = "login_source"

	// workspaceIDParam is an optional OAuth authorize query parameter carrying
	// the business/branch partition the client wants to enter.
	workspaceIDParam = "workspace_id"
	// workspaceAccountSelector asks sign-in to stay on the client's onboarding
	// container instead of opening the workspace selector.
	workspaceAccountSelector = "account"
)

type accessInstructionsRedirectError struct {
	URI                  string
	LoginEventID         string
	PartitionName        string
	SupportContacts      map[string]string
	AccessiblePartitions []*tenancyv1.AccessObject // Partitions the user CAN access (for workspace selection)
}

func (e *accessInstructionsRedirectError) Error() string {
	if e.URI == "" {
		return "partition access requires manual approval"
	}
	return fmt.Sprintf("partition access requires manual approval: %s", e.URI)
}

func (e *accessInstructionsRedirectError) RedirectURI() string {
	if e == nil {
		return ""
	}
	return e.URI
}

func partitionAllowsAutoAccess(partition *tenancyv1.PartitionObject) bool {
	if partition == nil || partition.GetProperties() == nil {
		return true
	}

	return partitionpolicy.AllowAutoAccess(partition.GetProperties().AsMap(), true)
}

func partitionAccessRequestURI(partition *tenancyv1.PartitionObject) string {
	if partition == nil || partition.GetProperties() == nil {
		return ""
	}

	return partitionpolicy.AccessRequestURI(partition.GetProperties().AsMap())
}

func partitionSupportContacts(partition *tenancyv1.PartitionObject) map[string]string {
	if partition == nil || partition.GetProperties() == nil {
		return map[string]string{}
	}

	return partitionpolicy.SupportContacts(partition.GetProperties().AsMap())
}

// partitionPropertyBool reports whether the partition carries a true boolean
// property. Missing properties and non-boolean values are false.
func partitionPropertyBool(partition *tenancyv1.PartitionObject, key string) bool {
	if partition == nil || partition.GetProperties() == nil || key == "" {
		return false
	}
	value, ok := partition.GetProperties().AsMap()[key].(bool)
	return ok && value
}

// partitionUsesWorkspaceSelector reports whether sign-in at this partition
// should offer the caller's workspace partitions of the same tenant before
// auto-accessing this partition. Used by containers that only onboard users
// (for example Tradeflow's root partition).
func partitionUsesWorkspaceSelector(partition *tenancyv1.PartitionObject) bool {
	return partitionPropertyBool(partition, "workspace_selector")
}

// partitionIsWorkspace reports whether the partition is a selectable workspace
// (a business or a branch) in a workspace-selector tenant.
func partitionIsWorkspace(partition *tenancyv1.PartitionObject) bool {
	return partitionPropertyBool(partition, "workspace")
}

// filterWorkspacePartitions picks the workspace partitions of the same tenant
// the profile has access to, excluding the requested onboarding partition.
func filterWorkspacePartitions(
	requested *tenancyv1.PartitionObject,
	accesses []*tenancyv1.AccessObject,
) []*tenancyv1.AccessObject {
	if requested == nil {
		return nil
	}
	result := make([]*tenancyv1.AccessObject, 0, len(accesses))
	seen := make(map[string]struct{}, len(accesses))
	for _, access := range accesses {
		if access == nil || access.GetPartition() == nil {
			continue
		}
		partition := access.GetPartition()
		partitionID := strings.TrimSpace(partition.GetId())
		if partitionID == "" || partitionID == requested.GetId() {
			continue
		}
		if partition.GetTenantId() != requested.GetTenantId() || !partitionIsWorkspace(partition) {
			continue
		}
		if _, duplicate := seen[partitionID]; duplicate {
			continue
		}
		seen[partitionID] = struct{}{}
		result = append(result, access)
	}
	sortAccessesByName(result)
	return result
}

func sortAccessesByName(accesses []*tenancyv1.AccessObject) {
	slices.SortFunc(accesses, func(a, b *tenancyv1.AccessObject) int {
		aName := strings.ToLower(strings.TrimSpace(a.GetPartition().GetName()))
		bName := strings.ToLower(strings.TrimSpace(b.GetPartition().GetName()))
		if aName == bName {
			return strings.Compare(a.GetPartition().GetId(), b.GetPartition().GetId())
		}
		return strings.Compare(aName, bName)
	})
}

// selectablePartitions returns the partition accesses a login may switch to:
// workspace-flagged partitions of the same tenant for a workspace-selector
// client partition, otherwise the accessible child partitions of the hierarchy.
func (h *AuthServer) selectablePartitions(
	ctx context.Context,
	requestedPartition *tenancyv1.PartitionObject,
	profileID string,
) ([]*tenancyv1.AccessObject, error) {
	accesses, err := h.listTenancyAccessByProfileID(ctx, profileID)
	if err != nil {
		return nil, err
	}
	if partitionUsesWorkspaceSelector(requestedPartition) {
		return filterWorkspacePartitions(requestedPartition, accesses), nil
	}
	return h.filterAccessibleChildPartitions(ctx, requestedPartition.GetId(), accesses)
}

func loginEventIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}

	loginEventID, _ := ctx.Value(loginEventContextKeyID).(string)
	return strings.TrimSpace(loginEventID)
}

func withLoginEventID(ctx context.Context, loginEventID string) context.Context {
	if ctx == nil || strings.TrimSpace(loginEventID) == "" {
		return ctx
	}

	return context.WithValue(ctx, loginEventContextKeyID, strings.TrimSpace(loginEventID))
}

// requestedWorkspaceID extracts the workspace hint from the original OAuth
// authorize request URL. Accepts workspace_id=<partition> or the standard
// acr_values token workspace:<partition>.
func requestedWorkspaceID(loginReq *client.OAuth2LoginRequest) string {
	if loginReq == nil {
		return ""
	}
	requestURL, err := url.Parse(loginReq.GetRequestUrl())
	if err != nil {
		return ""
	}
	query := requestURL.Query()
	if id := strings.TrimSpace(query.Get(workspaceIDParam)); id != "" {
		return id
	}
	for _, value := range strings.Fields(query.Get("acr_values")) {
		if id, ok := strings.CutPrefix(value, "workspace:"); ok {
			if clean := strings.TrimSpace(id); clean != "" {
				return clean
			}
		}
	}
	return ""
}

// applyRequestedWorkspace records an authorize-time workspace hint on the
// login event. The hint is verified against the profile's accessible
// workspaces before any token is issued.
func applyRequestedWorkspace(loginEvent *models.LoginEvent, loginReq *client.OAuth2LoginRequest) bool {
	id := requestedWorkspaceID(loginReq)
	if id == "" || loginEvent == nil {
		return false
	}
	setSelectedPartitionID(loginEvent, id)
	return true
}

func selectedPartitionIDFromLoginEvent(loginEvent *models.LoginEvent) string {
	if loginEvent == nil || loginEvent.Properties == nil {
		return ""
	}

	selectedPartitionID, _ := loginEvent.Properties[loginEventPropertySelectedPartitionID].(string)
	return strings.TrimSpace(selectedPartitionID)
}

func setSelectedPartitionID(loginEvent *models.LoginEvent, partitionID string) {
	if loginEvent == nil {
		return
	}

	if loginEvent.Properties == nil {
		loginEvent.Properties = data.JSONMap{}
	}

	trimmed := strings.TrimSpace(partitionID)
	if trimmed == "" {
		delete(loginEvent.Properties, loginEventPropertySelectedPartitionID)
		return
	}

	loginEvent.Properties[loginEventPropertySelectedPartitionID] = trimmed
}

func copyWorkspaceProperties(source data.JSONMap) data.JSONMap {
	selectedPartitionID, _ := source[loginEventPropertySelectedPartitionID].(string)
	selectedPartitionID = strings.TrimSpace(selectedPartitionID)
	if selectedPartitionID == "" {
		return nil
	}

	return data.JSONMap{
		loginEventPropertySelectedPartitionID: selectedPartitionID,
	}
}

func mergeLoginEventProperties(base data.JSONMap, extra map[string]any) data.JSONMap {
	merged := data.JSONMap{}
	for key, value := range base {
		merged[key] = value
	}
	for key, value := range extra {
		merged[key] = value
	}

	if len(merged) == 0 {
		return nil
	}

	return merged
}

func loginEventAuthSource(loginEvent *models.LoginEvent) string {
	if loginEvent == nil || loginEvent.Properties == nil {
		return ""
	}

	loginSource, _ := loginEvent.Properties[loginEventPropertyLoginSource].(string)
	return strings.TrimSpace(loginSource)
}

// resolvePartitionByClientID resolves the partition that owns a Hydra client.
func (h *AuthServer) resolvePartitionByClientID(ctx context.Context, clientID string) (*tenancyv1.PartitionObject, error) {
	if clientID == "" {
		return nil, fmt.Errorf("client_id is required")
	}

	client, err := h.getOAuthClient(ctx, clientID)
	if err != nil {
		return nil, fmt.Errorf("get OAuth client %q: %w", clientID, err)
	}

	partitionID := client.GetPartitionId()
	if partitionID == "" && client.GetServiceAccountId() != "" {
		serviceAccount, serviceAccountErr := h.getServiceAccount(ctx, client.GetServiceAccountId())
		if serviceAccountErr != nil {
			return nil, serviceAccountErr
		}
		partitionID = serviceAccount.GetPartitionId()
	}
	if partitionID == "" {
		return nil, fmt.Errorf("OAuth client %q has no partition owner", clientID)
	}
	partition, err := h.getPartition(ctx, partitionID)
	if err == nil {
		return partition, nil
	}

	// Tenancy partition Get can fail with the same ReBAC denial as GetOAuthClient.
	// Fall back to Hydra client metadata so login enrichment still works.
	tenantID, metaPartitionID, metaErr := h.tenancyIDsFromHydraClient(ctx, clientID)
	if metaErr != nil {
		return nil, fmt.Errorf("get partition %q for OAuth client %q: %w (hydra fallback: %v)", partitionID, clientID, err, metaErr)
	}
	if metaPartitionID != partitionID {
		return nil, fmt.Errorf("get partition %q for OAuth client %q: %w", partitionID, clientID, err)
	}
	util.Log(ctx).WithError(err).WithFields(map[string]any{
		"client_id":    clientID,
		"partition_id": partitionID,
		"tenant_id":    tenantID,
	}).Warn("tenancy GetPartition failed; using Hydra metadata partition stub")
	return &tenancyv1.PartitionObject{
		Id:       metaPartitionID,
		TenantId: tenantID,
	}, nil
}

func (h *AuthServer) getPartition(ctx context.Context, partitionID string) (*tenancyv1.PartitionObject, error) {
	partitionID = strings.TrimSpace(partitionID)
	if partitionID == "" {
		return nil, errors.New("partition id is required")
	}
	if h.partitionCli == nil {
		return nil, errors.New("tenancy partition client is unavailable")
	}
	response, err := h.partitionCli.GetPartition(ctx, &tenancyv1.GetPartitionRequest{Id: partitionID})
	if err != nil {
		return nil, fmt.Errorf("get partition %q: %w", partitionID, err)
	}
	if response.GetData() == nil {
		return nil, fmt.Errorf("get partition %q: response data is missing", partitionID)
	}
	return response.GetData(), nil
}

func (h *AuthServer) isSameOrDescendantPartition(ctx context.Context, ancestorPartitionID, partitionID string) (bool, error) {
	if strings.TrimSpace(ancestorPartitionID) == "" || strings.TrimSpace(partitionID) == "" {
		return false, fmt.Errorf("partition ids are required")
	}

	if ancestorPartitionID == partitionID {
		return true, nil
	}

	parentReq := &tenancyv1.GetPartitionParentsRequest{Id: partitionID}
	parentResp, err := h.partitionCli.GetPartitionParents(ctx, parentReq)
	if err != nil {
		return false, fmt.Errorf("failed to fetch partition parents for %s: %w", partitionID, err)
	}

	for _, parent := range parentResp.GetData() {
		if parent.GetId() == ancestorPartitionID {
			return true, nil
		}
	}

	return false, nil
}

func (h *AuthServer) filterAccessibleChildPartitions(
	ctx context.Context,
	requestedPartitionID string,
	accesses []*tenancyv1.AccessObject,
) ([]*tenancyv1.AccessObject, error) {
	if strings.TrimSpace(requestedPartitionID) == "" {
		return nil, fmt.Errorf("requested partition id is required")
	}

	result := make([]*tenancyv1.AccessObject, 0, len(accesses))
	for _, access := range accesses {
		if access == nil || access.GetPartition() == nil {
			continue
		}

		partitionID := strings.TrimSpace(access.GetPartition().GetId())
		if partitionID == "" {
			continue
		}

		isDescendant, err := h.isSameOrDescendantPartition(ctx, requestedPartitionID, partitionID)
		if err != nil || !isDescendant {
			continue
		}

		result = append(result, access)
	}

	slices.SortFunc(result, func(a, b *tenancyv1.AccessObject) int {
		aName := strings.ToLower(strings.TrimSpace(a.GetPartition().GetName()))
		bName := strings.ToLower(strings.TrimSpace(b.GetPartition().GetName()))
		if aName == bName {
			return strings.Compare(a.GetPartition().GetId(), b.GetPartition().GetId())
		}
		return strings.Compare(aName, bName)
	})

	return result, nil
}

func (h *AuthServer) resolveEffectivePartitionForLoginEvent(
	ctx context.Context,
	loginEvent *models.LoginEvent,
	clientID string,
	profileID string,
) (*tenancyv1.PartitionObject, error) {
	selectedPartitionID := selectedPartitionIDFromLoginEvent(loginEvent)
	if selectedPartitionID == "" {
		return h.resolvePartitionByClientID(ctx, clientID)
	}
	if strings.EqualFold(selectedPartitionID, workspaceAccountSelector) {
		return h.resolvePartitionByClientID(ctx, clientID)
	}

	selectedPartitionResp, err := h.partitionCli.GetPartition(ctx, &tenancyv1.GetPartitionRequest{Id: selectedPartitionID})
	if err != nil {
		util.Log(ctx).WithError(err).WithFields(map[string]any{
			"login_event_id": loginEvent.GetID(),
			"partition_id":   selectedPartitionID,
		}).Warn("selected partition could not be resolved; falling back to client partition")
		return h.resolvePartitionByClientID(ctx, clientID)
	}

	selectedPartition := selectedPartitionResp.GetData()
	if selectedPartition == nil || selectedPartition.GetId() == "" {
		return h.resolvePartitionByClientID(ctx, clientID)
	}

	requestedPartition, err := h.resolvePartitionByClientID(ctx, clientID)
	if err != nil {
		return nil, err
	}

	allowedAccesses, err := h.selectablePartitions(ctx, requestedPartition, profileID)
	if err != nil {
		return nil, err
	}

	for _, access := range allowedAccesses {
		if access.GetPartition().GetId() == selectedPartition.GetId() {
			return selectedPartition, nil
		}
	}

	util.Log(ctx).WithFields(map[string]any{
		"login_event_id":         loginEvent.GetID(),
		"requested_partition_id": requestedPartition.GetId(),
		"selected_partition_id":  selectedPartition.GetId(),
		"profile_id":             profileID,
	}).Warn("selected partition is no longer an accessible workspace for the profile")

	return requestedPartition, nil
}

func (h *AuthServer) resolvePartitionForLoginEventClaims(
	ctx context.Context,
	loginEvent *models.LoginEvent,
	clientObj *tenancyv2.OAuthClient,
) *tenancyv1.PartitionObject {
	if loginEvent != nil && strings.TrimSpace(loginEvent.PartitionID) != "" {
		partition, err := h.getPartition(ctx, loginEvent.PartitionID)
		if err == nil {
			return partition
		}
	}

	if clientObj != nil {
		partition, err := h.resolvePartitionByClientID(ctx, clientObj.GetClientId())
		if err == nil {
			return partition
		}
	}

	return nil
}

// fetchAccessRoleNames calls ListAccessRole for the given access ID and collects role names.
// The defaultRole is read from partition properties ("default_role"); falls back to "user" if unset.
// Reserved names never pass (see TokenRoleNames).
// Non-fatal: falls back to [defaultRole] on error.
func (h *AuthServer) fetchAccessRoleNames(ctx context.Context, accessID string, defaultRole string) []string {
	if accessID == "" || h.partitionCli == nil {
		return TokenRoleNames(defaultRole, nil)
	}

	stream, err := h.partitionCli.ListAccessRole(ctx, &tenancyv1.ListAccessRoleRequest{AccessId: accessID})
	if err != nil {
		util.Log(ctx).WithError(err).Warn("failed to list access roles")
		return TokenRoleNames(defaultRole, nil)
	}

	var stored []string
	for {
		msg, err := stream.Receive()
		if err != nil {
			if !errors.Is(err, io.EOF) {
				util.Log(ctx).WithError(err).Warn("error reading access role stream")
			}
			break
		}
		for _, ar := range msg.GetData() {
			if r := ar.GetRole(); r != nil {
				stored = append(stored, r.GetName())
			}
		}
	}

	return TokenRoleNames(defaultRole, stored)
}

// TokenRoleNames is the roles claim for a partition's default role (user when
// unset or reserved) and an access's stored role names, deduplicated. A
// reserved name (authz.IsReservedRoleName: internal, service, system_*, …)
// is dropped wherever it was stored: a partition admin can name roles, and
// internal in a token makes Frame treat the caller as an internal system.
// The internal role is added only by UserTokenRoles.
func TokenRoleNames(defaultRole string, stored []string) []string {
	if defaultRole == "" || authz.IsReservedRoleName(defaultRole) {
		defaultRole = "user"
	}
	roles := []string{defaultRole}
	for _, name := range stored {
		if name == "" || authz.IsReservedRoleName(name) || slices.Contains(roles, name) {
			continue
		}
		roles = append(roles, name)
	}
	return roles
}

// partitionDefaultRole extracts the "default_role" property from a partition object.
// Returns an empty string if unset, letting callers fall back to "user".
func partitionDefaultRole(partition *tenancyv1.PartitionObject) string {
	if partition == nil {
		return ""
	}
	props := partition.GetProperties()
	if props == nil {
		return ""
	}
	if role, ok := props.AsMap()["default_role"].(string); ok {
		return role
	}
	return ""
}

func (h *AuthServer) getTenancyAccessByPartitionID(ctx context.Context, partitionID, profileID string) (*tenancyv1.AccessObject, error) {
	if partitionID == "" {
		return nil, fmt.Errorf("partition_id is required")
	}
	if profileID == "" {
		return nil, fmt.Errorf("profile_id is required")
	}

	getReq := &tenancyv1.GetAccessRequest{
		PartitionId: partitionID,
		ProfileId:   profileID,
	}

	getResp, err := h.partitionCli.GetAccess(ctx, getReq)
	if err == nil {
		return accessFromResponse(getResp.GetData())
	}

	return nil, err
}

func (h *AuthServer) createTenancyAccessByPartitionID(ctx context.Context, partitionID, profileID string) (*tenancyv1.AccessObject, error) {
	if partitionID == "" {
		return nil, fmt.Errorf("partition_id is required")
	}
	if profileID == "" {
		return nil, fmt.Errorf("profile_id is required")
	}

	createReq := &tenancyv1.CreateAccessRequest{
		PartitionId: partitionID,
		ProfileId:   profileID,
	}
	createResp, createErr := h.partitionCli.CreateAccess(ctx, createReq)
	if createErr != nil {
		return nil, fmt.Errorf("failed to create access in partition service: %w", createErr)
	}

	return accessFromResponse(createResp.GetData())
}

// listTenancyAccessByProfileID returns all partitions a user has access to.
// Used to offer workspace selection when the user can't access the current partition.
func (h *AuthServer) listTenancyAccessByProfileID(ctx context.Context, profileID string) ([]*tenancyv1.AccessObject, error) {
	if profileID == "" {
		return nil, fmt.Errorf("profile_id is required")
	}

	listReq := &tenancyv1.ListAccessRequest{}
	listReq.SetProfileId(profileID)
	stream, err := h.partitionCli.ListAccess(ctx, listReq)
	if err != nil {
		return nil, fmt.Errorf("failed to list access from partition service: %w", err)
	}

	var result []*tenancyv1.AccessObject
	for {
		msg, err := stream.Receive()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
		result = append(result, msg.GetData()...)
	}

	return result, nil
}

func accessFromResponse(access *tenancyv1.AccessObject) (*tenancyv1.AccessObject, error) {
	if access == nil {
		return nil, fmt.Errorf("partition service returned empty access object")
	}

	return access, nil
}

// getOrCreateTenancyAccess resolves a tenancy access object for the given profile/client.
// If no access exists, it creates one via the partition service.
func (h *AuthServer) getOrCreateTenancyAccessByPartitionID(ctx context.Context, partition *tenancyv1.PartitionObject, profileID string) (*tenancyv1.AccessObject, error) {
	if partition == nil || partition.GetId() == "" {
		return nil, fmt.Errorf("partition is required")
	}

	access, err := h.getTenancyAccessByPartitionID(ctx, partition.GetId(), profileID)
	if err == nil {
		return access, nil
	}
	if !frame.ErrorIsNotFound(err) {
		return nil, fmt.Errorf("failed to resolve access from partition service: %w", err)
	}

	if !partitionAllowsAutoAccess(partition) {
		// Before denying, check if the user has access to any child partitions.
		// This enables the "select your workspace" flow when a user logs in
		// at root but has access to specific organisations/branches.
		var accessiblePartitions []*tenancyv1.AccessObject
		if h.partitionCli != nil {
			accesses, listErr := h.listTenancyAccessByProfileID(ctx, profileID)
			if listErr == nil && len(accesses) > 0 {
				accessiblePartitions, _ = h.filterAccessibleChildPartitions(ctx, partition.GetId(), accesses)
			}
		}

		return nil, &accessInstructionsRedirectError{
			URI:                  partitionAccessRequestURI(partition),
			LoginEventID:         loginEventIDFromContext(ctx),
			PartitionName:        partition.GetName(),
			SupportContacts:      partitionSupportContacts(partition),
			AccessiblePartitions: accessiblePartitions,
		}
	}

	return h.createTenancyAccessByPartitionID(ctx, partition.GetId(), profileID)
}

// workspaceSelectionRequired returns a redirect to the workspace selector when
// the client's partition is a workspace-selector onboarding container and the
// profile already has a business or branch workspace in that tenant. With no
// workspace yet (or a selected workspace already on the event) it returns nil,
// so a first-time user receives the container's normal onboarding token.
func (h *AuthServer) workspaceSelectionRequired(
	ctx context.Context,
	loginEvent *models.LoginEvent,
	clientID string,
	profileID string,
) (*accessInstructionsRedirectError, error) {
	if loginEvent == nil || selectedPartitionIDFromLoginEvent(loginEvent) != "" {
		return nil, nil
	}
	requested, err := h.resolvePartitionByClientID(ctx, clientID)
	if err != nil || !partitionUsesWorkspaceSelector(requested) {
		return nil, nil //nolint:nilerr // unresolved partition falls through to existing handling
	}
	workspaces, err := h.selectablePartitions(ctx, requested, profileID)
	if err != nil || len(workspaces) == 0 {
		return nil, err
	}
	return &accessInstructionsRedirectError{
		LoginEventID:         loginEvent.GetID(),
		PartitionName:        requested.GetName(),
		SupportContacts:      partitionSupportContacts(requested),
		AccessiblePartitions: workspaces,
	}, nil
}

// recoverLoginEventTenancyAccess applies the login event's existing or
// partition-stub tenancy when access resolution fails, except for an access
// redirect (which must reach the workspace selector / access help page).
func (h *AuthServer) recoverLoginEventTenancyAccess(
	ctx context.Context,
	log *util.LogEntry,
	loginEvent *models.LoginEvent,
	partitionObj *tenancyv1.PartitionObject,
	accessErr error,
) (*models.LoginEvent, bool) {
	var redirectErr *accessInstructionsRedirectError
	if errors.As(accessErr, &redirectErr) {
		return nil, false
	}
	// When tenancy ReBAC blocks access APIs but the login event already
	// has a valid tenant/partition pair (e.g. from Hydra client metadata),
	// continue with that pair so OAuth consent can still mint tokens.
	if ValidTenancyPair(loginEvent.GetTenantID(), loginEvent.GetPartitionID()) {
		log.WithError(accessErr).Warn("tenancy access resolve/create failed; continuing with login event tenancy pair")
		return loginEvent, true
	}
	if !ValidTenancyPair(partitionObj.GetTenantId(), partitionObj.GetId()) {
		return nil, false
	}
	log.WithError(accessErr).Warn("tenancy access resolve/create failed; applying partition stub tenancy to login event")
	loginEvent.TenantID = partitionObj.GetTenantId()
	loginEvent.PartitionID = partitionObj.GetId()
	if cacheErr := h.setLoginEventToCache(ctx, loginEvent); cacheErr != nil {
		log.WithError(cacheErr).Debug("failed to cache login event after tenancy stub apply")
	}
	return loginEvent, true
}

// ensureLoginEventTenancyAccess guarantees that login_event has tenant/partition/access context.
// It persists any missing values so downstream token issuance remains auditable.
func (h *AuthServer) ensureLoginEventTenancyAccess(
	ctx context.Context,
	loginEvent *models.LoginEvent,
	clientID string,
	profileID string,
) (*models.LoginEvent, error) {
	if loginEvent == nil {
		return nil, fmt.Errorf("login event is required")
	}
	if clientID == "" {
		return nil, fmt.Errorf("client_id is required")
	}
	if profileID == "" {
		return nil, fmt.Errorf("profile_id is required")
	}

	ctx = withLoginEventID(ctx, loginEvent.GetID())
	log := util.Log(ctx).WithField("login_event_id", loginEvent.GetID())

	if redirect, wsErr := h.workspaceSelectionRequired(ctx, loginEvent, clientID, profileID); wsErr != nil {
		return nil, fmt.Errorf("resolve selectable workspaces: %w", wsErr)
	} else if redirect != nil {
		return nil, redirect
	}

	// Resolve OAuth ownership before using partition_id for access operations.
	partitionObj, err := h.resolveEffectivePartitionForLoginEvent(ctx, loginEvent, clientID, profileID)
	if err != nil {
		return nil, fmt.Errorf("resolve OAuth client partition: %w", err)
	}
	if partitionObj.GetId() == "" {
		return nil, errors.New("resolved OAuth client partition has no id")
	}

	accessObj, err := h.getOrCreateTenancyAccessByPartitionID(ctx, partitionObj, profileID)
	if err != nil {
		recovered, ok := h.recoverLoginEventTenancyAccess(ctx, log, loginEvent, partitionObj, err)
		if !ok {
			return nil, err
		}
		return recovered, nil
	}

	accessPartition := accessObj.GetPartition()
	if accessPartition == nil {
		return nil, fmt.Errorf("partition service returned access without partition")
	}
	if accessObj.GetId() == "" {
		return nil, fmt.Errorf("partition service returned access without id")
	}
	if accessPartition.GetId() == "" || accessPartition.GetTenantId() == "" {
		return nil, fmt.Errorf("partition service returned incomplete partition context")
	}

	changed := make(map[string]struct{}, 6)
	if loginEvent.ClientID != clientID {
		loginEvent.ClientID = clientID
		changed["client_id"] = struct{}{}
	}

	if loginEvent.ProfileID == "" {
		loginEvent.ProfileID = profileID
		changed["profile_id"] = struct{}{}
	} else if loginEvent.ProfileID != profileID {
		return nil, fmt.Errorf("login event profile mismatch")
	}

	if loginEvent.AccessID != accessObj.GetId() {
		loginEvent.AccessID = accessObj.GetId()
		changed["access_id"] = struct{}{}
	}
	// Tenant and partition are always updated as a pair so login events never
	// hold a split tenancy context after access resolution.
	if loginEvent.PartitionID != accessPartition.GetId() || loginEvent.TenantID != accessPartition.GetTenantId() {
		loginEvent.PartitionID = accessPartition.GetId()
		loginEvent.TenantID = accessPartition.GetTenantId()
		changed["partition_id"] = struct{}{}
		changed["tenant_id"] = struct{}{}
	}

	if len(changed) == 0 {
		return loginEvent, nil
	}

	fields := make([]string, 0, len(changed))
	for field := range changed {
		fields = append(fields, field)
	}
	if _, err = h.loginEventRepo.Update(ctx, loginEvent, fields...); err != nil {
		return nil, fmt.Errorf("failed to persist login event tenancy context: %w", err)
	}

	if cacheErr := h.setLoginEventToCache(ctx, loginEvent); cacheErr != nil {
		log.WithError(cacheErr).Debug("failed to cache login event after tenancy access update")
	}

	return loginEvent, nil
}
