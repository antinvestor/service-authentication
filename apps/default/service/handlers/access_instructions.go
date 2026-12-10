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
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	tenancyv1 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v1"
	"github.com/antinvestor/service-authentication/apps/default/service/hydra"
	"github.com/antinvestor/service-authentication/apps/default/service/models"
	"github.com/pitabwire/util"
)

const accessInstructionsPath = "/s/access/help"

type accessSupportContact struct {
	Label string
	Value string
	Href  template.URL
}

func buildAccessInstructionsPageURL(req *http.Request, redirectErr *accessInstructionsRedirectError) string {
	// If the user has accessible partitions, redirect to the workspace selector
	// instead of the support page.
	if redirectErr != nil && len(redirectErr.AccessiblePartitions) > 0 && strings.TrimSpace(redirectErr.LoginEventID) != "" {
		return buildWorkspaceSelectorURL(req, redirectErr)
	}

	query := make(url.Values)
	if req != nil {
		if uiLocales := strings.TrimSpace(req.URL.Query().Get("ui_locales")); uiLocales != "" {
			query.Set("ui_locales", uiLocales)
		}
	}

	if redirectErr != nil {
		if partitionName := strings.TrimSpace(redirectErr.PartitionName); partitionName != "" {
			query.Set("partition_name", partitionName)
		}
		if len(redirectErr.SupportContacts) > 0 {
			contactsData, err := json.Marshal(redirectErr.SupportContacts)
			if err == nil {
				query.Set("support_contacts", string(contactsData))
			}
		}
	}

	if encodedQuery := query.Encode(); encodedQuery != "" {
		return fmt.Sprintf("%s?%s", accessInstructionsPath, encodedQuery)
	}

	return accessInstructionsPath
}

const workspaceSelectorPath = "/s/access/workspace"

type workspaceEntry struct {
	Name        string
	Initial     string
	PartitionID string
	IsCurrent   bool
}

func buildWorkspaceSelectorURL(req *http.Request, redirectErr *accessInstructionsRedirectError) string {
	query := make(url.Values)
	if req != nil {
		if uiLocales := strings.TrimSpace(req.URL.Query().Get("ui_locales")); uiLocales != "" {
			query.Set("ui_locales", uiLocales)
		}
		if loginChallenge := strings.TrimSpace(req.URL.Query().Get("login_challenge")); loginChallenge != "" {
			query.Set("login_challenge", loginChallenge)
		}
		if consentChallenge := strings.TrimSpace(req.URL.Query().Get("consent_challenge")); consentChallenge != "" {
			query.Set("consent_challenge", consentChallenge)
		}
	}
	if redirectErr != nil && strings.TrimSpace(redirectErr.LoginEventID) != "" {
		query.Set("login_event_id", strings.TrimSpace(redirectErr.LoginEventID))
	}

	if encodedQuery := query.Encode(); encodedQuery != "" {
		return fmt.Sprintf("%s?%s", workspaceSelectorPath, encodedQuery)
	}

	return workspaceSelectorPath
}

func workspaceEntryFromAccess(access *tenancyv1.AccessObject, requestedPartitionID string) workspaceEntry {
	partition := access.GetPartition()
	name := strings.TrimSpace(partition.GetName())
	if name == "" {
		name = partition.GetId()
	}

	initial := "W"
	if name != "" {
		initial = strings.ToUpper(name[:1])
	}

	return workspaceEntry{
		Name:        name,
		Initial:     initial,
		PartitionID: partition.GetId(),
		IsCurrent:   partition.GetId() == requestedPartitionID,
	}
}

func (h *AuthServer) workspaceSelectionOptions(
	ctx context.Context,
	loginEvent *models.LoginEvent,
) ([]workspaceEntry, *tenancyv1.PartitionObject, error) {
	if loginEvent == nil {
		return nil, nil, fmt.Errorf("login event is required")
	}
	if loginEvent.ClientID == "" {
		return nil, nil, fmt.Errorf("login event client_id is required")
	}
	if loginEvent.ProfileID == "" {
		return nil, nil, fmt.Errorf("login event profile_id is required")
	}

	requestedPartition, err := h.resolvePartitionByClientID(ctx, loginEvent.ClientID)
	if err != nil {
		return nil, nil, err
	}

	accesses, err := h.listTenancyAccessByProfileID(ctx, loginEvent.ProfileID)
	if err != nil {
		return nil, requestedPartition, err
	}

	accessibleChildren, err := h.filterAccessibleChildPartitions(ctx, requestedPartition.GetId(), accesses)
	if err != nil {
		return nil, requestedPartition, err
	}

	workspaces := make([]workspaceEntry, 0, len(accessibleChildren))
	for _, access := range accessibleChildren {
		if access == nil || access.GetPartition() == nil {
			continue
		}
		workspaces = append(workspaces, workspaceEntryFromAccess(access, requestedPartition.GetId()))
	}

	// Surface the current workspace first so users can pick it directly.
	slices.SortStableFunc(workspaces, func(a, b workspaceEntry) int {
		if a.IsCurrent && !b.IsCurrent {
			return -1
		}
		if !a.IsCurrent && b.IsCurrent {
			return 1
		}
		return 0
	})

	return workspaces, requestedPartition, nil
}

func (h *AuthServer) renderWorkspaceSelectorPage(
	rw http.ResponseWriter,
	req *http.Request,
	loginEvent *models.LoginEvent,
	workspaces []workspaceEntry,
	requestedPartition *tenancyv1.PartitionObject,
	errorMsg string,
) error {
	payload := h.initTemplatePayloadWithI18n(req.Context(), req)
	payload["LoginEventID"] = loginEvent.GetID()
	payload["LoginChallengeID"] = strings.TrimSpace(req.FormValue("login_challenge"))
	payload["ConsentChallengeID"] = strings.TrimSpace(req.FormValue("consent_challenge"))
	payload["Workspaces"] = workspaces
	payload["HasWorkspaces"] = len(workspaces) > 0
	payload["Error"] = errorMsg
	if requestedPartition != nil {
		payload["PartitionName"] = requestedPartition.GetName()
		payload["SupportContacts"] = accessSupportContactsFromMap(partitionSupportContacts(requestedPartition))
	}

	rw.Header().Set("Content-Type", "text/html")
	rw.WriteHeader(http.StatusOK)
	return workspaceSelectorTmpl.Execute(rw, payload)
}

func (h *AuthServer) WorkspaceSelectorEndpoint(rw http.ResponseWriter, req *http.Request) error {
	loginEventID := strings.TrimSpace(req.FormValue("login_event_id"))
	if loginEventID == "" {
		return fmt.Errorf("login_event_id is required")
	}

	loginEvent, err := h.loginEventRepo.GetByID(req.Context(), loginEventID)
	if err != nil {
		return fmt.Errorf("failed to load login event for workspace selection: %w", err)
	}
	if loginEvent == nil {
		writeWorkspaceSelectionRefused(rw)
		return nil
	}
	submittedChallenge := strings.TrimSpace(req.FormValue("login_challenge"))
	if verifyWorkspaceSelectionBinding(req.Context(), loginEvent, submittedChallenge, time.Now()) != nil {
		writeWorkspaceSelectionRefused(rw)
		return nil
	}

	workspaces, requestedPartition, err := h.workspaceSelectionOptions(req.Context(), loginEvent)
	if err != nil {
		return fmt.Errorf("failed to resolve workspace options: %w", err)
	}

	return h.renderWorkspaceSelectorPage(rw, req, loginEvent, workspaces, requestedPartition, "")
}

func (h *AuthServer) WorkspaceSelectorSubmitEndpoint(rw http.ResponseWriter, req *http.Request) error {
	loginEventID := strings.TrimSpace(req.FormValue("login_event_id"))
	if loginEventID == "" {
		return fmt.Errorf("login_event_id is required")
	}

	loginEvent, err := h.loginEventRepo.GetByID(req.Context(), loginEventID)
	if err != nil {
		return fmt.Errorf("failed to load login event for workspace submission: %w", err)
	}
	if loginEvent == nil {
		writeWorkspaceSelectionRefused(rw)
		return nil
	}
	submittedChallenge := strings.TrimSpace(req.FormValue("login_challenge"))
	if verifyWorkspaceSelectionBinding(req.Context(), loginEvent, submittedChallenge, time.Now()) != nil {
		writeWorkspaceSelectionRefused(rw)
		return nil
	}

	workspaces, requestedPartition, err := h.workspaceSelectionOptions(req.Context(), loginEvent)
	if err != nil {
		return fmt.Errorf("failed to resolve workspace options: %w", err)
	}

	selectedPartitionID := strings.TrimSpace(req.FormValue("partition_id"))
	if selectedPartitionID == "" {
		return h.renderWorkspaceSelectorPage(rw, req, loginEvent, workspaces, requestedPartition, "Select a workspace to continue.")
	}

	selectedAllowed := false
	for _, workspace := range workspaces {
		if workspace.PartitionID == selectedPartitionID {
			selectedAllowed = true
			break
		}
	}
	if !selectedAllowed {
		return h.renderWorkspaceSelectorPage(rw, req, loginEvent, workspaces, requestedPartition, "The selected workspace is no longer available.")
	}

	// Judged before the claim: the claim itself marks the event consumed.
	now := time.Now()
	freshACR, resumeIsFresh := resumeFreshACR(req.Context(), loginEvent, submittedChallenge, now)

	if claimErr := h.claimWorkspaceSelection(req.Context(), loginEvent, now); claimErr != nil {
		if errors.Is(claimErr, errWorkspaceSelectionRefused) {
			writeWorkspaceSelectionRefused(rw)
			return nil
		}
		return claimErr
	}

	setSelectedPartitionID(loginEvent, selectedPartitionID)
	_, updateErr := h.loginEventRepo.Update(req.Context(), loginEvent, "properties")
	if updateErr != nil {
		return fmt.Errorf("failed to persist workspace selection: %w", updateErr)
	}
	if cacheErr := h.setLoginEventToCache(req.Context(), loginEvent); cacheErr != nil {
		util.Log(req.Context()).WithError(cacheErr).Debug("failed to cache workspace selection")
	}

	loginEvent, err = h.ensureLoginEventTenancyAccess(req.Context(), loginEvent, loginEvent.ClientID, loginEvent.ProfileID)
	if err != nil {
		return err
	}

	if consentChallenge := strings.TrimSpace(req.FormValue("consent_challenge")); consentChallenge != "" {
		http.Redirect(rw, req, "/s/consent?consent_challenge="+url.QueryEscape(consentChallenge), http.StatusSeeOther)
		return nil
	}

	// Always the event's own challenge: the submitted one was verified equal
	// to it, and an event can only resume the login that created it.
	loginChallenge := strings.TrimSpace(loginEvent.LoginChallengeID)
	if loginChallenge == "" {
		return fmt.Errorf("login_challenge is required to resume login")
	}

	acr := resumeLoginACR(loginEvent)
	if resumeIsFresh {
		acr = freshACR
	}

	params := &hydra.AcceptLoginRequestParams{
		LoginChallenge:   loginChallenge,
		SubjectID:        loginEvent.ProfileID,
		SessionID:        loginEvent.GetID(),
		ExtendSession:    true,
		Remember:         true,
		RememberDuration: h.config.SessionRememberDuration,
	}

	loginContext := map[string]any{
		"login_event_id": loginEvent.GetID(),
	}

	redirectURL, err := h.defaultHydraCli.AcceptLoginRequest(req.Context(), params, loginContext, acr, loginEvent.ContactID)
	if err != nil {
		return fmt.Errorf("failed to resume login after workspace selection: %w", err)
	}

	http.Redirect(rw, req, redirectURL, http.StatusSeeOther)
	return nil
}

func (h *AuthServer) AccessInstructionsEndpoint(rw http.ResponseWriter, req *http.Request) error {
	payload := h.initTemplatePayloadWithI18n(req.Context(), req)
	payload["PartitionName"] = strings.TrimSpace(req.FormValue("partition_name"))
	payload["SupportContacts"] = accessSupportContactsFromQuery(req.FormValue("support_contacts"))

	rw.Header().Set("Content-Type", "text/html")
	rw.WriteHeader(http.StatusOK)
	return accessInstructionsTmpl.Execute(rw, payload)
}

func accessSupportContactsFromQuery(raw string) []accessSupportContact {
	if strings.TrimSpace(raw) == "" {
		return nil
	}

	stringContacts := make(map[string]string)
	if err := json.Unmarshal([]byte(raw), &stringContacts); err == nil {
		return accessSupportContactsFromMap(stringContacts)
	}

	genericContacts := make(map[string]any)
	if err := json.Unmarshal([]byte(raw), &genericContacts); err != nil {
		return nil
	}

	for key, value := range genericContacts {
		stringValue, ok := value.(string)
		if !ok {
			continue
		}
		stringValue = strings.TrimSpace(stringValue)
		if stringValue == "" {
			continue
		}
		stringContacts[key] = stringValue
	}

	return accessSupportContactsFromMap(stringContacts)
}

func accessSupportContactsFromMap(contacts map[string]string) []accessSupportContact {
	if len(contacts) == 0 {
		return nil
	}

	preferredKeys := []string{"msisdn", "phone", "whatsapp", "email"}
	keySet := make(map[string]struct{}, len(contacts))
	for key := range contacts {
		keySet[key] = struct{}{}
	}

	keys := make([]string, 0, len(contacts))
	for _, key := range preferredKeys {
		if _, ok := keySet[key]; ok {
			keys = append(keys, key)
			delete(keySet, key)
		}
	}

	remainingKeys := make([]string, 0, len(keySet))
	for key := range keySet {
		remainingKeys = append(remainingKeys, key)
	}
	sort.Strings(remainingKeys)
	keys = append(keys, remainingKeys...)

	result := make([]accessSupportContact, 0, len(keys))
	for _, key := range keys {
		value := strings.TrimSpace(contacts[key])
		if value == "" {
			continue
		}

		result = append(result, accessSupportContact{
			Label: supportContactLabel(key),
			Value: value,
			Href:  supportContactHref(key, value),
		})
	}

	return result
}

func supportContactLabel(key string) string {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "msisdn", "phone":
		return "Phone"
	case "whatsapp":
		return "WhatsApp"
	case "email", "support_email":
		return "Email"
	default:
		key = strings.ReplaceAll(strings.TrimSpace(key), "_", " ")
		key = strings.ReplaceAll(key, "-", " ")
		if key == "" {
			return "Contact"
		}
		return strings.ToUpper(key[:1]) + key[1:]
	}
}

func supportContactHref(key, value string) template.URL {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "email", "support_email":
		return template.URL("mailto:" + value)
	case "msisdn", "phone":
		replacer := strings.NewReplacer(" ", "", "-", "", "(", "", ")", "")
		return template.URL("tel:" + replacer.Replace(value))
	default:
		return ""
	}
}

// acrWorkspaceResume is the acr of a login resumed after workspace selection.
const acrWorkspaceResume = "workspace_select"

// resumeLoginACR is the acr a login resumed after workspace selection is
// accepted with. A resume is never a fresh login: Hydra stamps the resume's
// accept time as authenticated_at, but the person authenticated earlier (and
// the forwarded auth source is arbitrary), so the acr is never one that
// carries auth_time (see freshLoginACRs). It keeps what is useful to record:
// a provider login stays a provider login, unverified.
func resumeLoginACR(loginEvent *models.LoginEvent) string {
	if loginEvent == nil {
		return acrWorkspaceResume
	}
	if stored, _ := loginEvent.Properties[loginEventPropertyACR].(string); stored == acrProviderVerified ||
		stored == acrProviderUnverified {
		return acrProviderUnverified
	}
	acr := loginEventAuthSource(loginEvent)
	if acr == "" || freshLoginACRs[acr] || acr == string(models.LoginSourceDirect) {
		return acrWorkspaceResume
	}
	return acr
}

// resumeFreshnessWindow bounds how long after the credential a workspace
// resume may keep the login fresh: a fresh login left on the workspace
// screen must not grant freshness later.
const resumeFreshnessWindow = 300 * time.Second

// resumeFreshACR reports the fresh acr a workspace resume may keep: the
// original login's (2_factor for a verified code, provider_verified for a
// verified-fresh provider login), and only when all of these hold —
//  1. the submitted login challenge is the event's own;
//  2. the request comes from the browser login-storage session that created
//     the event;
//  3. the event has not been consumed (checks 1–3 and expiry are
//     verifyWorkspaceSelectionBinding's, with a challenge required);
//  4. the credential was presented no earlier than the login request, less
//     30 s of clock skew;
//  5. the resume comes within resumeFreshnessWindow of the credential.
//
// It must be called before the selection is claimed.
func resumeFreshACR(
	ctx context.Context, loginEvent *models.LoginEvent, submittedChallenge string, now time.Time,
) (string, bool) {
	if loginEvent == nil {
		return "", false
	}
	acr := originalFreshACR(loginEvent)
	if acr == "" || strings.TrimSpace(submittedChallenge) == "" {
		return "", false
	}
	if verifyWorkspaceSelectionBinding(ctx, loginEvent, submittedChallenge, now) != nil {
		return "", false
	}
	credentialAt, okCredential := propertyUnixSeconds(loginEvent.Properties[loginEventPropertyCredentialAt])
	requestedAt, okRequest := propertyUnixSeconds(loginEvent.Properties[loginEventPropertyRequestedAt])
	if !okCredential || !okRequest || credentialAt <= 0 {
		return "", false
	}
	credential := time.Unix(credentialAt, 0)
	if credential.Before(time.Unix(requestedAt, 0).Add(-providerAuthTimeSkew)) {
		return "", false
	}
	if now.After(credential.Add(resumeFreshnessWindow)) || credential.After(now.Add(providerAuthTimeSkew)) {
		return "", false
	}
	return acr, true
}

// originalFreshACR is the fresh acr the login behind an event was accepted
// with, or "" when it was not a fresh login.
func originalFreshACR(loginEvent *models.LoginEvent) string {
	if stored, _ := loginEvent.Properties[loginEventPropertyACR].(string); stored == acrProviderVerified {
		return acrProviderVerified
	}
	switch loginEventAuthSource(loginEvent) {
	case string(models.LoginSourceDirect):
		return acrCredential
	case "":
		if loginEvent.VerificationID != "" {
			return acrCredential
		}
	}
	return ""
}
