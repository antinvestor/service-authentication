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
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/pitabwire/util"

	"github.com/antinvestor/service-authentication/apps/default/service/hydra"
	"github.com/antinvestor/service-authentication/apps/default/service/models"
	"github.com/antinvestor/service-authentication/apps/default/utils"
)

type fedcmCompleteLoginRequest struct {
	IDToken string `json:"id_token"`
}

type fedcmCompleteLoginResponse struct {
	RedirectURL string `json:"redirect_url"`
}

// FedCMCompleteLogin accepts a FedCM id_token produced on the /s/login page's
// probe and, if valid and matching the active login_challenge, accepts the
// challenge against Hydra and returns the redirect URL the page should follow.
func (h *AuthServer) FedCMCompleteLogin(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	log := util.Log(ctx)

	loginEventID := r.PathValue("loginEventId")
	if loginEventID == "" {
		return writeFedCMError(w, http.StatusBadRequest, "invalid_request")
	}

	var body fedcmCompleteLoginRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		return writeFedCMError(w, http.StatusBadRequest, "invalid_request")
	}
	if body.IDToken == "" {
		return writeFedCMError(w, http.StatusBadRequest, "invalid_request")
	}

	ev, err := h.getLoginEventFromCache(ctx, loginEventID)
	if err != nil || ev == nil {
		return h.refuseFedCMComplete(ctx, w, loginEventID, "", "unknown_login_event")
	}

	// The id_token must come from our own /fedcm/id-assertion called by our
	// own login page, for this login event's OAuth client, posted from the
	// browser that opened the login page, and only once. The freshness stash
	// alone binds none of that: any registered client origin can obtain a
	// user's id_token for its own client.
	tokenRef, reason := h.fedcmCompleteBindingRefusal(ctx, ev, body.IDToken)
	if reason != "" {
		return h.refuseFedCMComplete(ctx, w, loginEventID, ev.ClientID, reason)
	}

	// Only a bound caller learns that re-authentication was requested; the
	// FedCM sign-in rests on the IdP session cookie alone and never answers it.
	// Nothing is claimed yet, so the login can still be completed another way.
	if reauth, _ := ev.Properties[loginEventPropertyReauthRequested].(bool); reauth {
		log.WithField("login_event_id", loginEventID).Info("fedcm-complete: refused, re-authentication was requested")
		return writeFedCMError(w, http.StatusForbidden, "login_required")
	}

	// Extract the subject without re-verifying Hydra's JWT signature; the
	// stash entry binds the token to our own recent issuance.
	subject, subjectErr := readIDTokenSubject(body.IDToken)
	if subjectErr != nil {
		return h.refuseFedCMComplete(ctx, w, loginEventID, ev.ClientID, "token_unreadable")
	}

	// Single use, failing closed: the login event and the id_token are claimed
	// together in the database (one completion per event, one event per
	// token) and the token's stash dropped BEFORE Hydra accepts the login. If the
	// accept then fails, the token and this login event stay spent and the
	// user starts a new login; a retry can never accept the same token twice.
	ev.ProfileID = subject
	claimed, claimErr := h.loginEventRepo.ClaimFedCMCompletion(ctx, ev, tokenRef, time.Now())
	if claimErr != nil {
		log.WithField("login_event_id", loginEventID).WithField("error_kind", fmt.Sprintf("%T", claimErr)).
			Error("fedcm-complete: could not claim login event")
		return writeFedCMError(w, http.StatusInternalServerError, "server_error")
	}
	if !claimed {
		return h.refuseFedCMComplete(ctx, w, loginEventID, ev.ClientID, "already_completed_or_token_used")
	}
	h.dropFedCMExchangeStash(ctx, tokenRef)

	// Never remember this login in Hydra: a remembered session would make
	// every later authorization in this browser skip the login for any client.
	params := &hydra.AcceptLoginRequestParams{
		LoginChallenge: ev.LoginChallengeID,
		SubjectID:      subject,
		Remember:       false,
		ExtendSession:  false,
	}

	redirectURL, err := h.defaultHydraCli.AcceptLoginRequest(ctx, params, nil, "fedcm", "fedcm")
	if err != nil {
		log.WithFields(map[string]any{
			"login_event_id": loginEventID,
			"error_kind":     hydraErrorKind(err),
		}).Error("fedcm-complete: AcceptLoginRequest failed")
		h.emitAnalyticsEvent(ctx, r, subject, evtFedCMSelfFailed, map[string]any{
			"login_event_id": loginEventID,
			"client_id":      ev.ClientID,
			"reason":         "accept_login_failed",
		})
		return writeFedCMError(w, http.StatusInternalServerError, "server_error")
	}

	h.emitLoginCompleted(ctx, r, subject, "self_fedcm", ev.ClientID)
	h.emitAnalyticsEvent(ctx, r, subject, evtFedCMSelfSuccess, map[string]any{
		"login_event_id": loginEventID,
		"client_id":      ev.ClientID,
	})

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	return json.NewEncoder(w).Encode(fedcmCompleteLoginResponse{RedirectURL: redirectURL})
}

// refuseFedCMComplete answers every refusal the same way and logs why. The
// id_token is never logged.
func (h *AuthServer) refuseFedCMComplete(
	ctx context.Context,
	w http.ResponseWriter,
	loginEventID string,
	clientID string,
	reason string,
) error {
	util.Log(ctx).WithFields(map[string]any{
		"login_event_id": loginEventID,
		"client_id":      clientID,
		"reason":         reason,
	}).Warn("fedcm-complete refused")
	return writeFedCMError(w, http.StatusUnauthorized, "invalid_token")
}

// fedcmCompleteBindingRefusal returns the id_token's stash reference, or why
// the token may not complete this login event. It consumes nothing, so a
// refused request cannot burn the legitimate browser's token.
func (h *AuthServer) fedcmCompleteBindingRefusal(
	ctx context.Context,
	ev *models.LoginEvent,
	idToken string,
) (string, string) {
	if h.cacheMan == nil {
		return "", "cache_unavailable"
	}
	sum := sha256.Sum256([]byte(idToken))
	tokenRef := hex.EncodeToString(sum[:])
	c, err := h.fedcmExchangeCache()
	if err != nil {
		return "", "cache_unavailable"
	}
	raw, ok, err := c.Get(ctx, fedcmExchangePrefix+tokenRef)
	if err != nil || !ok {
		return "", "token_not_fresh"
	}
	var stash struct {
		ClientID string `json:"client_id"`
		Origin   string `json:"origin"`
	}
	if json.Unmarshal([]byte(raw), &stash) != nil {
		return "", "token_stash_unreadable"
	}

	// 1. Origin: only a token our own login page received may complete a
	// login here. A token minted for a relying party's page belongs to it.
	if !h.isIdPOrigin(stash.Origin) {
		return "", "token_origin_not_idp"
	}
	// 2. Client: the token was issued for this login event's OAuth client.
	if stash.ClientID == "" {
		return "", "token_client_unknown"
	}
	if !constantTimeEqual(stash.ClientID, ev.ClientID) {
		return "", "token_client_mismatch"
	}
	// 3. Browser: the login event belongs to the browser posting it.
	browserSession := utils.SessionIDFromContext(ctx)
	if ev.SessionID == "" || browserSession == "" {
		return "", "no_browser_binding"
	}
	if !constantTimeEqual(ev.SessionID, browserSession) {
		return "", "browser_session_mismatch"
	}
	if strings.TrimSpace(ev.LoginChallengeID) == "" {
		return "", "no_login_challenge"
	}
	if ev.FedCMCompletedAt != nil {
		return "", "already_completed"
	}
	return tokenRef, ""
}

// isIdPOrigin reports whether origin is this IdP's own public origin.
func (h *AuthServer) isIdPOrigin(origin string) bool {
	if h.config == nil {
		return false
	}
	idp := strings.TrimRight(strings.TrimSpace(h.config.FedCMPublicOrigin), "/")
	origin = strings.TrimRight(strings.TrimSpace(origin), "/")
	return idp != "" && origin != "" && strings.EqualFold(idp, origin)
}

// dropFedCMExchangeStash removes a used id_token's stash so neither another
// completion nor /fedcm/token-exchange can redeem it.
func (h *AuthServer) dropFedCMExchangeStash(ctx context.Context, tokenRef string) {
	c, err := h.fedcmExchangeCache()
	if err != nil {
		return
	}
	if delErr := c.Delete(ctx, fedcmExchangePrefix+tokenRef); delErr != nil {
		util.Log(ctx).WithField("error_kind", fmt.Sprintf("%T", delErr)).
			Warn("fedcm-complete: could not drop the used exchange stash")
	}
}

// hydraErrorKind describes a Hydra client error without its URL, which can
// carry the login challenge.
func hydraErrorKind(err error) string {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return fmt.Sprintf("url.Error op=%s cause=%T timeout=%t", urlErr.Op, urlErr.Err, urlErr.Timeout())
	}
	return fmt.Sprintf("%T", err)
}

// readIDTokenSubject decodes the middle segment of a JWT and returns its
// `sub` claim. It does NOT verify the signature; callers must have already
// confirmed the token's provenance through another mechanism.
func readIDTokenSubject(idToken string) (string, error) {
	parts := strings.Split(idToken, ".")
	if len(parts) < 2 {
		return "", fmt.Errorf("id_token is not a JWT")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", fmt.Errorf("decode JWT payload: %w", err)
	}
	var claims struct {
		Sub string `json:"sub"`
	}
	if err := json.Unmarshal(raw, &claims); err != nil {
		return "", fmt.Errorf("unmarshal JWT claims: %w", err)
	}
	if claims.Sub == "" {
		return "", fmt.Errorf("JWT missing sub claim")
	}
	return claims.Sub, nil
}
