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
	"fmt"
	"net/http"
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
		return writeFedCMError(w, http.StatusBadRequest, "invalid_request")
	}

	// The id_token must come from our own /fedcm/id-assertion, for this login
	// event's OAuth client, posted from the browser that opened the login
	// page, and only once. The freshness stash alone binds none of that: any
	// registered client origin can obtain a user's id_token.
	if reason := h.fedcmCompleteBindingRefusal(ctx, ev, body.IDToken); reason != "" {
		log.WithFields(map[string]any{
			"login_event_id": loginEventID,
			"client_id":      ev.ClientID,
			"reason":         reason,
		}).Warn("fedcm-complete refused")
		return writeFedCMError(w, http.StatusUnauthorized, "invalid_token")
	}

	// Extract the subject without re-verifying Hydra's JWT signature; the
	// claimed stash entry binds the token to our own recent issuance.
	subject, claimErr := readIDTokenSubject(body.IDToken)
	if claimErr != nil {
		return writeFedCMError(w, http.StatusUnauthorized, "invalid_token")
	}

	params := &hydra.AcceptLoginRequestParams{
		LoginChallenge:   ev.LoginChallengeID,
		SubjectID:        subject,
		Remember:         h.config.SessionRememberDuration > 0,
		RememberDuration: h.config.SessionRememberDuration,
	}

	redirectURL, err := h.defaultHydraCli.AcceptLoginRequest(ctx, params, nil, "fedcm", "fedcm")
	if err != nil {
		log.WithError(err).Error("fedcm-complete: AcceptLoginRequest failed")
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

// fedcmCompleteClaimTTL outlives the 60s id-assertion stash, so a claimed
// token stays spent for as long as it could otherwise be presented.
const fedcmCompleteClaimTTL = 5 * time.Minute

const fedcmCompleteClaimPrefix = "auth_fedcm_complete_used_"

// fedcmCompleteBindingRefusal returns why the id_token may not complete this
// login event, or "" once it has claimed the token for this single use. The
// checks that do not consume anything run first, so a refused request cannot
// burn the legitimate browser's token.
func (h *AuthServer) fedcmCompleteBindingRefusal(ctx context.Context, ev *models.LoginEvent, idToken string) string {
	browserSession := utils.SessionIDFromContext(ctx)
	if ev.SessionID == "" || browserSession == "" {
		return "no_browser_binding"
	}
	if !constantTimeEqual(ev.SessionID, browserSession) {
		return "browser_session_mismatch"
	}
	if strings.TrimSpace(ev.LoginChallengeID) == "" {
		return "no_login_challenge"
	}

	if h.cacheMan == nil {
		return "cache_unavailable"
	}
	sum := sha256.Sum256([]byte(idToken))
	tokenRef := hex.EncodeToString(sum[:])
	c, err := h.fedcmExchangeCache()
	if err != nil {
		return "cache_unavailable"
	}
	raw, ok, err := c.Get(ctx, fedcmExchangePrefix+tokenRef)
	if err != nil || !ok {
		return "token_not_fresh"
	}
	var stash struct {
		ClientID string `json:"client_id"`
	}
	if json.Unmarshal([]byte(raw), &stash) != nil || stash.ClientID == "" {
		return "token_client_unknown"
	}
	if !constantTimeEqual(stash.ClientID, ev.ClientID) {
		return "token_client_mismatch"
	}

	claimed, err := h.claimFedCMCompleteToken(ctx, tokenRef)
	if err != nil {
		return "cache_unavailable"
	}
	if !claimed {
		return "token_already_used"
	}
	// Spent here; token-exchange may not redeem it afterwards either.
	if delErr := c.Delete(ctx, fedcmExchangePrefix+tokenRef); delErr != nil {
		util.Log(ctx).WithError(delErr).Warn("fedcm-complete: could not drop claimed exchange stash")
	}
	return ""
}

// claimFedCMCompleteToken atomically marks the id_token used. Increment is
// atomic on every cache backend, so only the first caller sees 1.
func (h *AuthServer) claimFedCMCompleteToken(ctx context.Context, tokenRef string) (bool, error) {
	cacheName := "defaultCache"
	if h.config != nil && strings.TrimSpace(h.config.CacheName) != "" {
		cacheName = h.config.CacheName
	}
	rCache, ok := h.cacheMan.GetRawCache(cacheName)
	if !ok {
		return false, errFedCMCacheUnavailable
	}
	key := fedcmCompleteClaimPrefix + tokenRef
	n, err := rCache.Increment(ctx, key, 1)
	if err != nil {
		return false, fmt.Errorf("claim fedcm id_token: %w", err)
	}
	if n != 1 {
		return false, nil
	}
	if expErr := rCache.Expire(ctx, key, fedcmCompleteClaimTTL); expErr != nil {
		util.Log(ctx).WithError(expErr).Warn("fedcm-complete: could not expire claim marker")
	}
	return true, nil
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
