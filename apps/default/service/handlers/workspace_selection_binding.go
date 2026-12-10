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
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/antinvestor/service-authentication/apps/default/service/models"
	"github.com/antinvestor/service-authentication/apps/default/utils"
	"github.com/pitabwire/util"
)

// loginChallengeLifetime matches Hydra's ttl.login_consent_request
// (deployment.manifests domains/identity/hydra/release.yaml). A login event
// older than its challenge cannot resume a login through the selector.
const loginChallengeLifetime = time.Hour

// errWorkspaceSelectionRefused is returned when a workspace selection request
// does not belong to the login flow and browser that created the login event.
var errWorkspaceSelectionRefused = errors.New("workspace selection refused")

// verifyWorkspaceSelectionBinding checks that the login event behind a
// workspace selector request belongs to this request: same browser
// login-storage session, same login challenge, not consumed and not expired.
// The selector is unauthenticated, and a login event id is the session_id
// claim of every access token, so the id alone proves nothing.
func verifyWorkspaceSelectionBinding(
	ctx context.Context,
	loginEvent *models.LoginEvent,
	submittedChallenge string,
	now time.Time,
) error {
	reason := ""
	browserSession := utils.SessionIDFromContext(ctx)
	switch {
	case loginEvent.SessionID == "" || browserSession == "":
		reason = "no_browser_binding"
	case !constantTimeEqual(loginEvent.SessionID, browserSession):
		reason = "browser_session_mismatch"
	case loginEvent.LoginChallengeID == "" && submittedChallenge != "":
		reason = "login_challenge_mismatch"
	case submittedChallenge != "" && !constantTimeEqual(submittedChallenge, loginEvent.LoginChallengeID):
		reason = "login_challenge_mismatch"
	case loginEvent.WorkspaceSelectedAt != nil:
		reason = "already_consumed"
	case now.Sub(loginEvent.CreatedAt) > loginChallengeLifetime:
		reason = "expired"
	}
	if reason == "" {
		return nil
	}

	util.Log(ctx).WithFields(map[string]any{
		"login_event_id":      loginEvent.GetID(),
		"login_challenge_ref": challengeRef(submittedChallenge),
		"reason":              reason,
	}).Warn("workspace selection refused")
	return errWorkspaceSelectionRefused
}

// claimWorkspaceSelection consumes the login event so the selection resumes
// login at most once; a concurrent or replayed request loses the claim.
func (h *AuthServer) claimWorkspaceSelection(ctx context.Context, loginEvent *models.LoginEvent, now time.Time) error {
	claimed, err := h.loginEventRepo.ClaimWorkspaceSelection(ctx, loginEvent.GetID(), now)
	if err != nil {
		return fmt.Errorf("consume login event for workspace selection: %w", err)
	}
	if !claimed {
		util.Log(ctx).WithFields(map[string]any{
			"login_event_id": loginEvent.GetID(),
			"reason":         "already_consumed",
		}).Warn("workspace selection refused")
		return errWorkspaceSelectionRefused
	}
	loginEvent.WorkspaceSelectedAt = &now
	return nil
}

// writeWorkspaceSelectionRefused answers a refused selection without saying
// which check failed.
func writeWorkspaceSelectionRefused(rw http.ResponseWriter) {
	http.Error(rw, "This sign-in link is no longer valid. Please start signing in again.", http.StatusForbidden)
}

func constantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// challengeRef is a non-reversible reference to a login challenge for logs.
func challengeRef(challenge string) string {
	challenge = strings.TrimSpace(challenge)
	if challenge == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(challenge))
	return hex.EncodeToString(sum[:8])
}
