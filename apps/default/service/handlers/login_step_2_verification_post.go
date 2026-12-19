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
	"net/http"
	"strings"
	"time"

	profilev1 "buf.build/gen/go/antinvestor/profile/protocolbuffers/go/profile/v1"
	"github.com/antinvestor/service-authentication/apps/default/service/hydra"
	"github.com/antinvestor/service-authentication/apps/default/service/models"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/util"
	"google.golang.org/protobuf/types/known/structpb"
)

// Login submission error definitions
var (
	ErrLoginLocked                  = errors.New("login is locked")
	ErrVerificationAttemptsExceeded = errors.New("verification attempts exceeded")
	ErrVerificationCodeIncorrect    = errors.New("verification code is incorrect")
)

// VerificationEndpointSubmit handles the final login submission of verification results.
// This is called after the user has verified their contact via code.
//
// Outbound profile/Hydra/tenancy hops use each client's configured timeout so
// edge gateway kills the stream (~15s).
func (h *AuthServer) VerificationEndpointSubmit(rw http.ResponseWriter, req *http.Request) error {
	parent := req.Context()
	start := time.Now()
	log := util.Log(parent)

	// Step 1: Get loginEventID from URL path (primary) with form fallback
	loginEventID := req.PathValue(pathValueLoginEventID)
	if loginEventID == "" {
		// Fallback to form data for backwards compatibility
		if err := req.ParseForm(); err != nil {
			log.WithError(err).Error("failed to parse form data")
			return fmt.Errorf("failed to parse form: %w", err)
		}
		loginEventID = req.PostForm.Get("login_event_id")
	}

	if loginEventID == "" {
		log.Warn("login submission missing login_event_id")
		http.Redirect(rw, req, "/error?error=missing_login_event_id", http.StatusSeeOther)
		return nil
	}

	// Step 2: Parse remaining form data
	if err := req.ParseForm(); err != nil {
		log.WithError(err).Error("failed to parse form data")
		return fmt.Errorf("failed to parse form: %w", err)
	}

	// Debug: Log all form fields received
	log.WithFields(map[string]any{
		"form_keys":      getFormKeys(req.Form),
		"post_form_keys": getFormKeys(req.PostForm),
		"content_type":   req.Header.Get("Content-Type"),
		"method":         req.Method,
	}).Debug("form data received")

	profileName := req.PostForm.Get("profile_name")
	verificationCode := strings.TrimSpace(req.PostForm.Get("verification_code"))
	contactType := req.PostForm.Get("contact_type")

	log = log.WithField("login_event_id", loginEventID)
	log.WithFields(map[string]any{
		"code_length":        len(verificationCode),
		"profile_name_empty": profileName == "",
		"contact_type":       contactType,
	}).Debug("verification code received")

	// Step 3: Retrieve login event from database
	loginEvent, err := h.loginEventRepo.GetByID(parent, loginEventID)
	if err != nil {
		if data.ErrorIsNoRows(err) {
			log.Warn("login event not found")
			http.Redirect(rw, req, "/not-found", http.StatusSeeOther)
			return nil
		}
		log.WithError(err).Error("failed to retrieve login event")
		return err
	}

	// Step 3.5: Profile S2S uses service-bot JWT tenancy (Plane 1 service on home path).
	parent = serviceBotContext(parent)

	// Step 4: Verify the login credentials
	profileID, err := h.verifyProfileLogin(parent, loginEvent, verificationCode)
	if err != nil {
		log.WithError(err).Debug("login verification failed")
		h.showVerificationPage(rw, req, loginEventID, profileName, contactType, err.Error())
		return nil
	}

	// Step 5: Validate profile ID before proceeding
	if profileID == "" {
		log.Error("profile ID is empty after verification - cannot complete login")
		h.showVerificationPage(rw, req, loginEventID, profileName, contactType, "Login failed. Please try again.")
		return nil
	}

	// Step 5.1: Reject bot profiles from completing UI login (defence-in-depth).
	profileReq := &profilev1.GetByIdRequest{}
	profileReq.SetId(profileID)
	profileResp, profileErr := h.profileCli.GetById(parent, profileReq)
	if profileErr == nil && profileResp.GetData() != nil &&
		profileResp.GetData().GetType() == profilev1.ProfileType_BOT {
		log.WithField("profile_id", profileID).Warn("bot profile attempted UI login via verification")
		h.showVerificationPage(rw, req, loginEventID, profileName, contactType, "This account cannot log in through the web interface.")
		return nil
	}

	// Step 5.5: Ensure login event is bound to the authenticated profile and
	// record when the credential (the code) was presented: a workspace resume
	// may keep this login fresh only shortly after it.
	loginEvent.ProfileID = profileID
	if loginEvent.Properties == nil {
		loginEvent.Properties = data.JSONMap{}
	}
	loginEvent.Properties[loginEventPropertyCredentialAt] = time.Now().Unix()
	if _, err = h.loginEventRepo.Update(parent, loginEvent, "profile_id", "properties"); err != nil {
		log.WithError(err).Error("failed to update login event with profile_id")
		return err
	}

	// Access provisioning targets the OAuth client's partition — restore user tenancy.
	// Single child budget for the entire ensure* tree (not per-RPC 1s caps).
	parent = withUserLoginTenancy(parent, loginEvent)
	loginEvent, err = h.ensureLoginEventTenancyAccess(parent, loginEvent, loginEvent.ClientID, profileID)
	if err != nil {
		// Manual-approval / workspace-selection must bubble to redirectToErrorPage
		// so the user lands on access instructions (not a generic verify error).
		var accessRedirect *accessInstructionsRedirectError
		if errors.As(err, &accessRedirect) {
			return err
		}
		log.WithError(err).WithField("duration_ms", time.Since(start).Milliseconds()).
			Error("failed to ensure tenancy access for login event")
		// Prefer a retriable user-facing message over gateway stream closed.
		h.showVerificationPage(rw, req, loginEventID, profileName, contactType,
			"We could not complete sign-in. Please try again.")
		return nil
	}

	// Step 6: Update profile name if provided
	if profileName != "" {
		_, err = h.updateProfileName(parent, profileID, profileName)
		if err != nil {
			log.WithError(err).Error("failed to update profile name")
			return err
		}
	}

	// Step 7: Complete OAuth2 login flow
	params := &hydra.AcceptLoginRequestParams{
		LoginChallenge: loginEvent.LoginChallengeID,
		SubjectID:      profileID,
		SessionID:      loginEvent.ID,

		ExtendSession:    true,
		Remember:         true,
		RememberDuration: h.config.SessionRememberDuration,
	}

	loginContext := map[string]any{
		"login_event_id": loginEvent.GetID(),
	}

	redirectURL, err := h.defaultHydraCli.AcceptLoginRequest(parent, params, loginContext, "2_factor", loginEvent.ContactID)
	if err != nil {
		log.WithError(err).Error("hydra accept login request failed")
		return err
	}

	log.WithFields(map[string]any{
		"profile_id":  profileID,
		"duration_ms": time.Since(start).Milliseconds(),
	}).Info("login submission completed successfully")

	h.emitLoginCompleted(parent, req, profileID, "contact", loginEvent.ClientID)

	setLoginStatusLoggedIn(rw)
	http.Redirect(rw, req, redirectURL, http.StatusSeeOther)
	return nil
}

func (h *AuthServer) updateProfileName(parent context.Context, profileID string, profileName string) (*profilev1.ProfileObject, error) {

	props, _ := structpb.NewStruct(map[string]any{KeyProfileName: profileName})

	response, err := h.profileCli.Update(parent, &profilev1.UpdateRequest{
		Id:         profileID,
		Properties: props,
	})

	if err != nil {
		return nil, err
	}

	return response.GetData(), nil

}

// verifyProfileLogin verifies the login credentials and returns the profile ID.
// For direct logins, it validates the verification code. For provider logins, it returns immediately.
func (h *AuthServer) verifyProfileLogin(parent context.Context, event *models.LoginEvent, code string) (string, error) {
	log := util.Log(parent).WithFields(map[string]any{
		"login_event_id": event.GetID(),
		"login_id":       event.LoginID,
	})

	// Step 1: Get login record
	login, err := h.loginRepo.GetByID(parent, event.LoginID)
	if err != nil {
		log.WithError(err).Error("failed to retrieve login record")
		return "", fmt.Errorf("failed to get login: %w", err)
	}

	// Step 2: Check if login is locked
	if !login.Locked.IsZero() {
		log.WithField("locked_at", login.Locked).Warn("login is locked")
		return "", ErrLoginLocked
	}

	// Step 3: For provider logins (no verification ID on the event), skip code verification.
	// The verification ID is only set for direct (contact-based) login flows.
	if event.VerificationID == "" {
		log.WithField("source", login.Source).Debug("provider login - skipping verification")
		return login.ProfileID, nil
	}

	// Step 4: Verify the code for direct logins
	log.WithFields(map[string]any{
		"verification_id": event.VerificationID,
		"contact_id":      event.ContactID,
		"code_length":     len(code),
		"tenant_id":       event.TenantID,
		"partition_id":    event.PartitionID,
	}).Debug("checking verification code with profile service")

	resp, err := h.profileCli.CheckVerification(parent, &profilev1.CheckVerificationRequest{
		Id:   event.VerificationID,
		Code: code,
	})
	if err != nil {
		log.WithError(err).WithFields(map[string]any{
			"verification_id": event.VerificationID,
			"tenant_id":       event.TenantID,
			"partition_id":    event.PartitionID,
		}).Error("verification service call failed")
		return "", fmt.Errorf("verification failed: %w", err)
	}

	maxAttempts := h.config.AuthProviderContactLoginMaxVerificationAttempts
	if maxAttempts == 0 {
		maxAttempts = 3 // Default fallback
	}

	attempts := int(resp.GetCheckAttempts())
	if attempts > maxAttempts {
		log.WithFields(map[string]any{
			"attempts":     attempts,
			"max_attempts": maxAttempts,
		}).Warn("verification attempts exceeded")
		return "", ErrVerificationAttemptsExceeded
	}

	if !resp.GetSuccess() {
		log.WithFields(map[string]any{
			"attempts":        attempts,
			"verification_id": event.VerificationID,
			"response_id":     resp.GetId(),
		}).Warn("verification code incorrect - check if verification ID matches")
		return "", ErrVerificationCodeIncorrect
	}

	// Step 5: Create profile if needed (first-time login)
	if login.ProfileID == "" {
		log.Debug("creating profile for first-time login")
		properties, _ := structpb.NewStruct(map[string]any{"src": "direct"})

		results, createErr := h.profileCli.Create(parent, &profilev1.CreateRequest{
			Type:       profilev1.ProfileType_PERSON,
			Contact:    event.ContactID,
			Properties: properties,
		})
		if createErr != nil {
			log.WithError(createErr).Error("failed to create profile")
			return "", fmt.Errorf("failed to create profile: %w", createErr)
		}

		createdProfile := results.GetData()
		if createdProfile == nil || createdProfile.GetId() == "" {
			log.Error("profile service returned invalid profile after creation")
			return "", fmt.Errorf("profile creation returned invalid response")
		}
		// The contact may already belong to a profile it may not sign in;
		// a legacy link is reclaimed by the code just checked.
		profileID, usableErr := h.signInAfterCode(
			parent, createdProfile, event.ContactID, event.VerificationID, properties)
		if usableErr != nil {
			log.WithField("profile_id", createdProfile.GetId()).
				Warn("sign-in refused: contact not usable for sign-in")
			return "", usableErr
		}
		login.ProfileID = profileID
		if _, updateErr := h.loginRepo.Update(parent, login, "profile_id"); updateErr != nil {
			log.WithError(updateErr).Error("failed to update login with profile_id")
			return "", fmt.Errorf("failed to update login: %w", updateErr)
		}

		log.WithField("profile_id", login.ProfileID).Info("profile created for first-time login")
	}

	return login.ProfileID, nil
}

// getFormKeys returns a slice of all keys in the form values for debugging
func getFormKeys(values map[string][]string) []string {
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	return keys
}
