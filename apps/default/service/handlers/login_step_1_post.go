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
	"net/url"
	"time"

	profilev1 "buf.build/gen/go/antinvestor/profile/protocolbuffers/go/profile/v1"
	"github.com/antinvestor/service-authentication/apps/default/service/models"
	"github.com/antinvestor/service-authentication/apps/default/service/turnstile"
	"github.com/antinvestor/service-authentication/apps/default/utils"
	"github.com/pitabwire/frame/v3"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/util"
)

// LoginEndpointSubmit handles contact submission.
// creates verification and sends code to user's contact.
func (h *AuthServer) LoginEndpointSubmit(rw http.ResponseWriter, req *http.Request) error {
	parent := req.Context()
	start := time.Now()
	log := util.Log(parent)

	loginEventID := req.PathValue(pathValueLoginEventID)

	log = log.WithField("login_event_id", loginEventID)

	// Step 1: Retrieve login event from cache
	loginEvt, err := h.getLoginEventFromCache(parent, loginEventID)
	if err != nil {
		log.WithError(err).Error("cache lookup failed for login event")
		return err
	}
	// A FedCM completion persists and consumes the login event when it claims
	// it. If Hydra's accept then failed, this page is spent: say so before
	// any contact is resolved or code is sent.
	if used, usedErr := h.loginEventAlreadyCompleted(parent, loginEventID); usedErr != nil {
		log.WithError(usedErr).Error("could not check whether the login event was already used")
		return usedErr
	} else if used {
		log.Info("contact submitted on a sign-in page whose login was already completed")
		return errSignInPageUsed
	}

	// Profile lookups/creates run as the service bot (JWT home tenancy).
	// User-partition tenancy is applied only when needed for verification send.
	parent = serviceBotContext(parent)

	// Step 2: Handle contactDetail submission
	contactDetail := req.FormValue("contactDetail")
	if contactDetail == "" {
		log.Warn("empty contact detail submitted")
		http.Redirect(rw, req, "/s/login?login_challenge="+url.QueryEscape(loginEvt.LoginChallengeID)+"&error="+loginErrorContactRequired, http.StatusSeeOther)
		return nil
	}

	// Log prefix safely (avoid panic on short strings)
	contactPrefix := contactDetail
	if len(contactPrefix) > 3 {
		contactPrefix = contactPrefix[:3]
	}
	log = log.WithField("contact_prefix", contactPrefix+"***")
	internalRedirectLinkToSignIn := "/s/login?login_challenge=" + url.QueryEscape(loginEvt.LoginChallengeID)

	// Step 2.5: Check rate limits for IP
	ipAddr := rateLimitIP(req)
	rateLimitResult := h.CheckLoginRateLimit(parent, ipAddr)
	if !rateLimitResult.Allowed {
		log.WithFields(map[string]any{
			"attempts_used":   rateLimitResult.AttemptsUsed,
			"retry_after_sec": rateLimitResult.RetryAfterSec,
		}).Warn("login rate limit exceeded")

		http.Redirect(rw, req, internalRedirectLinkToSignIn+"&error="+loginErrorRateLimited, http.StatusSeeOther)
		return nil
	}

	// Step 2.6: Cloudflare Turnstile (no-op unless configured). Runs before
	// any profile lookup or code is sent. The bypass, if presented, must be
	// bound to this login event.
	if code := h.checkTurnstile(parent, req, turnstile.ActionLogin, loginEventID); code != "" {
		http.Redirect(rw, req, internalRedirectLinkToSignIn+"&error="+code, http.StatusSeeOther)
		return nil
	}

	// Step 2.7: Phone sign-in needs a deliverable phone channel. While there
	// is none, only an email is accepted, before any contact is created or
	// code is sent.
	if h.refusesContactWithoutPhoneChannel(parent, loginEvt, contactDetail) {
		http.Redirect(rw, req, internalRedirectLinkToSignIn+"&error="+loginErrorPhoneUnavailable, http.StatusSeeOther)
		return nil
	}

	// Step 3: Look up or create contact for contactDetail
	var existingProfile *profilev1.ProfileObject
	var contactID string
	var contactType profilev1.ContactType

	result, err := h.profileCli.GetByContact(parent, &profilev1.GetByContactRequest{Contact: contactDetail})
	if err != nil && !frame.ErrorIsNotFound(err) {
		log.WithError(err).Error("profile lookup failed")
		http.Redirect(rw, req, internalRedirectLinkToSignIn, http.StatusSeeOther)
		return nil
	}

	if result != nil {
		existingProfile = result.GetData()
		if existingProfile != nil {
			if existingProfile.GetType() == profilev1.ProfileType_BOT {
				log.WithField("profile_id", existingProfile.GetId()).Warn("bot profile attempted UI login")
				http.Redirect(rw, req, internalRedirectLinkToSignIn+"&error="+loginErrorAccountNotAllowed, http.StatusSeeOther)
				return nil
			}

			// Find matching contactDetail ID. A profile whose contact may
			// not sign it in is answered exactly like a new contact, so the
			// answer reveals nothing; after the code is checked, sign-in to
			// that profile is still refused (verifyProfileLogin).
			profileContact, usableErr := h.signInContact(existingProfile, contactDetail)
			if usableErr != nil {
				log.WithField("profile_id", existingProfile.GetId()).
					Warn("contact not usable for sign-in: answered as a new contact")
				existingProfile = nil
			} else {
				contactID = profileContact.GetId()
				contactType = profileContact.GetType()
			}
		}
	}

	// Step 5: Create contactDetail if not found
	if contactID == "" {
		contactResp, createErr := h.profileCli.CreateContact(parent, &profilev1.CreateContactRequest{
			Contact: contactDetail,
		})
		if createErr != nil {
			log.WithError(createErr).Error("failed to create contactDetail")
			http.Redirect(rw, req, internalRedirectLinkToSignIn, http.StatusSeeOther)
			return nil
		}
		contactID = contactResp.GetData().GetId()
		contactType = contactResp.GetData().GetType()
		log.WithField("contact_id", contactID).Debug("new contactDetail created")
	}

	// Step 6: Store login attempt
	profileID := ""
	if existingProfile != nil {
		profileID = existingProfile.GetId()
	}

	// Backstop: the profile service may read as a phone what the local check
	// did not (extensions, tel: URIs); never send it a code while phone
	// sign-in is off.
	if contactType == profilev1.ContactType_MSISDN && !phoneLoginAvailableForLogin(h.config, loginEvt.PartitionID) {
		log.WithField("contact_id", contactID).Info("phone sign-in refused after contact resolution: no phone channel")
		http.Redirect(rw, req, internalRedirectLinkToSignIn+"&error="+loginErrorPhoneUnavailable, http.StatusSeeOther)
		return nil
	}

	// Step 6.5: Limit codes per contact, whatever address asks for them.
	if sendLimit := h.takeCodeSend(parent, contactID, ipAddr); !sendLimit.Allowed {
		log.WithField("contact_id", contactID).WithField("retry_after_sec", sendLimit.RetryAfterSec).
			Warn("sign-in code refused: too many codes sent")
		http.Redirect(rw, req, internalRedirectLinkToSignIn+"&error="+loginErrorRateLimited, http.StatusSeeOther)
		return nil
	}

	// Step 7: Create verification and send code (still service-bot Plane-1 path)
	parent = serviceBotContext(parent)
	resp, err := h.profileCli.CreateContactVerification(parent, &profilev1.CreateContactVerificationRequest{
		Id:               util.IDString(),
		ContactId:        contactID,
		DurationToExpire: "15m",
	})
	if err != nil {
		log.WithError(err).Error("failed to create contactDetail verification")
		http.Redirect(rw, req, internalRedirectLinkToSignIn, http.StatusSeeOther)
		return nil
	}

	loginEvent, err := h.storeLoginAttempt(parent, loginEvt, models.LoginSourceDirect, profileID, contactID, resp.GetId(),
		map[string]any{loginEventPropertyContactType: contactType.String()})
	if err != nil {
		log.WithError(err).Error("failed to store login attempt")
		http.Redirect(rw, req, internalRedirectLinkToSignIn, http.StatusSeeOther)
		return err
	}

	profileName := ""
	// Step 8: Extract profile name and show verification page
	if existingProfile != nil {
		var properties data.JSONMap
		properties = properties.FromProtoStruct(existingProfile.GetProperties())
		if name := properties.GetString(KeyProfileName); name != "" {
			profileName = name
		}
	}

	log.WithFields(map[string]any{
		"verification_id": resp.GetId(),
		"contact_id":      contactID,
		"contact_type":    contactType.String(),
		"tenant_id":       loginEvt.TenantID,
		"partition_id":    loginEvt.PartitionID,
		"login_event_id":  loginEvent.GetID(),
		"duration_ms":     time.Since(start).Milliseconds(),
	}).Info("verification code sent")

	h.showVerificationPage(rw, req, loginEvent.GetID(), profileName, contactType.String(), "")
	return nil
}

// errSignInPageUsed is shown when a sign-in page's login was already
// completed another way; only a fresh sign-in can continue.
var errSignInPageUsed = &userFacingError{
	title:   "Sign-in already used",
	message: "This sign-in page has already been used. Please go back to the app and start signing in again.",
	cause:   errors.New("login event already completed"),
}

// loginEventAlreadyCompleted reports whether the login event was persisted
// and consumed by a FedCM completion.
func (h *AuthServer) loginEventAlreadyCompleted(ctx context.Context, loginEventID string) (bool, error) {
	stored, err := h.loginEventRepo.GetByID(ctx, loginEventID)
	if err != nil {
		return false, fmt.Errorf("look up login event: %w", err)
	}
	return stored != nil && stored.FedCMCompletedAt != nil, nil
}

func (h *AuthServer) storeLoginAttempt(parent context.Context, loginEvt *models.LoginEvent, source models.LoginSource, profileID, contactID string, verificationID string, extra map[string]any) (*models.LoginEvent, error) {

	var (
		login *models.Login
		err   error
	)

	// Important: do not re-use records for empty profile IDs.
	// Re-using an "unbound" login row can couple independent login attempts.
	if profileID != "" {
		login, err = h.loginRepo.GetByProfileID(parent, profileID)
		if err != nil && !data.ErrorIsNoRows(err) {
			return nil, err
		}
	}

	if login == nil {
		login = &models.Login{
			ProfileID: profileID,
			ClientID:  loginEvt.ClientID,
			Source:    string(source),
		}
		login.GenID(parent)
		login.PartitionID = loginEvt.PartitionID
		login.TenantID = loginEvt.TenantID
		err = h.loginRepo.Create(parent, login)
		if err != nil {
			return nil, err
		}
	}

	loginEvt.LoginID = login.GetID()
	loginEvt.ProfileID = profileID
	loginEvt.DeviceID = utils.DeviceIDFromContext(parent)
	loginEvt.VerificationID = verificationID
	loginEvt.ContactID = contactID
	loginEvt.Properties = carryLoginRequestProperties(loginEvt.Properties, extra)
	if loginEvt.Properties == nil {
		loginEvt.Properties = data.JSONMap{}
	}
	loginEvt.Properties[loginEventPropertyLoginSource] = string(source)

	err = h.loginEventRepo.Create(parent, loginEvt)
	if err != nil {
		return nil, err
	}

	return loginEvt, nil
}

// carryLoginRequestProperties builds a login attempt's properties from extra,
// keeping the login request time from the event's earlier properties so a
// later workspace resume can be judged against it.
func carryLoginRequestProperties(previous data.JSONMap, extra map[string]any) data.JSONMap {
	props := mergeLoginEventProperties(nil, extra)
	if requestedAt, ok := previous[loginEventPropertyRequestedAt]; ok {
		if props == nil {
			props = data.JSONMap{}
		}
		props[loginEventPropertyRequestedAt] = requestedAt
	}
	return props
}
