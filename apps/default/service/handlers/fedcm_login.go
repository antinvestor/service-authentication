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

// FedCM cold-start popup flow.
//
// Design decision: parallel /s/fedcm/verify route (NOT branching existing verification).
//
// The existing VerificationEndpointSubmit calls h.defaultHydraCli.AcceptLoginRequest
// as its final step — an operation that requires a Hydra login_challenge.  The FedCM
// cold-start popup has no Hydra challenge (it is standalone sign-in to populate the
// idp_session cookie), so branching the existing handler would require threading an
// optional-challenge concept through critical production code.  Instead we introduce
// a narrow parallel verify route /s/fedcm/verify/{loginEventId} that:
//   - Shows a code-entry form backed by the SAME profile service verification API.
//   - On success writes the idp_session cookie and renders fedcm_close.html.
//   - Does NOT touch Hydra at all.
//
// The LoginEvent created by FedCMLoginSubmit is tagged with
// Properties["fedcm_coldstart"] = "1" and ClientID = "" (sentinel) so downstream
// code (webhook, consent) can identify and ignore it safely.

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/structpb"

	profilev1 "buf.build/gen/go/antinvestor/profile/protocolbuffers/go/profile/v1"
	"github.com/antinvestor/service-authentication/apps/default/service/models"
	"github.com/antinvestor/service-authentication/apps/default/service/turnstile"
	"github.com/antinvestor/service-authentication/apps/default/utils"
	"github.com/pitabwire/frame/v3"
	"github.com/pitabwire/util"
)

const fedcmColdStartProperty = "fedcm_coldstart"

// FedCMLoginShow renders the contact-entry form for the FedCM cold-start popup.
//
// GET /s/fedcm/login
func (h *AuthServer) FedCMLoginShow(rw http.ResponseWriter, req *http.Request) error {
	payload := h.initTemplatePayloadWithI18n(req.Context(), req)
	payload["error"] = ""
	payload[loginPayloadPhoneLoginComingSoon] = !phoneLoginAvailable(h.config, "")
	h.addTurnstilePayload(payload, turnstile.ActionFedCMLogin)
	return fedcmLoginTmpl.Execute(rw, payload)
}

// FedCMLoginSubmit receives a contact, creates a standalone LoginEvent tagged with
// fedcm_coldstart=1, sends a verification code via the profile service, and
// redirects the browser to the FedCM-specific code-entry page.
//
// POST /s/fedcm/login
func (h *AuthServer) FedCMLoginSubmit(rw http.ResponseWriter, req *http.Request) error {
	ctx := req.Context()
	log := util.Log(ctx)

	if err := req.ParseForm(); err != nil {
		return fmt.Errorf("fedcm login: failed to parse form: %w", err)
	}

	contact := strings.TrimSpace(req.FormValue("contact"))

	renderError := func(msg string) error {
		payload := h.initTemplatePayloadWithI18n(ctx, req)
		payload["error"] = msg
		payload[loginPayloadPhoneLoginComingSoon] = !phoneLoginAvailable(h.config, "")
		h.addTurnstilePayload(payload, turnstile.ActionFedCMLogin)
		return fedcmLoginTmpl.Execute(rw, payload)
	}

	if contact == "" {
		return renderError("Please enter your email or phone number.")
	}

	contactType, valid := utils.ValidateContact(contact)
	if !valid {
		return renderError("Please enter a valid email address or phone number.")
	}

	// No partition on the cold-start form: the platform switch decides.
	// While it is off only an email is taken (the form already says so, so
	// the error is not repeated next to the notice).
	phoneOff := !phoneLoginAvailable(h.config, "")
	if phoneOff && !isDeliverableEmail(contact) {
		return renderError("")
	}

	// Rate-limit by IP (reuse existing limiter).
	ipAddr := rateLimitIP(req)
	if result := h.CheckLoginRateLimit(ctx, ipAddr); !result.Allowed {
		return renderError("Too many login attempts. Please try again later.")
	}

	// Cloudflare Turnstile (no-op unless configured). No bypass: the
	// cold-start form has no login event yet and no automation uses it.
	if code := h.checkTurnstile(ctx, req, turnstile.ActionFedCMLogin, ""); code != "" {
		return renderError(h.loginErrorMessage(ctx, req, code))
	}

	contactID, profileID, profileName, resolvedType, err := h.fedcmResolveContact(ctx, contact)
	if err != nil {
		log.WithError(err).Error("fedcm login: contact resolution failed")
		return renderError("Something went wrong. Please try again.")
	}
	// Backstop: the profile service decides what the contact is.
	if resolvedType == profilev1.ContactType_MSISDN && phoneOff {
		log.WithField("contact_id", contactID).Info("fedcm login: phone refused after contact resolution: no phone channel")
		return renderError("")
	}

	if sendLimit := h.takeCodeSend(ctx, contactID, ipAddr); !sendLimit.Allowed {
		log.WithField("contact_id", contactID).WithField("retry_after_sec", sendLimit.RetryAfterSec).
			Warn("fedcm login: code refused: too many codes sent")
		return renderError("Too many login attempts. Please try again later.")
	}

	// Send verification code.
	verResp, verErr := h.profileCli.CreateContactVerification(ctx, &profilev1.CreateContactVerificationRequest{
		Id:               util.IDString(),
		ContactId:        contactID,
		DurationToExpire: "15m",
	})
	if verErr != nil {
		log.WithError(verErr).Error("fedcm login: failed to create verification")
		return renderError("Something went wrong. Please try again.")
	}

	// Create a standalone LoginEvent (no Hydra challenge, ClientID="").
	loginEvt := &models.LoginEvent{
		ClientID:       "", // FedCM cold-start sentinel — no OAuth2 client
		VerificationID: verResp.GetId(),
		ContactID:      contactID,
		ProfileID:      profileID,
		IP:             util.GetIP(req),
		Client:         req.UserAgent(),
		Properties: map[string]any{
			fedcmColdStartProperty:        "1",
			loginEventPropertyLoginSource: string(models.LoginSourceDirect),
			loginEventPropertyContactType: resolvedType.String(),
		},
	}
	loginEvt.ID = util.IDString()

	if err = h.loginEventRepo.Create(ctx, loginEvt); err != nil {
		log.WithError(err).Error("fedcm login: failed to persist login event")
		return renderError("Something went wrong. Please try again.")
	}

	if cacheErr := h.setLoginEventToCache(ctx, loginEvt); cacheErr != nil {
		log.WithError(cacheErr).Debug("fedcm login: failed to cache login event")
	}

	log.WithFields(map[string]any{
		"login_event_id":  loginEvt.GetID(),
		"contact_type":    contactType.String(),
		"verification_id": verResp.GetId(),
	}).Info("fedcm cold-start: verification code sent")

	// Redirect to FedCM-specific verify page.
	http.Redirect(rw, req,
		fmt.Sprintf("/s/fedcm/verify/%s?contact_type=%s&profile_name=%s",
			loginEvt.GetID(), contactType.String(), profileName),
		http.StatusSeeOther)
	return nil
}

// FedCMVerifyShow renders the code-entry form for the FedCM cold-start popup.
//
// GET /s/fedcm/verify/{loginEventId}
func (h *AuthServer) FedCMVerifyShow(rw http.ResponseWriter, req *http.Request) error {
	ctx := req.Context()
	loginEventID := req.PathValue(pathValueLoginEventID)

	payload := h.initTemplatePayloadWithI18n(ctx, req)
	payload["login_event_id"] = loginEventID
	payload["contact_type"] = req.URL.Query().Get("contact_type")
	payload["profile_name"] = req.URL.Query().Get("profile_name")
	payload["error"] = ""

	return fedcmVerifyTmpl.Execute(rw, payload)
}

// FedCMVerifySubmit validates the code, upserts the idp_session cookie, and
// renders fedcm_close.html so the browser popup can call IdentityProvider.close().
//
// POST /s/fedcm/verify/{loginEventId}
func (h *AuthServer) FedCMVerifySubmit(rw http.ResponseWriter, req *http.Request) error {
	ctx := req.Context()
	log := util.Log(ctx)

	loginEventID, contactType, profileName, code, parseErr := h.parseFedCMVerifyForm(req)
	if parseErr != nil {
		return parseErr
	}

	showVerifyError := func(msg string) error {
		payload := h.initTemplatePayloadWithI18n(ctx, req)
		payload["login_event_id"] = loginEventID
		payload["contact_type"] = contactType
		payload["profile_name"] = profileName
		payload["error"] = msg
		return fedcmVerifyTmpl.Execute(rw, payload)
	}

	if loginEventID == "" {
		return showVerifyError("Session expired. Please start again.")
	}

	loginEvent, err := h.loginEventRepo.GetByID(ctx, loginEventID)
	if err != nil {
		log.WithError(err).Warn("fedcm verify: login event not found")
		return showVerifyError("Session expired. Please start again.")
	}

	if loginEvent.Properties == nil || loginEvent.Properties[fedcmColdStartProperty] != "1" {
		log.Warn("fedcm verify: login event is not a fedcm cold-start event")
		http.Redirect(rw, req, "/s/fedcm/login", http.StatusSeeOther)
		return nil
	}

	if code == "" {
		return showVerifyError("Please enter the verification code.")
	}

	profileID, verErr := h.fedcmCheckCode(ctx, loginEvent, code)
	if verErr != nil {
		log.WithError(verErr).Warn("fedcm verify: code check failed")
		return showVerifyError(verErr.Error())
	}

	contactDetail, contactTypeStr, name := h.fedcmEnrichFromProfile(ctx, loginEvent, profileID, contactType, profileName)

	h.fedcmWriteIdPSession(ctx, rw, req, fedcmSignIn{
		profileID: profileID, contactID: loginEvent.ContactID, contact: contactDetail,
		contactType: contactTypeStr, name: name, loginEventID: loginEventID, authMethod: "contact",
	})

	log.WithFields(map[string]any{
		"profile_id":     profileID,
		"login_event_id": loginEventID,
	}).Info("fedcm cold-start: login complete, rendering close page")

	setLoginStatusLoggedIn(rw)
	return fedcmCloseTmpl.Execute(rw, nil)
}

// FedCMLoginComplete is the programmatic entry point for other handlers that have
// already authenticated the user (e.g. social callback) and need to upsert the
// idp_session and close the FedCM popup. It is exported so it can be called from
// provider callback handlers in future tasks.
func (h *AuthServer) FedCMLoginComplete(
	rw http.ResponseWriter,
	req *http.Request,
	profileID string,
	contactID string,
	contact string,
	contactType string,
	name string,
	loginEventID string,
	authMethod string,
) error {
	ctx := req.Context()
	h.fedcmWriteIdPSession(ctx, rw, req, fedcmSignIn{
		profileID: profileID, contactID: contactID, contact: contact,
		contactType: contactType, name: name, loginEventID: loginEventID, authMethod: authMethod,
	})
	setLoginStatusLoggedIn(rw)
	return fedcmCloseTmpl.Execute(rw, nil)
}

// fedcmResolveContact looks up or creates the profile contact for the given
// contact detail string. Returns contactID, profileID, profileName, the
// contact's type as the profile service classified it, error.
func (h *AuthServer) fedcmResolveContact(ctx context.Context, contact string) (contactID, profileID, profileName string, contactType profilev1.ContactType, err error) {
	result, lookupErr := h.profileCli.GetByContact(ctx, &profilev1.GetByContactRequest{
		Contact: contact,
	})
	if lookupErr != nil && !frame.ErrorIsNotFound(lookupErr) {
		return "", "", "", 0, lookupErr
	}

	if result != nil && result.GetData() != nil {
		existing := result.GetData()
		profileID = existing.GetId()
		if profileID != "" {
			// A profile whose contact may not sign it in is answered like a
			// new contact; fedcmCheckCode refuses it after the code.
			matched, usableErr := h.signInContact(existing, contact)
			if usableErr != nil {
				profileID = ""
				existing = &profilev1.ProfileObject{}
			} else {
				contactID = matched.GetId()
				contactType = matched.GetType()
			}
		}
		if pn := existing.GetProperties(); pn != nil {
			if m := pn.AsMap(); m != nil {
				if n, ok := m[KeyProfileName].(string); ok {
					profileName = n
				}
			}
		}
	}

	if contactID == "" {
		resp, createErr := h.profileCli.CreateContact(ctx, &profilev1.CreateContactRequest{
			Contact: contact,
		})
		if createErr != nil {
			return "", "", "", 0, createErr
		}
		contactID = resp.GetData().GetId()
		contactType = resp.GetData().GetType()
	}

	return contactID, profileID, profileName, contactType, nil
}

// parseFedCMVerifyForm parses the form body for FedCMVerifySubmit.
// Returns loginEventID, contactType, profileName, code, error.
func (h *AuthServer) parseFedCMVerifyForm(req *http.Request) (loginEventID, contactType, profileName, code string, err error) {
	loginEventID = req.PathValue(pathValueLoginEventID)
	if loginEventID == "" {
		if parseErr := req.ParseForm(); parseErr != nil {
			return "", "", "", "", fmt.Errorf("fedcm verify: failed to parse form: %w", parseErr)
		}
		loginEventID = req.PostForm.Get("login_event_id")
	}

	if parseErr := req.ParseForm(); parseErr != nil {
		return "", "", "", "", fmt.Errorf("fedcm verify: failed to parse form: %w", parseErr)
	}

	contactType = req.PostForm.Get("contact_type")
	profileName = req.PostForm.Get("profile_name")
	code = strings.TrimSpace(req.PostForm.Get("verification_code"))
	return loginEventID, contactType, profileName, code, nil
}

// fedcmCheckCode validates the verification code and returns the resolved profileID.
func (h *AuthServer) fedcmCheckCode(ctx context.Context, loginEvent *models.LoginEvent, code string) (string, error) {
	log := util.Log(ctx)

	maxAttempts := h.config.AuthProviderContactLoginMaxVerificationAttempts
	if maxAttempts == 0 {
		maxAttempts = 3
	}

	verResp, verErr := h.profileCli.CheckVerification(ctx, &profilev1.CheckVerificationRequest{
		Id:   loginEvent.VerificationID,
		Code: code,
	})
	if verErr != nil {
		return "", fmt.Errorf("verification failed, please try again")
	}
	if int(verResp.GetCheckAttempts()) > maxAttempts {
		return "", fmt.Errorf("too many incorrect attempts, please start again")
	}
	if !verResp.GetSuccess() {
		return "", fmt.Errorf("incorrect code, please try again")
	}

	profileID := loginEvent.ProfileID
	if profileID != "" {
		return profileID, nil
	}

	// First-time login — create a profile.
	// A sign-up by code: src says so, as on the login form, so the profile
	// service can tell it from an identity-provider sign-up.
	properties, _ := structpb.NewStruct(map[string]any{"src": "direct"})
	createResp, createErr := h.profileCli.Create(ctx, &profilev1.CreateRequest{
		Type:       profilev1.ProfileType_PERSON,
		Contact:    loginEvent.ContactID,
		Properties: properties,
	})
	if createErr != nil {
		return "", fmt.Errorf("profile creation failed")
	}
	created := createResp.GetData()
	if created == nil || created.GetId() == "" {
		return "", fmt.Errorf("profile creation returned empty profile")
	}
	// The contact may already belong to a profile it may not sign in; a
	// legacy link is reclaimed by the code just checked.
	profileID, usableErr := h.signInAfterCode(ctx, created, loginEvent.ContactID, loginEvent.VerificationID, properties)
	if usableErr != nil {
		return "", usableErr
	}

	loginEvent.ProfileID = profileID
	if _, updateErr := h.loginEventRepo.Update(ctx, loginEvent, "profile_id"); updateErr != nil {
		log.WithError(updateErr).Error("fedcm verify: failed to update login event with profile_id")
	}

	return profileID, nil
}

// fedcmEnrichFromProfile fetches the profile and extracts contact detail, contact type
// and display name for the idp_session entry. Falls back to the provided defaults.
func (h *AuthServer) fedcmEnrichFromProfile(ctx context.Context, loginEvent *models.LoginEvent, profileID, defaultContactType, defaultName string) (contactDetail, contactTypeStr, name string) {
	contactTypeStr = defaultContactType
	name = defaultName

	getByIDReq := &profilev1.GetByIdRequest{}
	getByIDReq.SetId(profileID)
	profileResp, profileErr := h.profileCli.GetById(ctx, getByIDReq)
	if profileErr != nil || profileResp.GetData() == nil {
		return "", contactTypeStr, name
	}

	prof := profileResp.GetData()
	for _, c := range prof.GetContacts() {
		if c.GetId() == loginEvent.ContactID {
			contactDetail = c.GetDetail()
			switch c.GetType() {
			case profilev1.ContactType_EMAIL:
				contactTypeStr = "email"
			case profilev1.ContactType_MSISDN:
				contactTypeStr = "phone"
			}
			break
		}
	}

	if pn := prof.GetProperties(); pn != nil {
		if m := pn.AsMap(); m != nil {
			if n, ok := m[KeyProfileName].(string); ok && n != "" {
				name = n
			}
		}
	}

	return contactDetail, contactTypeStr, name
}

// fedcmSignIn is a completed sign-in recorded in the idp_session cookie.
type fedcmSignIn struct {
	profileID, contactID, contact, contactType, name, loginEventID, authMethod string
}

// fedcmWriteIdPSession upserts the account entry into the idp_session cookie.
func (h *AuthServer) fedcmWriteIdPSession(
	ctx context.Context,
	rw http.ResponseWriter,
	req *http.Request,
	signIn fedcmSignIn,
) {
	if h.fedcmSession == nil {
		return
	}
	log := util.Log(ctx)

	idpSession, readErr := h.fedcmSession.Read(req)
	if readErr != nil {
		idpSession = &models.IdPSession{
			Version:   models.IdPSessionCurrentVersion,
			CreatedAt: time.Now(),
		}
	}
	now := time.Now()
	if idpSession.CreatedAt.IsZero() {
		idpSession.CreatedAt = now
	}
	idpSession.LastActive = now
	idpSession.Upsert(models.IdPSessionEntry{
		ProfileID:    signIn.profileID,
		Contact:      signIn.contact,
		ContactID:    signIn.contactID,
		ContactType:  signIn.contactType,
		Name:         signIn.name,
		AddedAt:      now,
		LastUsedAt:   now,
		LoginEventID: signIn.loginEventID,
		AuthMethod:   signIn.authMethod,
	})
	if writeErr := h.fedcmSession.Write(rw, req, idpSession); writeErr != nil {
		log.WithError(writeErr).Error("fedcm: failed to write idp_session cookie")
	}
}
